/*
 * minitrace - a minimal ltrace, implemented with LD_PRELOAD.
 *
 * It interposes a set of libc functions: our own definitions are found
 * first by the dynamic linker, so every call the program makes lands here.
 * Each wrapper looks up the *real* function with dlsym(RTLD_NEXT, ...),
 * logs the call with its arguments and return value, and forwards to it.
 *
 * Usage:   LD_PRELOAD=./libminitrace.so <program> [args...]
 * Env:
 *   MINITRACE_OUT=<file>      write the log to a file (default: stderr)
 *   MINITRACE_FILTER=a,b,c    only trace these functions (default: all)
 *
 * Build:   make        ->  libminitrace.so
 *
 * Educational project. It mirrors how ltrace works and how LD_PRELOAD
 * hooking is used both by tools and by userland rootkits.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>

/* ---------------------------------------------------------------------------
 * Resolving the real functions
 *
 * RTLD_NEXT asks the linker for the *next* occurrence of the symbol in the
 * search order, i.e. the real libc one, skipping ours.
 * ------------------------------------------------------------------------- */
#define REAL(ptr, name)                                   \
    do {                                                  \
        if (!(ptr))                                       \
            *(void **)(&(ptr)) = dlsym(RTLD_NEXT, name);  \
    } while (0)

/* Reentrancy guard: while we are logging, any libc call we make must not be
 * logged again. It also covers the dlsym bootstrap phase. */
static __thread int g_in_hook;

static int   g_fd = 2;      /* where the log goes (stderr by default) */
static char  g_filter[256]; /* ",a,b,c," or empty = trace everything */

/* ---------------------------------------------------------------------------
 * malloc bootstrap
 *
 * dlsym() itself may call calloc the first time we resolve a symbol, before
 * real_calloc is known. Those early allocations are served from a small
 * static buffer; freeing one is a no-op.
 * ------------------------------------------------------------------------- */
static char   boot_buf[65536];
static size_t boot_off;

static void *boot_alloc(size_t n)
{
    size_t a = (n + 15) & ~(size_t)15;   /* 16-byte alignment */
    if (boot_off + a > sizeof boot_buf)
        return NULL;
    void *p = &boot_buf[boot_off];
    boot_off += a;
    return p;
}
static int is_boot(void *p)
{
    return (char *)p >= boot_buf && (char *)p < boot_buf + sizeof boot_buf;
}

/* ---------------------------------------------------------------------------
 * Minimal, allocation-free line formatter
 *
 * We build the whole line in a stack buffer and emit it with a single
 * write(), so lines from concurrent calls don't interleave. We never call
 * printf here: it would allocate and re-enter our own malloc.
 * ------------------------------------------------------------------------- */
#define LINE_MAX 600
#define SHOW_MAX 32      /* longest string/buffer we print */

struct line {
    char   buf[LINE_MAX];
    size_t len;
};

static void ap_str(struct line *l, const char *s)
{
    while (*s && l->len < LINE_MAX - 1)
        l->buf[l->len++] = *s++;
}
static void ap_u64(struct line *l, uint64_t v, int base, int upper)
{
    char tmp[32];
    const char *dig = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int i = 0;
    if (v == 0)
        tmp[i++] = '0';
    while (v) {
        tmp[i++] = dig[v % base];
        v /= base;
    }
    while (i--)
        if (l->len < LINE_MAX - 1)
            l->buf[l->len++] = tmp[i];
}
static void ap_i64(struct line *l, int64_t v)
{
    if (v < 0) {
        ap_str(l, "-");
        ap_u64(l, (uint64_t)(-v), 10, 0);
    } else {
        ap_u64(l, (uint64_t)v, 10, 0);
    }
}
static void ap_ptr(struct line *l, const void *p)
{
    if (!p) {
        ap_str(l, "NULL");
        return;
    }
    ap_str(l, "0x");
    ap_u64(l, (uint64_t)(uintptr_t)p, 16, 0);
}

/* Print a byte, escaping non-printable characters */
static void ap_byte(struct line *l, unsigned char c)
{
    if (c == '\n')      ap_str(l, "\\n");
    else if (c == '\t') ap_str(l, "\\t");
    else if (c == '"')  ap_str(l, "\\\"");
    else if (c == '\\') ap_str(l, "\\\\");
    else if (c >= 0x20 && c < 0x7f) {
        if (l->len < LINE_MAX - 1)
            l->buf[l->len++] = c;
    } else {
        ap_str(l, "\\x");
        ap_u64(l, c, 16, 0);
    }
}

/* Print a NUL-terminated string, quoted, capped at SHOW_MAX bytes */
static void ap_cstr(struct line *l, const char *s)
{
    if (!s) {
        ap_str(l, "NULL");
        return;
    }
    ap_str(l, "\"");
    size_t i;
    for (i = 0; s[i] && i < SHOW_MAX; i++)
        ap_byte(l, (unsigned char)s[i]);
    ap_str(l, "\"");
    if (s[i])
        ap_str(l, "...");
}

/* Print a fixed-length buffer, quoted, capped at SHOW_MAX bytes */
static void ap_buf(struct line *l, const void *p, size_t n)
{
    if (!p) {
        ap_str(l, "NULL");
        return;
    }
    const unsigned char *b = p;
    size_t show = n < SHOW_MAX ? n : SHOW_MAX;
    ap_str(l, "\"");
    for (size_t i = 0; i < show; i++)
        ap_byte(l, b[i]);
    ap_str(l, "\"");
    if (n > show)
        ap_str(l, "...");
}

static ssize_t (*real_write)(int, const void *, size_t);

static int traced(const char *name)
{
    if (!g_filter[0])
        return 1;
    /* match ",name," inside the comma-wrapped filter string */
    char needle[64];
    size_t i = 0;
    needle[i++] = ',';
    for (const char *p = name; *p && i < sizeof needle - 2; p++)
        needle[i++] = *p;
    needle[i++] = ',';
    needle[i] = '\0';

    for (const char *h = g_filter; *h; h++) {
        const char *a = h, *b = needle;
        while (*a && *b && *a == *b) { a++; b++; }
        if (!*b)
            return 1;
    }
    return 0;
}

static void emit(struct line *l)
{
    REAL(real_write, "write");
    if (real_write)
        real_write(g_fd, l->buf, l->len);
}

/* ---------------------------------------------------------------------------
 * Setup: read the environment once at load time
 * ------------------------------------------------------------------------- */
__attribute__((constructor))
static void minitrace_init(void)
{
    g_in_hook = 1;

    const char *out = getenv("MINITRACE_OUT");
    if (out && *out) {
        int (*real_open)(const char *, int, ...);
        *(void **)(&real_open) = dlsym(RTLD_NEXT, "open");
        if (real_open) {
            int fd = real_open(out, O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (fd >= 0)
                g_fd = fd;
        }
    }

    const char *f = getenv("MINITRACE_FILTER");
    if (f && *f) {
        size_t i = 0;
        g_filter[i++] = ',';
        for (const char *p = f; *p && i < sizeof g_filter - 2; p++)
            g_filter[i++] = (*p == ' ') ? ',' : *p;
        g_filter[i++] = ',';
        g_filter[i] = '\0';
    }

    g_in_hook = 0;
}

/* ===========================================================================
 * Interposed functions
 * ======================================================================== */

/* --- memory --- */

void *malloc(size_t n)
{
    static void *(*real)(size_t);
    REAL(real, "malloc");
    if (!real)
        return boot_alloc(n);

    void *r = real(n);
    if (!g_in_hook && traced("malloc")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "malloc("); ap_i64(&l, n); ap_str(&l, ") = "); ap_ptr(&l, r);
        ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

void *calloc(size_t nmemb, size_t size)
{
    static void *(*real)(size_t, size_t);
    REAL(real, "calloc");
    if (!real) {
        void *p = boot_alloc(nmemb * size);   /* boot_buf is already zero */
        return p;
    }
    void *r = real(nmemb, size);
    if (!g_in_hook && traced("calloc")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "calloc("); ap_i64(&l, nmemb); ap_str(&l, ", ");
        ap_i64(&l, size); ap_str(&l, ") = "); ap_ptr(&l, r);
        ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

void *realloc(void *ptr, size_t n)
{
    static void *(*real)(void *, size_t);
    REAL(real, "realloc");
    if (!real)
        return boot_alloc(n);
    void *r = real(ptr, n);
    if (!g_in_hook && traced("realloc")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "realloc("); ap_ptr(&l, ptr); ap_str(&l, ", ");
        ap_i64(&l, n); ap_str(&l, ") = "); ap_ptr(&l, r);
        ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

void free(void *ptr)
{
    static void (*real)(void *);
    REAL(real, "free");
    if (is_boot(ptr))   /* bootstrap allocation: nothing to free */
        return;
    if (!g_in_hook && traced("free")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "free("); ap_ptr(&l, ptr); ap_str(&l, ")\n"); emit(&l);
        g_in_hook = 0;
    }
    if (real)
        real(ptr);
}

/* --- files --- */

int open(const char *path, int flags, ...)
{
    static int (*real)(const char *, int, ...);
    REAL(real, "open");

    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    int r = real(path, flags, mode);
    if (!g_in_hook && traced("open")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "open("); ap_cstr(&l, path); ap_str(&l, ", 0x");
        ap_u64(&l, (unsigned)flags, 16, 0); ap_str(&l, ") = "); ap_i64(&l, r);
        ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

ssize_t read(int fd, void *buf, size_t count)
{
    static ssize_t (*real)(int, void *, size_t);
    REAL(real, "read");
    ssize_t r = real(fd, buf, count);
    if (!g_in_hook && traced("read")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "read("); ap_i64(&l, fd); ap_str(&l, ", ");
        ap_buf(&l, buf, r > 0 ? (size_t)r : 0); ap_str(&l, ", ");
        ap_i64(&l, count); ap_str(&l, ") = "); ap_i64(&l, r);
        ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

ssize_t write(int fd, const void *buf, size_t count)
{
    REAL(real_write, "write");
    ssize_t r = real_write(fd, buf, count);
    if (!g_in_hook && traced("write")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "write("); ap_i64(&l, fd); ap_str(&l, ", ");
        ap_buf(&l, buf, count); ap_str(&l, ", "); ap_i64(&l, count);
        ap_str(&l, ") = "); ap_i64(&l, r); ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

int close(int fd)
{
    static int (*real)(int);
    REAL(real, "close");
    int r = real(fd);
    if (!g_in_hook && traced("close")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "close("); ap_i64(&l, fd); ap_str(&l, ") = ");
        ap_i64(&l, r); ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

/* --- strings --- */

size_t strlen(const char *s)
{
    static size_t (*real)(const char *);
    REAL(real, "strlen");
    size_t r = real(s);
    if (!g_in_hook && traced("strlen")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "strlen("); ap_cstr(&l, s); ap_str(&l, ") = ");
        ap_i64(&l, r); ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

char *strcpy(char *dst, const char *src)
{
    static char *(*real)(char *, const char *);
    REAL(real, "strcpy");
    char *r = real(dst, src);
    if (!g_in_hook && traced("strcpy")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "strcpy("); ap_ptr(&l, dst); ap_str(&l, ", ");
        ap_cstr(&l, src); ap_str(&l, ") = "); ap_ptr(&l, r);
        ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

int strcmp(const char *a, const char *b)
{
    static int (*real)(const char *, const char *);
    REAL(real, "strcmp");
    int r = real(a, b);
    if (!g_in_hook && traced("strcmp")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "strcmp("); ap_cstr(&l, a); ap_str(&l, ", ");
        ap_cstr(&l, b); ap_str(&l, ") = "); ap_i64(&l, r);
        ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

void *memcpy(void *dst, const void *src, size_t n)
{
    static void *(*real)(void *, const void *, size_t);
    REAL(real, "memcpy");
    void *r = real(dst, src, n);
    if (!g_in_hook && traced("memcpy")) {
        g_in_hook = 1;
        struct line l = {0};
        ap_str(&l, "memcpy("); ap_ptr(&l, dst); ap_str(&l, ", ");
        ap_buf(&l, src, n); ap_str(&l, ", "); ap_i64(&l, n);
        ap_str(&l, ") = "); ap_ptr(&l, r); ap_str(&l, "\n"); emit(&l);
        g_in_hook = 0;
    }
    return r;
}

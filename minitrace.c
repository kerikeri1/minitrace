/*
 * minitrace - a minimal ltrace, implemented with LD_PRELOAD.
 *
 * It interposes a set of libc functions: our own definitions are found
 * first by the dynamic linker, so every call the program makes lands here.
 * Each wrapper looks up the real function with dlsym(RTLD_NEXT, ...), logs
 * the call with its arguments and return value, and forwards to it.
 *
 * Usage:   LD_PRELOAD=./libminitrace.so <program> [args...]
 *
 * Environment:
 *   MINITRACE_OUT=<file>      write the log to a file (default: stderr)
 *   MINITRACE_FILTER=a,b,c    only trace these functions (default: all)
 *   MINITRACE_TIME=1          prefix each line with a monotonic timestamp
 *   MINITRACE_PID=1           prefix each line with [pid N]
 *   MINITRACE_SUMMARY=1       print a per-function call count at exit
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
#include <errno.h>
#include <time.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <netinet/in.h>

/* ---------------------------------------------------------------------------
 * The set of traced functions.
 *
 * One list, expanded a few different ways: an enum of indexes, the matching
 * array of names, and the call counters. Keeping them in sync by hand is how
 * these things rot, so we generate all three from the same macro.
 * ------------------------------------------------------------------------- */
#define TRACED_FUNCS(F)                                                      \
    F(malloc) F(calloc) F(realloc) F(free) F(strdup)                        \
    F(strlen) F(strcpy) F(strncpy) F(strcmp) F(strncmp) F(strcat)           \
    F(strchr) F(strstr) F(memcpy) F(memmove) F(memset) F(memcmp)            \
    F(puts) F(fopen) F(fclose) F(fgets) F(fwrite)                           \
    F(open) F(open64) F(openat) F(openat64) F(read) F(write) F(close) F(lseek)                    \
    F(access) F(unlink) F(dup2)                                             \
    F(getpid) F(fork) F(execve) F(system) F(getenv) F(setenv)              \
    F(socket) F(connect) F(send) F(recv)

enum {
#define AS_ENUM(name) F_##name,
    TRACED_FUNCS(AS_ENUM)
#undef AS_ENUM
    F_COUNT
};

static const char *const fn_names[F_COUNT] = {
#define AS_NAME(name) #name,
    TRACED_FUNCS(AS_NAME)
#undef AS_NAME
};

static long fn_counts[F_COUNT];

/* Resolve the real function behind a symbol, skipping ourselves. */
#define REAL(ptr, name)                                   \
    do {                                                  \
        if (!(ptr))                                       \
            *(void **)(&(ptr)) = dlsym(RTLD_NEXT, name);  \
    } while (0)

/* While we are logging, any libc call we make must not be logged again.
 * This also covers the dlsym bootstrap phase. */
static __thread int g_in_hook;

static int  g_fd = 2;        /* where the log goes (stderr by default) */
static char g_filter[256];   /* ",a,b,c," or empty to trace everything */
static int  g_show_time;
static int  g_show_pid;
static int  g_summary;
static int  g_ready;    /* set once the constructor has read the environment */
static struct timespec g_start;

/* ---------------------------------------------------------------------------
 * malloc bootstrap
 *
 * The first dlsym() can call calloc before we know where the real one is.
 * Those early allocations come from a small static buffer, and freeing one
 * is a no-op.
 * ------------------------------------------------------------------------- */
static char   boot_buf[65536];
static size_t boot_off;

static void *boot_alloc(size_t n)
{
    size_t a = (n + 15) & ~(size_t)15;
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
 * Line formatter
 *
 * The whole line is built in a stack buffer and written out with a single
 * write(), so lines from different calls do not interleave. We never use
 * printf in here: it allocates, which would re-enter our own malloc.
 * ------------------------------------------------------------------------- */
#define LINE_MAX 800
#define SHOW_MAX 32      /* longest string or buffer we print */

struct line {
    char   buf[LINE_MAX];
    size_t len;
};

static void ap_str(struct line *l, const char *s)
{
    while (*s && l->len < LINE_MAX - 1)
        l->buf[l->len++] = *s++;
}
static void ap_u64(struct line *l, uint64_t v, int base)
{
    char tmp[32];
    const char *dig = "0123456789abcdef";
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
        ap_u64(l, (uint64_t)(-v), 10);
    } else {
        ap_u64(l, (uint64_t)v, 10);
    }
}
static void ap_ptr(struct line *l, const void *p)
{
    if (!p) {
        ap_str(l, "NULL");
        return;
    }
    ap_str(l, "0x");
    ap_u64(l, (uint64_t)(uintptr_t)p, 16);
}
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
        if (c < 0x10) ap_str(l, "0");
        ap_u64(l, c, 16);
    }
}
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

/* Decode the most common open()/openat() flags into O_RDONLY|O_CREAT|... */
static void ap_open_flags(struct line *l, int flags)
{
    switch (flags & O_ACCMODE) {
        case O_RDONLY: ap_str(l, "O_RDONLY"); break;
        case O_WRONLY: ap_str(l, "O_WRONLY"); break;
        case O_RDWR:   ap_str(l, "O_RDWR");   break;
    }
    static const struct { int bit; const char *name; } opt[] = {
        { O_CREAT, "O_CREAT" }, { O_EXCL, "O_EXCL" }, { O_TRUNC, "O_TRUNC" },
        { O_APPEND, "O_APPEND" }, { O_NONBLOCK, "O_NONBLOCK" },
        { O_CLOEXEC, "O_CLOEXEC" }, { O_DIRECTORY, "O_DIRECTORY" },
    };
    for (size_t i = 0; i < sizeof opt / sizeof opt[0]; i++)
        if (flags & opt[i].bit) {
            ap_str(l, "|");
            ap_str(l, opt[i].name);
        }
}

/* The name for a few common errno values, so failures read like ltrace. */
static const char *errno_name(int e)
{
    switch (e) {
        case EPERM:   return "EPERM";
        case ENOENT:  return "ENOENT";
        case ESRCH:   return "ESRCH";
        case EINTR:   return "EINTR";
        case EIO:     return "EIO";
        case EBADF:   return "EBADF";
        case EAGAIN:  return "EAGAIN";
        case EACCES:  return "EACCES";
        case EFAULT:  return "EFAULT";
        case EEXIST:  return "EEXIST";
        case ENOTDIR: return "ENOTDIR";
        case EISDIR:  return "EISDIR";
        case EINVAL:  return "EINVAL";
        case EMFILE:  return "EMFILE";
        case ENOSPC:  return "ENOSPC";
        case EPIPE:   return "EPIPE";
        case ECONNREFUSED: return "ECONNREFUSED";
        case EADDRINUSE:   return "EADDRINUSE";
        default:      return NULL;
    }
}

static ssize_t (*real_write)(int, const void *, size_t);
static pid_t   (*real_getpid)(void);

static int traced(const char *name)
{
    if (!g_filter[0])
        return 1;
    for (const char *h = g_filter; *h; h++) {
        const char *a = h, *b = name;
        if (*a != ',')
            continue;
        a++;
        while (*a && *b && *a == *b) { a++; b++; }
        if (!*b && *a == ',')
            return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------------------
 * begin / end: everything a wrapper shares.
 *
 * begin() counts the call, applies the filter, writes the optional
 * timestamp/pid prefix and the "name(" opening, and returns a buffer to
 * append arguments to (or NULL when the call should not be printed).
 * The end_* functions close the line with the return value and emit it.
 * ------------------------------------------------------------------------- */
static __thread struct line g_line;

static struct line *begin(int idx)
{
    if (g_in_hook || !g_ready)
        return NULL;
    __atomic_fetch_add(&fn_counts[idx], 1, __ATOMIC_RELAXED);
    if (!traced(fn_names[idx]))
        return NULL;

    g_in_hook = 1;
    struct line *l = &g_line;
    l->len = 0;

    if (g_show_time) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long us = (now.tv_sec - g_start.tv_sec) * 1000000L
                + (now.tv_nsec - g_start.tv_nsec) / 1000;
        ap_str(l, "[");
        ap_i64(l, us / 1000000);
        ap_str(l, ".");
        long frac = us % 1000000;
        for (long d = 100000; d >= 1; d /= 10)
            ap_u64(l, (frac / d) % 10, 10);
        ap_str(l, "] ");
    }
    if (g_show_pid) {
        ap_str(l, "[pid ");
        ap_i64(l, real_getpid ? real_getpid() : (pid_t)syscall(SYS_getpid));
        ap_str(l, "] ");
    }

    ap_str(l, fn_names[idx]);
    ap_str(l, "(");
    return l;
}

static void emit(struct line *l)
{
    REAL(real_write, "write");
    if (real_write)
        real_write(g_fd, l->buf, l->len);
}

/* Append " errno" when a syscall-style call failed. */
static void ap_errno(struct line *l, long ret)
{
    if (ret != -1)
        return;
    int e = errno;
    const char *name = errno_name(e);
    ap_str(l, " ");
    if (name)
        ap_str(l, name);
    else {
        ap_str(l, "errno=");
        ap_i64(l, e);
    }
}

static void end_long(struct line *l, long ret, int with_errno)
{
    ap_str(l, ") = ");
    ap_i64(l, ret);
    if (with_errno)
        ap_errno(l, ret);
    ap_str(l, "\n");
    emit(l);
    g_in_hook = 0;
}
static void end_ptr(struct line *l, const void *ret)
{
    ap_str(l, ") = ");
    ap_ptr(l, ret);
    ap_str(l, "\n");
    emit(l);
    g_in_hook = 0;
}
static void end_void(struct line *l)
{
    ap_str(l, ")\n");
    emit(l);
    g_in_hook = 0;
}

/* ---------------------------------------------------------------------------
 * Setup and teardown
 * ------------------------------------------------------------------------- */
__attribute__((constructor))
static void minitrace_init(void)
{
    g_in_hook = 1;
    clock_gettime(CLOCK_MONOTONIC, &g_start);

    const char *out = getenv("MINITRACE_OUT");
    if (out && *out) {
        int (*ro)(const char *, int, ...) = dlsym(RTLD_NEXT, "open");
        if (ro) {
            int fd = ro(out, O_WRONLY | O_CREAT | O_APPEND, 0644);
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

    g_show_time = getenv("MINITRACE_TIME") != NULL;
    g_show_pid  = getenv("MINITRACE_PID") != NULL;
    g_summary   = getenv("MINITRACE_SUMMARY") != NULL;

    *(void **)(&real_getpid) = dlsym(RTLD_NEXT, "getpid");
    g_in_hook = 0;
    g_ready = 1;
}

__attribute__((destructor))
static void minitrace_fini(void)
{
    if (!g_summary)
        return;
    g_in_hook = 1;

    struct line l = { .len = 0 };
    ap_str(&l, "\n--- minitrace summary (calls per function) ---\n");
    emit(&l);

    for (int i = 0; i < F_COUNT; i++) {
        if (fn_counts[i] == 0)
            continue;
        l.len = 0;
        ap_str(&l, "  ");
        ap_i64(&l, fn_counts[i]);
        while (l.len < 10)
            l.buf[l.len++] = ' ';
        ap_str(&l, fn_names[i]);
        ap_str(&l, "\n");
        emit(&l);
    }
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
    struct line *l = begin(F_malloc);
    if (l) { ap_i64(l, n); end_ptr(l, r); }
    return r;
}

void *calloc(size_t nmemb, size_t size)
{
    static void *(*real)(size_t, size_t);
    REAL(real, "calloc");
    if (!real)
        return boot_alloc(nmemb * size);
    void *r = real(nmemb, size);
    struct line *l = begin(F_calloc);
    if (l) { ap_i64(l, nmemb); ap_str(l, ", "); ap_i64(l, size); end_ptr(l, r); }
    return r;
}

void *realloc(void *ptr, size_t n)
{
    static void *(*real)(void *, size_t);
    REAL(real, "realloc");
    if (!real)
        return boot_alloc(n);
    void *r = real(ptr, n);
    struct line *l = begin(F_realloc);
    if (l) { ap_ptr(l, ptr); ap_str(l, ", "); ap_i64(l, n); end_ptr(l, r); }
    return r;
}

void free(void *ptr)
{
    static void (*real)(void *);
    REAL(real, "free");
    if (is_boot(ptr))
        return;
    struct line *l = begin(F_free);
    if (l) { ap_ptr(l, ptr); end_void(l); }
    if (real)
        real(ptr);
}

char *strdup(const char *s)
{
    static char *(*real)(const char *);
    REAL(real, "strdup");
    char *r = real(s);
    struct line *l = begin(F_strdup);
    if (l) { ap_cstr(l, s); end_ptr(l, r); }
    return r;
}

/* --- strings --- */

size_t strlen(const char *s)
{
    static size_t (*real)(const char *);
    REAL(real, "strlen");
    size_t r = real(s);
    struct line *l = begin(F_strlen);
    if (l) { ap_cstr(l, s); end_long(l, (long)r, 0); }
    return r;
}

char *strcpy(char *dst, const char *src)
{
    static char *(*real)(char *, const char *);
    REAL(real, "strcpy");
    char *r = real(dst, src);
    struct line *l = begin(F_strcpy);
    if (l) { ap_ptr(l, dst); ap_str(l, ", "); ap_cstr(l, src); end_ptr(l, r); }
    return r;
}

char *strncpy(char *dst, const char *src, size_t n)
{
    static char *(*real)(char *, const char *, size_t);
    REAL(real, "strncpy");
    char *r = real(dst, src, n);
    struct line *l = begin(F_strncpy);
    if (l) { ap_ptr(l, dst); ap_str(l, ", "); ap_cstr(l, src);
             ap_str(l, ", "); ap_i64(l, n); end_ptr(l, r); }
    return r;
}

int strcmp(const char *a, const char *b)
{
    static int (*real)(const char *, const char *);
    REAL(real, "strcmp");
    int r = real(a, b);
    struct line *l = begin(F_strcmp);
    if (l) { ap_cstr(l, a); ap_str(l, ", "); ap_cstr(l, b); end_long(l, r, 0); }
    return r;
}

int strncmp(const char *a, const char *b, size_t n)
{
    static int (*real)(const char *, const char *, size_t);
    REAL(real, "strncmp");
    int r = real(a, b, n);
    struct line *l = begin(F_strncmp);
    if (l) { ap_cstr(l, a); ap_str(l, ", "); ap_cstr(l, b);
             ap_str(l, ", "); ap_i64(l, n); end_long(l, r, 0); }
    return r;
}

char *strcat(char *dst, const char *src)
{
    static char *(*real)(char *, const char *);
    REAL(real, "strcat");
    struct line *l = begin(F_strcat);
    if (l) { ap_ptr(l, dst); ap_str(l, ", "); ap_cstr(l, src); }
    char *r = real(dst, src);
    if (l) end_ptr(l, r);
    return r;
}

char *strchr(const char *s, int c)
{
    static char *(*real)(const char *, int);
    REAL(real, "strchr");
    char *r = real(s, c);
    struct line *l = begin(F_strchr);
    if (l) { ap_cstr(l, s); ap_str(l, ", '");
             ap_byte(l, (unsigned char)c); ap_str(l, "'"); end_ptr(l, r); }
    return r;
}

char *strstr(const char *hay, const char *needle)
{
    static char *(*real)(const char *, const char *);
    REAL(real, "strstr");
    char *r = real(hay, needle);
    struct line *l = begin(F_strstr);
    if (l) { ap_cstr(l, hay); ap_str(l, ", "); ap_cstr(l, needle); end_ptr(l, r); }
    return r;
}

void *memcpy(void *dst, const void *src, size_t n)
{
    static void *(*real)(void *, const void *, size_t);
    REAL(real, "memcpy");
    void *r = real(dst, src, n);
    struct line *l = begin(F_memcpy);
    if (l) { ap_ptr(l, dst); ap_str(l, ", "); ap_buf(l, src, n);
             ap_str(l, ", "); ap_i64(l, n); end_ptr(l, r); }
    return r;
}

void *memmove(void *dst, const void *src, size_t n)
{
    static void *(*real)(void *, const void *, size_t);
    REAL(real, "memmove");
    void *r = real(dst, src, n);
    struct line *l = begin(F_memmove);
    if (l) { ap_ptr(l, dst); ap_str(l, ", "); ap_buf(l, src, n);
             ap_str(l, ", "); ap_i64(l, n); end_ptr(l, r); }
    return r;
}

void *memset(void *s, int c, size_t n)
{
    static void *(*real)(void *, int, size_t);
    REAL(real, "memset");
    void *r = real(s, c, n);
    struct line *l = begin(F_memset);
    if (l) { ap_ptr(l, s); ap_str(l, ", "); ap_i64(l, c);
             ap_str(l, ", "); ap_i64(l, n); end_ptr(l, r); }
    return r;
}

int memcmp(const void *a, const void *b, size_t n)
{
    static int (*real)(const void *, const void *, size_t);
    REAL(real, "memcmp");
    int r = real(a, b, n);
    struct line *l = begin(F_memcmp);
    if (l) { ap_buf(l, a, n); ap_str(l, ", "); ap_buf(l, b, n);
             ap_str(l, ", "); ap_i64(l, n); end_long(l, r, 0); }
    return r;
}

/* --- stdio --- */

int puts(const char *s)
{
    static int (*real)(const char *);
    REAL(real, "puts");
    struct line *l = begin(F_puts);
    if (l) ap_cstr(l, s);
    int r = real(s);
    if (l) end_long(l, r, 0);
    return r;
}

FILE *fopen(const char *path, const char *mode)
{
    static FILE *(*real)(const char *, const char *);
    REAL(real, "fopen");
    FILE *r = real(path, mode);
    struct line *l = begin(F_fopen);
    if (l) { ap_cstr(l, path); ap_str(l, ", "); ap_cstr(l, mode); end_ptr(l, r); }
    return r;
}

int fclose(FILE *f)
{
    static int (*real)(FILE *);
    REAL(real, "fclose");
    int r = real(f);
    struct line *l = begin(F_fclose);
    if (l) { ap_ptr(l, f); end_long(l, r, 0); }
    return r;
}

char *fgets(char *s, int size, FILE *f)
{
    static char *(*real)(char *, int, FILE *);
    REAL(real, "fgets");
    char *r = real(s, size, f);
    struct line *l = begin(F_fgets);
    if (l) { ap_cstr(l, r); ap_str(l, ", "); ap_i64(l, size);
             ap_str(l, ", "); ap_ptr(l, f); end_ptr(l, r); }
    return r;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *f)
{
    static size_t (*real)(const void *, size_t, size_t, FILE *);
    REAL(real, "fwrite");
    size_t r = real(ptr, size, nmemb, f);
    struct line *l = begin(F_fwrite);
    if (l) { ap_buf(l, ptr, size * nmemb); ap_str(l, ", "); ap_i64(l, size);
             ap_str(l, ", "); ap_i64(l, nmemb); ap_str(l, ", "); ap_ptr(l, f);
             end_long(l, (long)r, 0); }
    return r;
}

/* --- files and syscalls --- */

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
    struct line *l = begin(F_open);
    if (l) { ap_cstr(l, path); ap_str(l, ", "); ap_open_flags(l, flags);
             end_long(l, r, 1); }
    return r;
}

int openat(int dirfd, const char *path, int flags, ...)
{
    static int (*real)(int, const char *, int, ...);
    REAL(real, "openat");
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    int r = real(dirfd, path, flags, mode);
    struct line *l = begin(F_openat);
    if (l) {
        if (dirfd == AT_FDCWD) ap_str(l, "AT_FDCWD");
        else ap_i64(l, dirfd);
        ap_str(l, ", "); ap_cstr(l, path); ap_str(l, ", ");
        ap_open_flags(l, flags); end_long(l, r, 1);
    }
    return r;
}

/* On 64-bit Linux glibc often exposes open/openat as the *64 variants, so a
 * program's call may bind to open64/openat64 rather than open/openat. */
int open64(const char *path, int flags, ...)
{
    static int (*real)(const char *, int, ...);
    REAL(real, "open64");
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    int r = real(path, flags, mode);
    struct line *l = begin(F_open64);
    if (l) { ap_cstr(l, path); ap_str(l, ", "); ap_open_flags(l, flags);
             end_long(l, r, 1); }
    return r;
}

int openat64(int dirfd, const char *path, int flags, ...)
{
    static int (*real)(int, const char *, int, ...);
    REAL(real, "openat64");
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    int r = real(dirfd, path, flags, mode);
    struct line *l = begin(F_openat64);
    if (l) {
        if (dirfd == AT_FDCWD) ap_str(l, "AT_FDCWD");
        else ap_i64(l, dirfd);
        ap_str(l, ", "); ap_cstr(l, path); ap_str(l, ", ");
        ap_open_flags(l, flags); end_long(l, r, 1);
    }
    return r;
}

ssize_t read(int fd, void *buf, size_t count)
{
    static ssize_t (*real)(int, void *, size_t);
    REAL(real, "read");
    ssize_t r = real(fd, buf, count);
    struct line *l = begin(F_read);
    if (l) { ap_i64(l, fd); ap_str(l, ", ");
             ap_buf(l, buf, r > 0 ? (size_t)r : 0); ap_str(l, ", ");
             ap_i64(l, count); end_long(l, r, 1); }
    return r;
}

ssize_t write(int fd, const void *buf, size_t count)
{
    REAL(real_write, "write");
    ssize_t r = real_write(fd, buf, count);
    struct line *l = begin(F_write);
    if (l) { ap_i64(l, fd); ap_str(l, ", "); ap_buf(l, buf, count);
             ap_str(l, ", "); ap_i64(l, count); end_long(l, r, 1); }
    return r;
}

int close(int fd)
{
    static int (*real)(int);
    REAL(real, "close");
    int r = real(fd);
    struct line *l = begin(F_close);
    if (l) { ap_i64(l, fd); end_long(l, r, 1); }
    return r;
}

off_t lseek(int fd, off_t off, int whence)
{
    static off_t (*real)(int, off_t, int);
    REAL(real, "lseek");
    off_t r = real(fd, off, whence);
    struct line *l = begin(F_lseek);
    if (l) { ap_i64(l, fd); ap_str(l, ", "); ap_i64(l, off);
             ap_str(l, ", "); ap_i64(l, whence); end_long(l, (long)r, 1); }
    return r;
}

int access(const char *path, int mode)
{
    static int (*real)(const char *, int);
    REAL(real, "access");
    int r = real(path, mode);
    struct line *l = begin(F_access);
    if (l) { ap_cstr(l, path); ap_str(l, ", "); ap_i64(l, mode); end_long(l, r, 1); }
    return r;
}

int unlink(const char *path)
{
    static int (*real)(const char *);
    REAL(real, "unlink");
    int r = real(path);
    struct line *l = begin(F_unlink);
    if (l) { ap_cstr(l, path); end_long(l, r, 1); }
    return r;
}

int dup2(int oldfd, int newfd)
{
    static int (*real)(int, int);
    REAL(real, "dup2");
    int r = real(oldfd, newfd);
    struct line *l = begin(F_dup2);
    if (l) { ap_i64(l, oldfd); ap_str(l, ", "); ap_i64(l, newfd); end_long(l, r, 1); }
    return r;
}

/* --- process and environment --- */

pid_t getpid(void)
{
    REAL(real_getpid, "getpid");
    pid_t r = real_getpid();
    struct line *l = begin(F_getpid);
    if (l) end_long(l, r, 0);
    return r;
}

pid_t fork(void)
{
    static pid_t (*real)(void);
    REAL(real, "fork");
    pid_t r = real();
    struct line *l = begin(F_fork);
    if (l) end_long(l, r, 1);
    return r;
}

int execve(const char *path, char *const argv[], char *const envp[])
{
    static int (*real)(const char *, char *const[], char *const[]);
    REAL(real, "execve");
    /* execve replaces the process on success, so log before calling. */
    struct line *l = begin(F_execve);
    if (l) {
        ap_cstr(l, path); ap_str(l, ", [");
        int i;
        for (i = 0; i < 4 && argv[i]; i++) {
            if (i) ap_str(l, ", ");
            ap_cstr(l, argv[i]);
        }
        if (i == 4 && argv[4])
            ap_str(l, ", ...");
        ap_str(l, "], envp");
        g_in_hook = 0;         /* close out the line ourselves: no return value */
        ap_str(l, ")\n");
        emit(l);
    }
    return real(path, argv, envp);
}

int system(const char *cmd)
{
    static int (*real)(const char *);
    REAL(real, "system");
    struct line *l = begin(F_system);
    if (l) ap_cstr(l, cmd);
    int r = real(cmd);
    if (l) end_long(l, r, 0);
    return r;
}

char *getenv(const char *name)
{
    static char *(*real)(const char *);
    REAL(real, "getenv");
    char *r = real(name);
    struct line *l = begin(F_getenv);
    if (l) { ap_cstr(l, name); ap_str(l, ") = "); ap_cstr(l, r);
             ap_str(l, "\n"); emit(l); g_in_hook = 0; }
    return r;
}

int setenv(const char *name, const char *value, int overwrite)
{
    static int (*real)(const char *, const char *, int);
    REAL(real, "setenv");
    int r = real(name, value, overwrite);
    struct line *l = begin(F_setenv);
    if (l) { ap_cstr(l, name); ap_str(l, ", "); ap_cstr(l, value);
             ap_str(l, ", "); ap_i64(l, overwrite); end_long(l, r, 1); }
    return r;
}

/* --- network --- */

int socket(int domain, int type, int protocol)
{
    static int (*real)(int, int, int);
    REAL(real, "socket");
    int r = real(domain, type, protocol);
    struct line *l = begin(F_socket);
    if (l) { ap_i64(l, domain); ap_str(l, ", "); ap_i64(l, type);
             ap_str(l, ", "); ap_i64(l, protocol); end_long(l, r, 1); }
    return r;
}

/* Print an IPv4 sockaddr as a.b.c.d:port, otherwise just the pointer. */
static void ap_sockaddr(struct line *l, const struct sockaddr *sa)
{
    if (sa && sa->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        uint32_t a = ntohl(in->sin_addr.s_addr);
        ap_u64(l, (a >> 24) & 0xff, 10); ap_str(l, ".");
        ap_u64(l, (a >> 16) & 0xff, 10); ap_str(l, ".");
        ap_u64(l, (a >> 8) & 0xff, 10);  ap_str(l, ".");
        ap_u64(l, a & 0xff, 10);         ap_str(l, ":");
        ap_u64(l, ntohs(in->sin_port), 10);
    } else {
        ap_ptr(l, sa);
    }
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    static int (*real)(int, const struct sockaddr *, socklen_t);
    REAL(real, "connect");
    int r = real(fd, addr, len);
    struct line *l = begin(F_connect);
    if (l) { ap_i64(l, fd); ap_str(l, ", "); ap_sockaddr(l, addr);
             ap_str(l, ", "); ap_i64(l, len); end_long(l, r, 1); }
    return r;
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    static ssize_t (*real)(int, const void *, size_t, int);
    REAL(real, "send");
    ssize_t r = real(fd, buf, len, flags);
    struct line *l = begin(F_send);
    if (l) { ap_i64(l, fd); ap_str(l, ", "); ap_buf(l, buf, len);
             ap_str(l, ", "); ap_i64(l, len); ap_str(l, ", ");
             ap_i64(l, flags); end_long(l, r, 1); }
    return r;
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    static ssize_t (*real)(int, void *, size_t, int);
    REAL(real, "recv");
    ssize_t r = real(fd, buf, len, flags);
    struct line *l = begin(F_recv);
    if (l) { ap_i64(l, fd); ap_str(l, ", ");
             ap_buf(l, buf, r > 0 ? (size_t)r : 0); ap_str(l, ", ");
             ap_i64(l, len); ap_str(l, ", "); ap_i64(l, flags); end_long(l, r, 1); }
    return r;
}

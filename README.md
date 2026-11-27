# minitrace

A small [`ltrace`](https://man7.org/linux/man-pages/man1/ltrace.1.html) built
with `LD_PRELOAD`. It logs the libc calls a program makes, with their arguments
and return values, without modifying or recompiling the program.

```
$ LD_PRELOAD=./libminitrace.so ./demo
malloc(32) = 0x557a900b42a0
strcpy(0x557a900b42a0, "hello minitrace") = 0x557a900b42a0
strlen("hello minitrace") = 15
getenv("HOME") = "/root"
fopen("/etc/hostname", "r") = 0x557a900b52e0
fgets("vm\n", 64, 0x557a900b52e0) = 0x7fff43304c90
socket(2, 1, 0) = 3
connect(3, 127.0.0.1:1, 16) = -1 ECONNREFUSED
close(3) = 0
```

## Build and run

```sh
make
LD_PRELOAD=./libminitrace.so <program> [args...]
```

It works on unmodified system binaries too, and the trace follows child
processes (they inherit the preload):

```sh
LD_PRELOAD=./libminitrace.so cat /etc/hostname
```

### Options

All options are environment variables:

| Variable | Effect |
|---|---|
| `MINITRACE_OUT=<file>` | write the log to a file instead of stderr |
| `MINITRACE_FILTER=a,b,c` | only print these functions (default: all) |
| `MINITRACE_TIME=1` | prefix each line with a monotonic timestamp and append the call duration |
| `MINITRACE_ERRORS=1` | only show calls that failed (returned -1) |
| `MINITRACE_PID=1` | prefix each line with `[pid N]` |
| `MINITRACE_SUMMARY=1` | print a per-function call count when the program exits |

```sh
# only network and file activity, with timestamps
MINITRACE_TIME=1 MINITRACE_FILTER=open,connect,send,recv \
    LD_PRELOAD=./libminitrace.so ./demo
```

The summary looks like `ltrace -c`, with a call count and total time per function:

```
--- minitrace summary ---
  calls      time(ms)  function
  4      0.008     malloc
  1      0.056     connect
  ...
```

## What it decodes

Arguments are not just printed as raw numbers where a name is clearer:

- `open`/`openat` flags become `O_RDONLY|O_CREAT|O_CLOEXEC`
- a failed syscall shows its errno, e.g. `= -1 ENOENT`
- an IPv4 `connect` target is shown as `127.0.0.1:443`
- `mmap` is shown as `PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS`
- `kill` shows the signal name, e.g. `SIGTERM`
- strings and buffers are quoted and escaped, capped at 32 bytes

## Traced functions

- memory: `malloc`, `calloc`, `realloc`, `free`, `strdup`
- strings: `strlen`, `strcpy`, `strncpy`, `strcmp`, `strncmp`, `strcat`,
  `strchr`, `strstr`, `memcpy`, `memmove`, `memset`, `memcmp`
- stdio: `puts`, `fopen`, `fclose`, `fgets`, `fwrite`
- files: `open`, `open64`, `openat`, `openat64`, `read`, `write`, `close`,
  `lseek`, `access`, `unlink`, `dup2`
- process and env: `getpid`, `fork`, `execve`, `system`, `getenv`, `setenv`
- network: `socket`, `connect`, `send`, `recv`
- memory maps and signals: `mmap`, `munmap`, `kill`

## How it works

### Function interposition

With `LD_PRELOAD` the dynamic linker loads `libminitrace.so` before libc. When
the program calls `malloc`, the linker resolves the symbol to the first
definition it finds, which is ours. Our wrapper runs, logs the call, and
forwards to the real function.

### Finding the real function

The real `malloc` is reached with `dlsym(RTLD_NEXT, "malloc")`. `RTLD_NEXT` means
"the next definition of this symbol in the search order", so it skips ours and
returns libc's. We cache the pointer and call it.

### The malloc bootstrap problem

The first time we use `dlsym()` it may call `calloc` internally, before we know
where the real `calloc` is. That would recurse forever. To avoid it, early
allocations come from a small static buffer (`boot_buf`) until the real
allocator is resolved, and freeing one of those is a no-op.

### Logging without allocating

Each log line is built in a stack buffer and written out with a single `write()`.
Using `printf` inside a hook would be a trap: it allocates, which re-enters our
own `malloc`. A reentrancy guard (`g_in_hook`) also keeps the calls we make while
logging from being logged again.

### Measuring time without hiding nested calls

Each call is timed by reading the monotonic clock right before and right after
the real function. The timestamp is taken around the real call only, so the
tracer's own work is not counted, and the reentrancy guard is held only while a
line is being formatted. That way a call made from inside a traced function (for
example the `malloc` that `fopen` does internally) is still traced instead of
being swallowed.

### One list, three uses

The set of traced functions is written once, as a macro, and expanded into the
enum of indexes, the array of names, and the call counters. That keeps the three
in sync without a separate table to maintain by hand.

## Recording a demo

To capture a terminal session as a GIF for the README, [`asciinema`](https://asciinema.org)
plus [`agg`](https://github.com/asciinema/agg) work well:

```sh
asciinema rec demo.cast -c "LD_PRELOAD=./libminitrace.so ./demo"
agg demo.cast demo.gif
```

## Limitations

A few things minitrace cannot see, each worth understanding:

- It only sees calls that go through the dynamic linker. A `strcpy` with a
  constant string is often inlined by the compiler as a builtin, so it never
  reaches the PLT. The demo is built with `-fno-builtin` to keep those calls
  real. A statically linked binary (`-static`) resolves everything at link time
  and cannot be hooked this way at all.
- The summary is printed from a library destructor, so a program that exits with
  `_exit()` (skipping destructors) produces no summary.
- Only the functions listed above are hooked. The real `ltrace` discovers every
  PLT entry on its own.

The same `malloc`/`free` interposition is what LD_PRELOAD heap debuggers use, and
also what some userland rootkits use to hide files or processes. Same mechanism,
different intent.

## Files

- `minitrace.c` is the tracer, built as `libminitrace.so`
- `demo.c` is a small program that exercises the hooked functions

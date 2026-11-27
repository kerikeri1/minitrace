# minitrace

A minimal [`ltrace`](https://man7.org/linux/man-pages/man1/ltrace.1.html) built
with `LD_PRELOAD`. It logs the libc calls a program makes, with their arguments
and return values, and it does this without modifying or recompiling the program.

```
$ LD_PRELOAD=./libminitrace.so ./demo
malloc(32) = 0x5648b9a422a0
strcpy(0x5648b9a422a0, "hello minitrace") = 0x5648b9a422a0
strlen("hello minitrace") = 15
open("/etc/hostname", 0x0) = 3
read(3, "vm\n", 64) = 3
close(3) = 0
free(0x5648b9a422a0)
```

## Build and run

```sh
make
LD_PRELOAD=./libminitrace.so <program> [args...]
```

It works on unmodified system binaries too:

```sh
LD_PRELOAD=./libminitrace.so cat /etc/hostname
```

### Options

Two environment variables change the behaviour:

| Variable | Effect |
|---|---|
| `MINITRACE_OUT=<file>` | write the log to a file instead of stderr |
| `MINITRACE_FILTER=a,b,c` | only trace these functions (default: all) |

```sh
MINITRACE_FILTER=malloc,free,open LD_PRELOAD=./libminitrace.so ./demo
```

## Traced functions

- memory: `malloc`, `calloc`, `realloc`, `free`
- files: `open`, `read`, `write`, `close`
- strings: `strlen`, `strcpy`, `strcmp`, `memcpy`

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
allocations are served from a small static buffer (`boot_buf`) until the real
allocator is resolved, and freeing one of those is a no-op.

### Logging without allocating

Each log line is built in a stack buffer and written out with a single `write()`.
Using `printf` inside a hook would be a trap: it allocates, which re-enters our
own `malloc`. A reentrancy guard (`g_in_hook`) also makes sure the calls we make
while logging are never logged again.

## Limitations

A few things minitrace cannot see, which are worth understanding:

- It only sees calls that actually go through the dynamic linker. A `strcpy`
  with a constant string is often inlined by the compiler as a builtin, so it
  never reaches the PLT and minitrace never sees it. The demo is built with
  `-fno-builtin` to keep the string calls real. A statically linked binary
  (`-static`) resolves everything at link time and cannot be hooked this way at
  all.
- Only the functions in the list above are hooked. The real `ltrace` discovers
  every PLT entry on its own; here the set is written by hand.

The same `malloc`/`free` interposition is what LD_PRELOAD heap debuggers use, and
also what some userland rootkits use. Same mechanism, different intent.

## Files

- `minitrace.c` is the tracer, built as `libminitrace.so`
- `demo.c` is a small program that exercises the hooked functions

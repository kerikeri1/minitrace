CC     = gcc
CFLAGS = -Wall -Wextra -O2 -fPIC

all: libminitrace.so demo

# The tracer: a shared library we inject with LD_PRELOAD.
# -shared makes a .so; -ldl provides dlsym.
libminitrace.so: minitrace.c
	$(CC) $(CFLAGS) -shared -o $@ $^ -ldl

demo: demo.c
	$(CC) -O0 -g -fno-builtin -o $@ $^   # -fno-builtin: keep real strcpy/strcmp calls

clean:
	rm -f libminitrace.so demo

.PHONY: all clean

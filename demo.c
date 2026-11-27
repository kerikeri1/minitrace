/* A small program that exercises the functions minitrace hooks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

int main(void)
{
    char *p = malloc(32);
    strcpy(p, "hello minitrace");
    printf("len = %zu\n", strlen(p));

    if (strcmp(p, "hello minitrace") == 0)
        puts("match");

    int fd = open("/etc/hostname", O_RDONLY);
    char buf[64];
    ssize_t n = read(fd, buf, sizeof buf);
    (void)n;
    close(fd);

    free(p);
    return 0;
}

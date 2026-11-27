/* A small program that exercises the functions minitrace hooks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void)
{
    /* memory + strings */
    char *p = malloc(32);
    strcpy(p, "hello minitrace");
    printf("len = %zu\n", strlen(p));
    if (strcmp(p, "hello minitrace") == 0)
        puts("match");
    free(p);

    /* environment */
    char *home = getenv("HOME");
    printf("HOME = %s\n", home ? home : "(unset)");

    /* file I/O via stdio */
    FILE *f = fopen("/etc/hostname", "r");
    if (f) {
        char line[64];
        if (fgets(line, sizeof line, f))
            printf("host = %s", line);
        fclose(f);
    }

    /* a connection that will be refused, to show errno + address decoding */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(1);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    connect(s, (struct sockaddr *)&addr, sizeof addr);
    close(s);

    return 0;
}

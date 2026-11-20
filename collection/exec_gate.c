/* Wait before exec so the collector can attach before the benchmark starts. */
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    int fd = atoi(argv[1]);
    char value;
    ssize_t n;
    do { n = read(fd, &value, 1); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n != 1 || value != 'G') return 3;
    execv(argv[2], argv + 2);
    perror("execv");
    return 127;
}

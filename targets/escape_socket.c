/* Escape attempt: open a network socket. minimal.json does not allow
 * socket(2), so the default action (kill) must terminate us with SIGSYS. */
#include <stdio.h>
#include <sys/socket.h>
int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    printf("socket returned %d (sandbox FAILED to block it)\n", fd);
    return 0;
}

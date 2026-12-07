/* board_client.c -- a board under tests/probes/bare_client.cho, so that the object built for `aarch64-none-elf` can be
 * run (`docs/client.md`, slice 5).
 *
 * The object is the client as a kernel links it: no libc, the heap between two symbols, six foreign functions for the
 * drivers. Here they are a TCP connection out, the kernel's random numbers, a file of keys, the line to run and the
 * process's standard output and error, and the result is an AArch64 Linux process (`scripts/bare_run.py` runs it
 * under qemu against real servers). This file stands for hardware and is not part of the package.
 *
 *   BOARD_PORT     the port at 127.0.0.1 to connect to
 *   BOARD_KEYS     a file of 128 bytes: the user key's seed, its public key, the one host key it accepts, and the
 *                  user's name padded with zeros to 32 bytes
 *   BOARD_COMMAND  the command to run
 */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

/* The heap of the link script: 8 MiB between the two symbols the bare runtime reads. */
__asm__(".bss\n.balign 4096\n.global __cancho_heap_start\n__cancho_heap_start:\n.skip 8388608\n"
        ".global __cancho_heap_end\n__cancho_heap_end:\n.text\n");

static int conn = -1;
static int keys = -1;

static void say(const char *s) {
    if (write(2, s, strlen(s)) < 0) _exit(70);
}

__attribute__((constructor)) static void board_up(void) {
    const char *port = getenv("BOARD_PORT");
    const char *path = getenv("BOARD_KEYS");
    if (!port || !path || !getenv("BOARD_COMMAND")) { say("board: BOARD_PORT, BOARD_KEYS and BOARD_COMMAND\n"); _exit(64); }
    keys = open(path, O_RDONLY);
    conn = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)atoi(port));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (keys < 0 || conn < 0 || connect(conn, (struct sockaddr *)&a, sizeof a) < 0) { say("board: cannot connect\n"); _exit(69); }
    setsockopt(conn, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

/* What arrived, at least one byte. The end of the connection ends the process: a kernel's TCP would say so. */
long board_receive(unsigned char *into, long n) {
    long got = read(conn, into, (size_t)n);
    if (got <= 0) { say("board: the connection ended\n"); _exit(got == 0 ? 75 : 71); }
    return got;
}

long board_send(const unsigned char *data, long n) {
    long sent = write(conn, data, (size_t)n);
    if (sent < 0) _exit(72);
    return sent;
}

long board_random(unsigned char *into, long n) {
    if (getrandom(into, (size_t)n, 0) != n) _exit(73);
    return n;
}

/* The next 32 bytes of the key file. */
long board_key(unsigned char *into, long n) {
    if (read(keys, into, (size_t)n) != n) _exit(74);
    return n;
}

/* The line, as many bytes as `into` holds at most: answers how many, or n + 1 when it is longer. */
long board_command(unsigned char *into, long n) {
    const char *line = getenv("BOARD_COMMAND");
    long l = (long)strlen(line);
    if (l > n) return n + 1;
    memcpy(into, line, (size_t)l);
    return l;
}

/* The console: 1 the command's output, 2 its errors and what the probe says. */
long board_write(long stream, const unsigned char *data, long n) {
    long at = 0;
    while (at < n) {
        long w = write(stream == 1 ? 1 : 2, data + at, (size_t)(n - at));
        if (w < 0) _exit(76);
        at += w;
    }
    return n;
}

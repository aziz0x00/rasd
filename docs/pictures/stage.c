// Stands between rasd and the few parts of the system that can't be made up with plain files: the
// clock, the size of a disk, the kernel's network counts and the Bluetooth adapter.
// Only take.py uses it, with LD_PRELOAD.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define REAL(name) ((typeof(&name))dlsym(RTLD_NEXT, #name))

// Inside its namespace, everything looks like root.
uid_t geteuid(void) { return getenv("STAGE_UID") ? (uid_t)atoi(getenv("STAGE_UID")) : (uid_t)syscall(SYS_geteuid); }

int clock_gettime(clockid_t which, struct timespec *t) {
    static typeof(&clock_gettime) real;
    if (!real) real = REAL(clock_gettime);
    int r = real(which, t);
    const char *shift = which == CLOCK_REALTIME ? getenv("STAGE_CLOCK") : which == CLOCK_BOOTTIME ? getenv("STAGE_BOOT") : 0;
    if (shift) t->tv_sec += atol(shift);
    return r;
}

// A disk of 930 GB with 312 GB free.
int statvfs(const char *path, struct statvfs *s) {
    memset(s, 0, sizeof *s);
    s->f_frsize = s->f_bsize = 4096;
    s->f_blocks = 930ull << 18;
    s->f_bfree = s->f_bavail = 312ull << 18;
    return 0;
}
int statvfs64(const char *path, struct statvfs64 *s) { return statvfs(path, (struct statvfs *)s); }

// A table is a file: the sizes of a key, a value and the table, then the keys and the values.
static long table(int command, char *attr) {
    if (command == 7) return open(*(char **)attr, O_RDONLY | O_CLOEXEC);
    uint32_t size[3], *count = (uint32_t *)(attr + 32);
    int fd = *(int *)(attr + 36);
    if (command != 24 || pread(fd, size, 12, 0) != 12 || size[2] > *count) return errno = EINVAL, -1;
    pread(fd, *(void **)(attr + 16), size[0] * size[2], 12);
    pread(fd, *(void **)(attr + 24), size[1] * size[2], 12 + size[0] * size[2]);
    *count = size[2];
    return errno = ENOENT, -1;
}

long syscall(long number, ...) {
    va_list list;
    va_start(list, number);
    long a[6];
    for (int i = 0; i < 6; i++) a[i] = va_arg(list, long);
    va_end(list);
    if (number == SYS_bpf) return table(a[0], (char *)a[1]);
    return REAL(syscall)(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}

// An adapter that is on, and that not every device nearby can see.
int socket(int family, int kind, int protocol) {
    if (family != AF_BLUETOOTH) return REAL(socket)(family, kind, protocol);
    int ends[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends)) return -1;
    char answer[26] = {1, 0, 0, 0, 20, 0, 4, 0};
    answer[22] = 1;
    write(ends[1], answer, sizeof answer);
    return ends[0];
}
int bind(int fd, const struct sockaddr *to, socklen_t size) {
    return to->sa_family == AF_BLUETOOTH ? 0 : REAL(bind)(fd, to, size);
}

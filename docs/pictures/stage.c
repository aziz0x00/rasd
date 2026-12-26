// Stands between rasd and the few parts of the system that can't be made up with plain files: the
// clock, the size of a disk, the kernel's network counts and the Bluetooth adapter.
// Only demo.py uses it, with LD_PRELOAD.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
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

// Time passes STAGE_SLOW times slower from STAGE_FROM on, so a busy computer can't make a frame late.
static int64_t slow(void) { return getenv("STAGE_SLOW") ? atol(getenv("STAGE_SLOW")) : 1; }
static int64_t ns(const struct timespec *t) { return t->tv_sec * 1000000000ll + t->tv_nsec; }
static struct timespec spec(int64_t n) { return (struct timespec){n / 1000000000, n % 1000000000}; }
static int64_t clock_ns(clockid_t which) {
    struct timespec t;
    syscall(SYS_clock_gettime, which, &t);
    return ns(&t);
}

int clock_gettime(clockid_t which, struct timespec *t) {
    int cpu = which == CLOCK_PROCESS_CPUTIME_ID || which == CLOCK_THREAD_CPUTIME_ID;
    if (which < 0 || cpu) return syscall(SYS_clock_gettime, which, t);
    const char *shift = which == CLOCK_REALTIME ? getenv("STAGE_CLOCK") : which == CLOCK_BOOTTIME ? getenv("STAGE_BOOT") : 0;
    int64_t n = clock_ns(which);
    if (slow() > 1) n -= (clock_ns(CLOCK_MONOTONIC) - atoll(getenv("STAGE_FROM"))) * (slow() - 1) / slow();
    *t = spec(n);
    if (shift) t->tv_sec += atol(shift);
    return 0;
}

// When a time of the slowed clock comes on the real one.
static struct timespec later(clockid_t which, const struct timespec *t) {
    struct timespec now;
    clock_gettime(which, &now);
    int64_t left = ns(t) - ns(&now);
    return spec(clock_ns(which) + (left > 0 ? left : 0) * slow());
}

int poll(struct pollfd *fds, nfds_t n, int ms) { return REAL(poll)(fds, n, ms > 0 ? ms * slow() : ms); }
int nanosleep(const struct timespec *t, struct timespec *left) {
    struct timespec longer = spec(ns(t) * slow());
    return REAL(nanosleep)(&longer, left);
}
int clock_nanosleep(clockid_t which, int flags, const struct timespec *t, struct timespec *left) {
    struct timespec real = flags & TIMER_ABSTIME ? later(which, t) : spec(ns(t) * slow());
    return REAL(clock_nanosleep)(which, flags, &real, left);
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
    struct timespec real;
    if (number == SYS_futex && (a[1] & FUTEX_CMD_MASK) == FUTEX_WAIT_BITSET && a[3]) {
        real = later(a[1] & FUTEX_CLOCK_REALTIME ? CLOCK_REALTIME : CLOCK_MONOTONIC, (void *)a[3]);
        a[3] = (long)&real;
    }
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

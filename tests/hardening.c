// VM-only probes. Exercise the real kernel filters without executing generated code.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#define DENIED(expr) do { errno = 0; assert((expr) && errno == EPERM); } while (0)

int main(int argc, char **argv) {
    assert(argc == 2);
    int driver = strcmp(argv[1], "driver") == 0;
    struct rlimit limit;
    assert(getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_max <= (driver ? 256 : 4096));
    if (!driver) {
        for (int fd = 3; fd < (int)limit.rlim_max; fd++)
            assert(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    }
    if (strcmp(argv[1], "strict") == 0)
        assert(limit.rlim_max <= 128 && limit.rlim_cur <= 64);
    DENIED(prlimit(0, RLIMIT_NOFILE, &limit, NULL) == -1);
    assert(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    assert(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 2);
    DENIED(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == -1);
    DENIED(ioctl(-1, TIOCSTI, NULL) == -1);
    DENIED(ioctl(-1, 0x12345678, NULL) == -1);
    int pipes[2], count = -1;
    assert(pipe(pipes) == 0);
    assert(ioctl(pipes[0], FIONREAD, &count) == 0 && count == 0);
    if (driver) {
        DENIED(ioctl(pipes[0], FIONBIO, &count) == -1);
        DENIED(socket(AF_UNIX, SOCK_STREAM, 0) == -1);
        DENIED(mount("none", "/missing", "tmpfs", 0, NULL) == -1);
        DENIED(umount2("/missing", MNT_DETACH) == -1);
    } else {
        assert(ioctl(pipes[0], FIONBIO, &count) == 0);
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        assert(fd >= 0);
        close(fd);
    }
    DENIED(mount("/missing", "/missing", NULL, MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) == -1);
    DENIED(mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0) == MAP_FAILED);
    int exe = open("/proc/self/exe", O_RDONLY);
    assert(exe >= 0);
    void *rx = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, exe, 0);
    assert(rx != MAP_FAILED && munmap(rx, 4096) == 0);
    DENIED(mmap(NULL, 4096, PROT_WRITE | PROT_EXEC, MAP_PRIVATE, exe, 0) == MAP_FAILED);
    void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    assert(page != MAP_FAILED);
    assert(mprotect(page, 4096, PROT_READ) == 0);
    DENIED(mprotect(page, 4096, PROT_READ | PROT_EXEC) == -1);
    assert(getrlimit(RLIMIT_CORE, &limit) == 0 && limit.rlim_max == 0);
    assert(getrlimit(RLIMIT_AS, &limit) == 0 && limit.rlim_max <= ((driver ? 1ULL : 8ULL) << 30));
    printf("%s filter and resource limits OK\n", argv[1]);
}

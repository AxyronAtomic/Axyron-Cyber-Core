#define _GNU_SOURCE
/*
 * Axyron-Core Linux helper protocol gate and namespace self-test.
 *
 * The self-test creates short-lived namespaces but NEVER launches a workload.
 * A successful namespace probe is not authorization or a sandbox guarantee.
 * Never install this binary setuid/setgid.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <stddef.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define HEADER_SIZE 26u
#define MAX_BODY_SIZE 66u
#define MAX_WORKLOAD_ID 64u
#define EXIT_PROTOCOL 64
#define EXIT_UNAVAILABLE 78
#define EXIT_INTERNAL 70

static int read_exact(uint8_t *dst, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        size_t got = fread(dst + offset, 1, length - offset, stdin);
        if (got == 0) return 0;
        offset += got;
    }
    return 1;
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int valid_workload_id(const uint8_t *value, size_t length) {
    if (length == 0 || length > MAX_WORKLOAD_ID) return 0;
    if (!((value[0] >= 'a' && value[0] <= 'z') ||
          (value[0] >= '0' && value[0] <= '9'))) return 0;
    for (size_t i = 0; i < length; ++i) {
        uint8_t c = value[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-')) return 0;
    }
    return 1;
}

static int write_all(int fd, const char *data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t count = write(fd, data + offset, length - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return 0;
        offset += (size_t)count;
    }
    return 1;
}

static int write_proc_map(pid_t pid, const char *name,
                          unsigned long inside_id, unsigned long outside_id) {
    char path[96];
    char line[96];
    int path_len = snprintf(path, sizeof(path), "/proc/%ld/%s", (long)pid, name);
    int line_len = snprintf(line, sizeof(line), "%lu %lu 1\n", inside_id, outside_id);
    if (path_len <= 0 || (size_t)path_len >= sizeof(path) ||
        line_len <= 0 || (size_t)line_len >= sizeof(line)) return 0;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    int ok = write_all(fd, line, (size_t)line_len);
    int saved = errno;
    if (close(fd) != 0) ok = 0;
    errno = saved;
    return ok;
}

static int write_setgroups_deny(pid_t pid) {
    char path[96];
    int length = snprintf(path, sizeof(path), "/proc/%ld/setgroups", (long)pid);
    if (length <= 0 || (size_t)length >= sizeof(path)) return 0;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    int ok = write_all(fd, "deny\n", 5);
    int saved = errno;
    if (close(fd) != 0) ok = 0;
    errno = saved;
    return ok;
}


static int bounded_tmpfs_self_test(void) {
    char template[] = "/tmp/axyron-scratch.XXXXXX";
    char *directory = mkdtemp(template);
    if (directory == NULL) return 0;

    int mounted = 0;
    int ok = 0;
    const char *options = "size=16m,mode=0700";
    if (mount("tmpfs", directory, "tmpfs",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, options) != 0)
        goto cleanup;
    mounted = 1;

    struct statfs info;
    if (statfs(directory, &info) != 0 || info.f_type != TMPFS_MAGIC)
        goto cleanup;
    if ((uint64_t)info.f_blocks * (uint64_t)info.f_bsize >
        16u * 1024u * 1024u)
        goto cleanup;

    char probe_path[sizeof(template) + 16];
    int length = snprintf(probe_path, sizeof(probe_path), "%s/probe", directory);
    if (length <= 0 || (size_t)length >= sizeof(probe_path))
        goto cleanup;
    int fd = open(probe_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                  0600);
    if (fd < 0) goto cleanup;
    const char marker[] = "scratch-ok";
    int wrote = write_all(fd, marker, sizeof(marker) - 1);
    if (close(fd) != 0) wrote = 0;
    if (!wrote) goto cleanup;
    if (unlink(probe_path) != 0) goto cleanup;
    ok = 1;

cleanup:
    if (mounted && umount2(directory, MNT_DETACH) != 0) ok = 0;
    if (rmdir(directory) != 0) ok = 0;
    return ok;
}


static int pivoted_tmpfs_root_self_test(void) {
    char template[] = "/tmp/axyron-root.XXXXXX";
    char *new_root = mkdtemp(template);
    if (new_root == NULL) return 0;
    int mounted = 0;
    if (mount("tmpfs", new_root, "tmpfs", MS_NOSUID | MS_NODEV,
              "size=16m,mode=0700") != 0) goto cleanup;
    mounted = 1;
    char old_root[sizeof(template) + 16];
    int length = snprintf(old_root, sizeof(old_root), "%s/.oldroot", new_root);
    if (length <= 0 || (size_t)length >= sizeof(old_root)) goto cleanup;
    if (mkdir(old_root, 0700) != 0 || chdir(new_root) != 0) goto cleanup;
    if (syscall(SYS_pivot_root, ".", ".oldroot") != 0) goto cleanup;
    if (chdir("/") != 0) return 0;
    if (umount2("/.oldroot", MNT_DETACH) != 0) return 0;
    if (rmdir("/.oldroot") != 0) return 0;
    struct statfs fs_info;
    if (statfs("/", &fs_info) != 0 || fs_info.f_type != TMPFS_MAGIC) return 0;
    errno = 0;
    if (access("/etc/passwd", F_OK) == 0 || errno != ENOENT) return 0;
    errno = 0;
    if (access("/proc/1/root", F_OK) == 0 || errno != ENOENT) return 0;
    return 1;
cleanup:
    if (mounted) (void)umount2(new_root, MNT_DETACH);
    (void)rmdir(new_root);
    return 0;
}


/*
 * Disposable seccomp enforcement probe, not a workload policy. It validates
 * the native syscall ABI and proves that no_new_privs permits a filter to deny
 * one syscall. It must never be treated as sufficient isolation for workloads.
 */

static int mount_bounded_tmpfs(const char *target, const char *size_option) {
    return mount("tmpfs", target, "tmpfs",
                 MS_NOSUID | MS_NODEV | MS_NOEXEC, size_option) == 0;
}

/* Disposable fixed root skeleton: immutable root, bounded writable mounts. */
static int curated_root_layout_self_test(void) {
    const struct { const char *path; mode_t mode; } directories[] = {
        {"/dev", 0755}, {"/proc", 0555}, {"/etc", 0555},
        {"/usr", 0555}, {"/bin", 0555}, {"/lib", 0555},
        {"/tmp", 01777}, {"/work", 0700}, {"/run", 0700},
    };
    for (size_t i = 0; i < sizeof(directories) / sizeof(directories[0]); ++i) {
        if (mkdir(directories[i].path, directories[i].mode) != 0) return 0;
        struct stat info;
        if (lstat(directories[i].path, &info) != 0 ||
            !S_ISDIR(info.st_mode) || (info.st_mode & 07777) != directories[i].mode)
            return 0;
    }
    if (!mount_bounded_tmpfs("/tmp", "size=4m,mode=1777") ||
        !mount_bounded_tmpfs("/work", "size=8m,mode=0700") ||
        !mount_bounded_tmpfs("/run", "size=2m,mode=0700"))
        return 0;
    if (mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0)
        return 0;
    struct statvfs root_info;
    if (statvfs("/", &root_info) != 0 || (root_info.f_flag & ST_RDONLY) == 0)
        return 0;
    errno = 0;
    int root_fd = open("/etc/write-probe", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (root_fd >= 0) {
        close(root_fd);
        unlink("/etc/write-probe");
        return 0;
    }
    if (errno != EROFS) return 0;
    const char *writable_paths[] = {"/tmp/write-probe", "/work/write-probe", "/run/write-probe"};
    for (size_t i = 0; i < sizeof(writable_paths) / sizeof(writable_paths[0]); ++i) {
        int fd = open(writable_paths[i], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) return 0;
        const char marker[] = "isolated-write";
        int ok = write_all(fd, marker, sizeof(marker) - 1);
        if (close(fd) != 0) ok = 0;
        if (!ok || unlink(writable_paths[i]) != 0) return 0;
    }
    struct statfs tmp_info, work_info, run_info;
    if (statfs("/tmp", &tmp_info) != 0 || statfs("/work", &work_info) != 0 ||
        statfs("/run", &run_info) != 0 ||
        tmp_info.f_type != TMPFS_MAGIC || work_info.f_type != TMPFS_MAGIC ||
        run_info.f_type != TMPFS_MAGIC)
        return 0;
    return 1;
}

static int seccomp_socket_deny_self_test(void) {
#if defined(__x86_64__)
    const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#else
    return 0;
#endif
    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_socket, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(instructions) / sizeof(instructions[0])),
        .filter = instructions,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 0;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) return 0;
    errno = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        close(fd);
        return 0;
    }
    return errno == EPERM;
}

static int namespace_child(int ready_fd, int release_fd,
                           uid_t host_uid, gid_t host_gid) {
    char ready = 'R';
    char release = 'N';
    if (unshare(CLONE_NEWUSER) != 0) return 1;
    if (!write_all(ready_fd, &ready, 1)) return 1;
    close(ready_fd);
    ssize_t got;
    do { got = read(release_fd, &release, 1); } while (got < 0 && errno == EINTR);
    close(release_fd);
    if (got != 1 || release != 'G') return 1;

    if (setresgid(0, 0, 0) != 0 || setresuid(0, 0, 0) != 0) return 1;
    if (getuid() != 0 || geteuid() != 0 || getgid() != 0 || getegid() != 0)
        return 1;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 1;
    if (unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID) != 0) return 1;
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return 1;
    if (!bounded_tmpfs_self_test()) return 1;

    pid_t init_pid = fork();
    if (init_pid < 0) return 1;
    if (init_pid == 0) {
        if (getpid() != 1) _exit(1);
        if (!pivoted_tmpfs_root_self_test()) _exit(1);
        if (!curated_root_layout_self_test()) _exit(1);
        if (!seccomp_socket_deny_self_test()) _exit(1);
        _exit(0);
    }
    int status = 0;
    while (waitpid(init_pid, &status, 0) < 0) {
        if (errno != EINTR) return 1;
    }
    (void)host_uid;
    (void)host_gid;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static int namespace_self_test(void) {
    uid_t host_uid = getuid();
    gid_t host_gid = getgid();
    int ready_pipe[2];
    int release_pipe[2];
    if (pipe2(ready_pipe, O_CLOEXEC) != 0 ||
        pipe2(release_pipe, O_CLOEXEC) != 0) {
        fputs("namespace: pipe setup unavailable\n", stderr);
        return EXIT_UNAVAILABLE;
    }

    pid_t child = fork();
    if (child < 0) {
        close(ready_pipe[0]); close(ready_pipe[1]);
        close(release_pipe[0]); close(release_pipe[1]);
        fputs("namespace: child creation unavailable\n", stderr);
        return EXIT_UNAVAILABLE;
    }
    if (child == 0) {
        close(ready_pipe[0]);
        close(release_pipe[1]);
        int result = namespace_child(ready_pipe[1], release_pipe[0],
                                     host_uid, host_gid);
        _exit(result);
    }

    close(ready_pipe[1]);
    close(release_pipe[0]);
    char ready = 0;
    ssize_t got;
    do { got = read(ready_pipe[0], &ready, 1); } while (got < 0 && errno == EINTR);
    close(ready_pipe[0]);

    int mapped = 0;
    if (got == 1 && ready == 'R') {
        mapped = write_setgroups_deny(child) &&
                 write_proc_map(child, "uid_map", 0, (unsigned long)host_uid) &&
                 write_proc_map(child, "gid_map", 0, (unsigned long)host_gid);
    }
    char release = mapped ? 'G' : 'N';
    (void)write_all(release_pipe[1], &release, 1);
    close(release_pipe[1]);

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            fputs("namespace: child wait failed\n", stderr);
            return EXIT_INTERNAL;
        }
    }
    if (!mapped || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fputs("namespace: required unprivileged namespace setup unavailable\n", stderr);
        return EXIT_UNAVAILABLE;
    }
    return 0;
}

int main(void) {
    uint8_t header[HEADER_SIZE];
    uint8_t body[MAX_BODY_SIZE];
    uint8_t trailing;
    uint32_t body_length;
    uint16_t workload_length;

    if (!read_exact(header, sizeof(header))) {
        fputs("protocol: truncated header\n", stderr);
        return EXIT_PROTOCOL;
    }
    if (memcmp(header, "AXIS", 4) != 0 || header[4] != 1 || header[5] != 1) {
        fputs("protocol: bad magic, version, or message type\n", stderr);
        return EXIT_PROTOCOL;
    }

    body_length = read_u32_be(&header[6]);
    if (body_length < 3 || body_length > MAX_BODY_SIZE) {
        fputs("protocol: body length outside allowed bounds\n", stderr);
        return EXIT_PROTOCOL;
    }
    if (!read_exact(body, body_length)) {
        fputs("protocol: truncated body\n", stderr);
        return EXIT_PROTOCOL;
    }
    if (fread(&trailing, 1, 1, stdin) != 0 || ferror(stdin)) {
        fputs("protocol: trailing data or input error\n", stderr);
        return EXIT_PROTOCOL;
    }

    workload_length = read_u16_be(body);
    if ((size_t)workload_length + 2u != (size_t)body_length ||
        !valid_workload_id(&body[2], workload_length)) {
        fputs("protocol: invalid workload identifier or body layout\n", stderr);
        return EXIT_PROTOCOL;
    }

    /*
     * Namespace/filesystem primitive self-test only. It creates user, mount,
     * network and PID namespaces, makes mount propagation private, mounts a
     * bounded tmpfs scratch area, then tests pivot_root into an empty tmpfs
     * root inside the disposable PID-namespace init. No workload starts.
     */
    return namespace_self_test();
}

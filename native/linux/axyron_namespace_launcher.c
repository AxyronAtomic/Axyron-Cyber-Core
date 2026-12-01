#define _GNU_SOURCE 1
/*
 * Axyron Linux namespace launcher.
 *
 * LANDLOCK_ACCESS_FS_IOCTL_DEV ships with Landlock ABI 5 (Linux 6.10+ headers).
 * Older toolchain headers do not define it; define it explicitly so the
 * fail-closed ABI query at runtime (LANDLOCK_ABI_REQUIRED = 5) stays the only
 * gate and this file compiles identically across header versions.
 *
 * This binary is a trusted local supervisor primitive, not a setuid helper.
 * The caller must already have selected an allowlisted command and a dedicated
 * non-root workload UID/GID. It creates user/mount/network/PID/cgroup namespaces,
 * pivots into a caller-supplied trusted rootfs, mounts only controlled API and
 * writable filesystems, then execs the already-approved command.
 */
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <linux/landlock.h>
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV ((1ULL) << 15)
#endif
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/sysmacros.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/landlock.h>
#include <linux/capability.h>
#include <linux/securebits.h>
#include <asm/unistd.h>
#include <stddef.h>
#include <limits.h>

/*
 * These syscall numbers are stable on the only supported ABIs (x86_64 and
 * AArch64). Keep the deny rules active when building with older Linux headers
 * that predate clone3/io_uring declarations.
 */
#if defined(__x86_64__) || defined(__aarch64__)
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif
#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif
#ifndef __NR_clone3
#define __NR_clone3 435
#endif
#endif

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        off += (size_t)n;
    }
    return 1;
}

static int map_id(pid_t pid, const char *name, unsigned long host_id) {
    char path[128], line[64];
    int n = snprintf(path, sizeof(path), "/proc/%ld/%s", (long)pid, name);
    int m = snprintf(line, sizeof(line), "0 %lu 1\n", host_id);
    if (n <= 0 || m <= 0 || (size_t)n >= sizeof(path) || (size_t)m >= sizeof(line))
        return 0;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    int ok = write_all(fd, line, (size_t)m);
    int saved = errno;
    close(fd);
    errno = saved;
    return ok;
}

static int deny_setgroups(pid_t pid) {
    char path[128];
    int n = snprintf(path, sizeof(path), "/proc/%ld/setgroups", (long)pid);
    if (n <= 0 || (size_t)n >= sizeof(path)) return 0;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    int ok = write_all(fd, "deny\n", 5);
    int saved = errno;
    close(fd);
    errno = saved;
    return ok;
}

static int fail(const char *what) {
    fprintf(stderr, "axyron-ns: %s: %s\n", what, strerror(errno));
    return 70;
}

static int mkdir_existing_ok(const char *path, mode_t mode) {
    if (mkdir(path, mode) == 0) return 1;
    return errno == EEXIST;
}

static int neutralize_inherited_tty_fds(void) {
    /*
     * Landlock's device-ioctl restriction is attached at open time, so
     * pre-existing stdin/stdout/stderr descriptors are not covered. A TTY can
     * expose process-control ioctls that are outside the private /dev policy.
     * Production execution uses pipes, but fail closed for direct invocations
     * that inherit a controlling terminal.
     */
    int null_fd = -1;
    for (int fd = 0; fd <= 2; ++fd) {
        if (isatty(fd) != 1)
            continue;
        if (null_fd < 0) {
            null_fd = open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
            if (null_fd < 0)
                return fail("open /dev/null for TTY neutralization");
        }
        if (dup2(null_fd, fd) < 0)
            return fail("neutralize inherited TTY descriptor");
    }
    if (null_fd >= 0 && close(null_fd) != 0)
        return fail("close TTY neutralization descriptor");
    return 1;
}

static int close_inherited_fds(void) {
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3u, ~0u, 0u) == 0)
        return 1;
    if (errno != ENOSYS)
        return fail("close inherited file descriptors");
#endif
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 1048576L)
        max_fd = 1048576L;
    for (int fd = 3; fd < max_fd; ++fd)
        (void)close(fd);
    return 1;
}

static int disable_workload_core_dumps(void) {
    /*
     * PR_SET_DUMPABLE is defense in depth for the pre-exec supervisor state,
     * but Linux normally resets dumpability to 1 across execve(). The
     * RLIMIT_CORE=0 invariant is therefore the persistent core-dump boundary.
     */
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
        return fail("disable workload core dumps");
    const struct rlimit core_limit = {
        .rlim_cur = 0,
        .rlim_max = 0,
    };
    if (setrlimit(RLIMIT_CORE, &core_limit) != 0)
        return fail("disable workload core dump limit");
    return 1;
}

static int lock_workload_securebits(void) {
    /*
     * Lock root/UID capability fixups and ambient-capability raises before
     * the active and bounding capability sets are cleared. These securebits
     * are inherited across execve() and their lock bits are irreversible.
     */
    const unsigned int securebits =
        SECBIT_NOROOT |
        SECBIT_NOROOT_LOCKED |
        SECBIT_NO_SETUID_FIXUP |
        SECBIT_NO_SETUID_FIXUP_LOCKED |
        SECBIT_NO_CAP_AMBIENT_RAISE |
        SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;
    if (prctl(PR_SET_SECUREBITS, securebits, 0, 0, 0) != 0)
        return fail("lock workload securebits");
    if (prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) != (int)securebits)
        return fail("verify workload securebits");
    return 1;
}

static int verify_workload_core_dump_boundary(void) {
    struct rlimit core_limit;
    if (getrlimit(RLIMIT_CORE, &core_limit) != 0)
        return fail("verify workload core dump limit");
    if (core_limit.rlim_cur != 0 || core_limit.rlim_max != 0)
        return fail("workload core dump limit remains enabled");
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0)
        return fail("verify workload dumpability");
    return 1;
}

static int drop_workload_capabilities(void) {
    /*
     * Clear the capability bounding set before dropping the active sets.
     * The bounding set survives execve() and otherwise can allow a
     * capability-bearing executable to regain permitted capabilities.
     */
#ifdef CAP_LAST_CAP
    for (int cap = 0; cap <= CAP_LAST_CAP; ++cap) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
            if (errno == EINVAL)
                break;
            return fail("drop workload capability bounding set");
        }
    }
#endif
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2] = {{0}, {0}};
    if (syscall(SYS_capset, &header, data) != 0)
        return fail("drop workload capabilities");
#ifdef PR_CAP_AMBIENT_CLEAR_ALL
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0)
        return fail("clear ambient capabilities");
#endif
    return 1;
}

static int verify_workload_capability_bounding_set(void) {
#ifdef CAP_LAST_CAP
    for (int cap = 0; cap <= CAP_LAST_CAP; ++cap) {
        const int in_bounding = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (in_bounding < 0) {
            if (errno == EINVAL)
                break;
            return fail("verify workload capability bounding set");
        }
        if (in_bounding != 0)
            return fail("workload capability bounding set remains");
    }
#endif
    return 1;
}

static int verify_no_new_privs(void) {
    /*
     * no_new_privs is irreversible once enabled and is required for the
     * unprivileged seccomp/Landlock boundary. Verify the invariant before
     * releasing the workload to the final exec path.
     */
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return fail("verify no_new_privs");
    return 1;
}

static int verify_workload_capabilities_dropped(void) {
    /*
     * capset() is the authoritative drop operation, but fail closed if the
     * kernel reports any residual effective, permitted, or inheritable
     * capability bits after the drop.
     */
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2] = {{0}, {0}};
    if (syscall(SYS_capget, &header, data) != 0)
        return fail("verify workload capabilities");

    for (size_t i = 0; i < sizeof(data) / sizeof(data[0]); ++i) {
        if (data[i].effective != 0 ||
            data[i].permitted != 0 ||
            data[i].inheritable != 0)
            return fail("workload capabilities remain after drop");
    }
    return 1;
}

static int install_workload_seccomp(void) {
    /*
     * Default-allow with an explicit deny list for namespace, mount, kernel
     * instrumentation/module-loading and other host-impacting interfaces.
     * This is an additional reduction layer, not a complete syscall allowlist.
     */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, arch)),
        /* Accept only the two explicitly supported syscall ABIs. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, nr)),
#ifdef __X32_SYSCALL_BIT
        /*
         * x32 shares AUDIT_ARCH_X86_64 but encodes syscall numbers with
         * __X32_SYSCALL_BIT. Reject that ABI explicitly so it cannot bypass
         * the native x86_64 syscall-number deny rules below.
         */
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, __X32_SYSCALL_BIT, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif

/*
         * clone3 receives a pointer to a flags structure, which classic BPF
         * seccomp cannot safely dereference. Deny it rather than allow a
         * namespace-creation path that cannot be inspected here.
         */
#ifdef __NR_clone3
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1),
        /*
         * ENOSYS lets libc fall back to legacy clone() on systems where
         * clone3 is filtered, preserving ordinary pthread/process creation.
         */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
#endif
        /*
         * Legacy clone exposes flags in args[0]. Reject namespace creation
         * while retaining ordinary thread/process creation. Restore nr after
         * inspecting args[0] so the remaining syscall rules see the syscall.
         */
#ifdef __NR_clone
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,
                  (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS |
                   CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET
#ifdef CLONE_NEWTIME
                   | CLONE_NEWTIME
#endif
                  ), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, nr)),
#endif

#ifdef __NR_mount
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mount, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_umount2
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_umount2, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_pivot_root
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pivot_root, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_unshare
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_unshare, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setns
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setns, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_open_tree
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_open_tree, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_move_mount
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_move_mount, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_fsopen
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fsopen, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_fsconfig
        /*
         * fsconfig() mutates a filesystem context created by fsopen(); keep
         * the complete modern mount API outside the workload boundary.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fsconfig, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_fsmount
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fsmount, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_fspick
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fspick, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_mount_setattr
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mount_setattr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_bpf
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_bpf, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
        /*
         * io_uring operations are submitted through shared rings and do not
         * each pass through the seccomp syscall filter. Deny creation of the
         * interface entirely so it cannot bypass the per-syscall deny rules.
         */
#ifdef __NR_io_uring_setup
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_io_uring_enter
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_enter, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_io_uring_register
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_register, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_perf_event_open
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_perf_event_open, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_ptrace
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_process_vm_readv
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_readv, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_process_vm_writev
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_writev, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_pidfd_getfd
        /*
         * Do not allow importing another process' descriptors through a
         * pidfd; this is a second path around the explicit ptrace/VM denies.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pidfd_getfd, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_process_madvise
        /* Prevent cross-process memory advice through a pidfd. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_madvise, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_kexec_load
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kexec_load, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_kexec_file_load
        /* Prevent loading a new kernel image from the workload boundary. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kexec_file_load, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sysfs
        /* Legacy sysfs() exposes host kernel/device metadata and is unnecessary here. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sysfs, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_lookup_dcookie
        /* Do not expose host filesystem event cookies to the isolated workload. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_lookup_dcookie, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_fanotify_init
        /* Prevent privileged filesystem-wide event monitoring from the workload. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fanotify_init, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_fanotify_mark
        /* Keep fanotify mount/filesystem watches outside the workload boundary. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fanotify_mark, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_personality
        /*
         * Do not allow personality changes that can disable ASLR, alter
         * executable-memory semantics, or otherwise change the process ABI
         * personality after the workload boundary is established.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_personality, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_modify_ldt
        /*
         * Legacy x86 LDT manipulation is unnecessary for normal workloads and
         * exposes a process-ABI/kernel state interface outside this sandbox.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_modify_ldt, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sysctl
        /*
         * Legacy sysctl() is a host-kernel configuration/metadata interface.
         * The isolated workload has no need for it; keep the interface outside
         * the sandbox boundary rather than relying on procfs policy alone.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sysctl, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_init_module
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_init_module, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_finit_module
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_finit_module, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_delete_module
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_delete_module, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_capset
        /*
         * Capabilities are already cleared and the bounding set is empty.
         * Deny capset explicitly as a defense-in-depth invariant so a
         * workload cannot attempt capability-state mutation after launch.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_capset, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setuid
        /*
         * Keep workload identity fixed after the supervisor establishes the
         * mapped non-host identity. Identity changes are unnecessary for the
         * sandbox contract and can create confusing UID/GID transitions.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setgid
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setgroups
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setgroups, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setresuid
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setresuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setresgid
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setresgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setreuid
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setreuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setregid
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setregid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setfsuid
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setfsuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setfsgid
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setfsgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
        #ifdef __NR_reboot
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_reboot, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sethostname
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sethostname, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setdomainname
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setdomainname, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_syslog
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_syslog, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_acct
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_acct, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_adjtimex
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_adjtimex, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_clock_adjtime
        /* Keep host clock discipline/adjustment outside the workload boundary. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clock_adjtime, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_clock_settime
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clock_settime, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_settimeofday
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_settimeofday, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_stime
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_stime, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_vhangup
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_vhangup, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_uselib
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_uselib, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_kcmp
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kcmp, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_process_mrelease
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_mrelease, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_pidfd_open
        /*
         * Workloads do not need pidfd process handles. Keep this process-control
         * surface outside the sandbox even though the private PID namespace
         * already limits which processes are visible.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pidfd_open, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_pidfd_send_signal
        /*
         * Do not allow stable PID-fd based signal delivery from the workload.
         * Supervisor-owned process lifecycle remains outside the workload API.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pidfd_send_signal, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_memfd_create
        /*
         * Prevent creation of sealed/executable anonymous file descriptors
         * that can become an alternate in-memory code/data loading surface.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_memfd_create, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_quotactl
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_quotactl, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setxattr
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setxattr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_lsetxattr
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_lsetxattr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_fsetxattr
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fsetxattr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_removexattr
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_removexattr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_lremovexattr
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_lremovexattr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_fremovexattr
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fremovexattr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_set_mempolicy
        /* Keep NUMA policy changes outside the workload boundary. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_set_mempolicy, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_mbind
        /* Prevent direct NUMA memory-placement manipulation. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mbind, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_move_pages
        /* Keep cross-process/NUMA page migration outside the sandbox. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_move_pages, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_get_mempolicy
        /*
         * NUMA policy/topology queries are unnecessary for the isolated
         * workload and can disclose host memory-node layout.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_get_mempolicy, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_set_mempolicy_home_node
        /*
         * Keep the newer NUMA home-node control API outside the workload
         * boundary alongside set_mempolicy/mbind/move_pages.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_set_mempolicy_home_node, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sync
        /* Prevent workload-triggered global filesystem flushes. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sync, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_syncfs
        /* Prevent filesystem-wide flushes against the backing filesystem. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_syncfs, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_swapon
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_swapon, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_swapoff
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_swapoff, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_open_by_handle_at
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_open_by_handle_at, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_name_to_handle_at
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_name_to_handle_at, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_keyctl
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_keyctl, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_add_key
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_add_key, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_request_key
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_request_key, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_userfaultfd
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_userfaultfd, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_iopl
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_iopl, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_ioperm
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioperm, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif

        /*
         * The production profile is deny-all networking. Enforce that at the
         * syscall boundary as well as with a fresh network namespace: this
         * also prevents AF_UNIX socket creation and use of socket APIs from
         * becoming an alternate IPC path. Workloads needing networking must
         * use a separately reviewed policy rather than weakening this one.
         */
#ifdef __NR_socketcall
        /* Legacy multiplexed socket API used by 32-bit Linux ABIs. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketcall, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_socket
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_socketpair
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketpair, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_connect
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_connect, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_bind
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_bind, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_listen
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_listen, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_accept
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_accept, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_accept4
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_accept4, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sendto
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendto, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_recvfrom
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_recvfrom, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sendmsg
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendmsg, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_recvmsg
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_recvmsg, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_shutdown
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_shutdown, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_getsockname
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getsockname, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_getpeername
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpeername, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_getsockopt
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getsockopt, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setsockopt
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setsockopt, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sendmmsg
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendmmsg, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_recvmmsg
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_recvmmsg, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_prctl
        /*
         * Keep the supervisor's non-dumpable invariant irreversible for the
         * workload. PR_SET_DUMPABLE is argument-sensitive, so filter the
         * prctl option rather than denying the entire prctl interface.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, args[0])),
BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_DUMPABLE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SECUREBITS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_setrlimit
        /*
         * RLIMIT_CORE=0 is part of the persistent dump boundary. Deny only
         * attempts to change that resource so ordinary resource-limit use
         * remains compatible with workloads.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setrlimit, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, RLIMIT_CORE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, nr)),
#endif
#ifdef __NR_prlimit64
        /*
         * glibc may implement setrlimit() through prlimit64(). Apply the
         * same resource-specific restriction to the kernel ABI directly.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prlimit64, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, RLIMIT_CORE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                  (unsigned int)offsetof(struct seccomp_data, nr)),
#endif
#ifdef __NR_sched_setscheduler
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sched_setscheduler, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sched_setparam
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sched_setparam, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sched_setattr
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sched_setattr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_ioprio_set
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioprio_set, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef __NR_sched_setaffinity
        /*
         * Keep CPU placement under the supervisor/cgroup boundary. The
         * workload has no CAP_SYS_NICE, but deny the syscall explicitly so
         * it cannot alter affinity for any permitted target task.
         */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sched_setaffinity, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return fail("set no_new_privs before seccomp");
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0)
        return fail("install workload seccomp");
    return 1;
}

static int install_workload_landlock(void) {
    /*
     * This policy depends on Landlock ABI 5 because it uses REFER, TRUNCATE
     * and IOCTL_DEV. Query the running kernel instead of trusting compile-time
     * headers; older kernels fail closed rather than silently weakening the
     * workload filesystem boundary.
     */
    const int LANDLOCK_ABI_REQUIRED = 5;
    int abi = (int)syscall(SYS_landlock_create_ruleset, NULL, 0,
                           LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < LANDLOCK_ABI_REQUIRED)
        return fail("required Landlock ABI unavailable");
    /*
     * Filesystem policy: the trusted root is readable/executable, while only
     * the explicitly provisioned writable tmpfs mounts may be modified.
     * Landlock is an additional object-level restriction on top of mount
     * namespaces, DAC, seccomp and the read-only rootfs.
     */
    struct landlock_ruleset_attr ruleset = {
        .handled_access_fs =
            LANDLOCK_ACCESS_FS_EXECUTE |
            LANDLOCK_ACCESS_FS_WRITE_FILE |
            LANDLOCK_ACCESS_FS_READ_FILE |
            LANDLOCK_ACCESS_FS_READ_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_FILE |
            LANDLOCK_ACCESS_FS_MAKE_CHAR |
            LANDLOCK_ACCESS_FS_MAKE_DIR |
            LANDLOCK_ACCESS_FS_MAKE_REG |
            LANDLOCK_ACCESS_FS_MAKE_SOCK |
            LANDLOCK_ACCESS_FS_MAKE_FIFO |
            LANDLOCK_ACCESS_FS_MAKE_BLOCK |
            LANDLOCK_ACCESS_FS_MAKE_SYM |
            LANDLOCK_ACCESS_FS_REFER |
            LANDLOCK_ACCESS_FS_TRUNCATE |
            LANDLOCK_ACCESS_FS_IOCTL_DEV
    };
    int ruleset_fd = syscall(SYS_landlock_create_ruleset, &ruleset,
                             sizeof(ruleset), 0);
    if (ruleset_fd < 0)
        return fail("create Landlock ruleset");

    struct landlock_path_beneath_attr root_rule = {
        .allowed_access =
            LANDLOCK_ACCESS_FS_EXECUTE |
            LANDLOCK_ACCESS_FS_READ_FILE |
            LANDLOCK_ACCESS_FS_READ_DIR,
        .parent_fd = open("/", O_PATH | O_CLOEXEC | O_DIRECTORY),
    };
    if (root_rule.parent_fd < 0) {
        close(ruleset_fd);
        return fail("open Landlock root");
    }
    if (syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH,
                &root_rule, 0) < 0) {
        close(root_rule.parent_fd);
        close(ruleset_fd);
        return fail("allow Landlock root read/execute");
    }
    close(root_rule.parent_fd);

    /*
     * /dev is a supervisor-created tmpfs containing only inert standard
     * character devices. Allow ordinary device reads/writes, but never allow
     * the workload to create, remove, rename or reconfigure device nodes.
     */
    struct landlock_path_beneath_attr dev_rule = {
        .allowed_access =
            LANDLOCK_ACCESS_FS_EXECUTE |
            LANDLOCK_ACCESS_FS_WRITE_FILE |
            LANDLOCK_ACCESS_FS_READ_FILE |
            LANDLOCK_ACCESS_FS_READ_DIR,
        .parent_fd = open("/dev", O_PATH | O_CLOEXEC | O_DIRECTORY),
    };
    if (dev_rule.parent_fd < 0) {
        close(ruleset_fd);
        return fail("open Landlock device directory");
    }
    if (syscall(SYS_landlock_add_rule, ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH, &dev_rule, 0) < 0) {
        close(dev_rule.parent_fd);
        close(ruleset_fd);
        return fail("allow Landlock controlled device directory");
    }
    close(dev_rule.parent_fd);

    const char *writable[] = {"/tmp", "/run", "/work"};
    /*
     * Writable scratch space does not need device-node creation or device
     * ioctl access. Keep those rights out even if the workload later gains
     * an unexpected filesystem capability; /dev is separately mounted as
     * a private read-only-to-Landlock filesystem.
     */
    const unsigned long long writable_access =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_SYM |
        LANDLOCK_ACCESS_FS_REFER |
        LANDLOCK_ACCESS_FS_TRUNCATE;

    for (size_t i = 0; i < sizeof(writable) / sizeof(writable[0]); ++i) {
        struct landlock_path_beneath_attr rule = {
            .allowed_access = writable_access,
            .parent_fd = open(writable[i], O_PATH | O_CLOEXEC | O_DIRECTORY),
        };
        if (rule.parent_fd < 0) {
            close(ruleset_fd);
            return fail("open Landlock writable directory");
        }
        if (syscall(SYS_landlock_add_rule, ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH, &rule, 0) < 0) {
            close(rule.parent_fd);
            close(ruleset_fd);
            return fail("allow Landlock writable directory");
        }
        close(rule.parent_fd);
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        close(ruleset_fd);
        return fail("set no_new_privs before Landlock");
    }
    if (syscall(SYS_landlock_restrict_self, ruleset_fd, 0) < 0) {
        close(ruleset_fd);
        return fail("enforce Landlock filesystem policy");
    }
    close(ruleset_fd);
    return 1;
}

static int setup_rootfs(int rootfs_fd) {
    if (!mkdir_existing_ok("/tmp", 01777)) return fail("create /tmp");
    if (!mkdir_existing_ok("/tmp/axyron-root", 0700)) return fail("create staging root");

    char rootfs_path[64];
    int rootfs_len = snprintf(rootfs_path, sizeof(rootfs_path), "/proc/self/fd/%d", rootfs_fd);
    if (rootfs_len <= 0 || (size_t)rootfs_len >= sizeof(rootfs_path))
        return fail("format trusted rootfs descriptor path");
    struct stat root_meta;
    if (fstat(rootfs_fd, &root_meta) != 0 ||
        !S_ISDIR(root_meta.st_mode) || root_meta.st_uid != 0 ||
        (root_meta.st_mode & 0022) != 0)
        return fail("validate trusted rootfs descriptor");
    if (mount(rootfs_path, "/tmp/axyron-root", NULL, MS_BIND | MS_REC, NULL) != 0)
        return fail("bind trusted rootfs descriptor");
    if (mount(NULL, "/tmp/axyron-root", NULL,
              MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0)
        return fail("make trusted rootfs read-only");

    if (mkdir("/tmp/axyron-root/.oldroot", 0700) != 0)
        return fail("create old root");
    if (chdir("/tmp/axyron-root") != 0)
        return fail("enter trusted rootfs");
    if (syscall(SYS_pivot_root, ".", ".oldroot") != 0)
        return fail("pivot_root");
    if (chdir("/") != 0) return fail("enter new root");
    if (umount2("/.oldroot", MNT_DETACH) != 0)
        return fail("detach host root");
    if (rmdir("/.oldroot") != 0)
        return fail("remove old root");

    if (!mkdir_existing_ok("/proc", 0555) ||
        !mkdir_existing_ok("/dev", 0755) ||
        !mkdir_existing_ok("/tmp", 01777) ||
        !mkdir_existing_ok("/run", 0700) ||
        !mkdir_existing_ok("/work", 0700))
        return fail("create controlled mountpoints");

    if (mount("proc", "/proc", "proc",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, "hidepid=2") != 0)
        return fail("mount private procfs");
    /* Keep device nodes usable; Landlock and dropped capabilities enforce
     * creation/reconfiguration restrictions instead of MS_NODEV. */
    if (mount("tmpfs", "/dev", "tmpfs",
              MS_NOSUID | MS_NOEXEC, "size=8m,mode=0755") != 0)
        return fail("mount private dev");

    /*
     * The private /dev starts empty so no host device node crosses the mount
     * boundary. Provide only the inert character devices commonly required by
     * normal runtimes; they are created by the namespace supervisor before the
     * workload loses its setup capabilities and before Landlock is enforced.
     */
    struct {
        const char *path;
        mode_t mode;
        dev_t device;
    } safe_devices[] = {
        {"/dev/null", 0666, makedev(1, 3)},
        {"/dev/zero", 0666, makedev(1, 5)},
        {"/dev/full", 0666, makedev(1, 7)},
        {"/dev/random", 0666, makedev(1, 8)},
        {"/dev/urandom", 0666, makedev(1, 9)},
    };
    for (size_t i = 0; i < sizeof(safe_devices) / sizeof(safe_devices[0]); ++i) {
        if (mknod(safe_devices[i].path, S_IFCHR | safe_devices[i].mode,
                  safe_devices[i].device) != 0)
            return fail("create controlled /dev device");
    }

    if (mount("tmpfs", "/tmp", "tmpfs",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=16m,mode=1777") != 0)
        return fail("mount private tmp");
    if (mount("tmpfs", "/run", "tmpfs",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=4m,mode=0700") != 0)
        return fail("mount private run");
    if (mount("tmpfs", "/work", "tmpfs",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=64m,mode=0700") != 0)
        return fail("mount private work");

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return fail("set no_new_privs");
    if (!neutralize_inherited_tty_fds()) return 70;
    if (!install_workload_landlock()) return 70;
    if (chdir("/work") != 0) return fail("enter work directory");
    return 1;
}

static int run_namespaced(int rootfs_fd, int attest_fd, int release_fd, char *const command[]) {
    if (unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWCGROUP) != 0)
        return fail("create mount/network/PID namespaces");
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
        return fail("make mount propagation private");

    pid_t init = fork();
    if (init < 0) return fail("create PID namespace init");
    if (init == 0) {
        if (getpid() != 1) _exit(70);
        if (!setup_rootfs(rootfs_fd)) _exit(70);
        if (!install_workload_seccomp()) _exit(70);
        if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) _exit(70);
        if (!lock_workload_securebits()) _exit(70);
        if (!drop_workload_capabilities()) _exit(70);
        if (!verify_workload_capabilities_dropped()) _exit(70);
        if (!verify_workload_capability_bounding_set()) _exit(70);
        if (!verify_no_new_privs()) _exit(70);
        if (!disable_workload_core_dumps()) _exit(70);
        if (!verify_workload_core_dump_boundary()) _exit(70);

        struct stat userns_meta, netns_meta, mntns_meta, pidns_meta, cgroupns_meta;
        if (stat("/proc/self/ns/user", &userns_meta) != 0 ||
            stat("/proc/self/ns/net", &netns_meta) != 0 ||
            stat("/proc/self/ns/mnt", &mntns_meta) != 0 ||
            stat("/proc/self/ns/pid", &pidns_meta) != 0 ||
            stat("/proc/self/ns/cgroup", &cgroupns_meta) != 0)
            _exit(70);

        char attestation[192];
        int attestation_len = snprintf(
            attestation, sizeof(attestation),
            "AXYRON-ISOLATION-V1 seccomp=2 landlock=5 userns=%llu netns=%llu mntns=%llu pidns=%llu cgroupns=%llu\n",
            (unsigned long long)userns_meta.st_ino,
            (unsigned long long)netns_meta.st_ino,
            (unsigned long long)mntns_meta.st_ino,
            (unsigned long long)pidns_meta.st_ino,
            (unsigned long long)cgroupns_meta.st_ino);
        if (attestation_len <= 0 || (size_t)attestation_len >= sizeof(attestation) ||
            !write_all(attest_fd, attestation, (size_t)attestation_len)) _exit(70);
        close(attest_fd);
        char release_token;
        ssize_t release_read;
        do {
            release_read = read(release_fd, &release_token, 1);
        } while (release_read < 0 && errno == EINTR);
        close(release_fd);
        if (release_read != 1 || release_token != 'G') _exit(70);
        if (!close_inherited_fds()) _exit(70);
        if (command[0][0] != '/' || strchr(command[0], '\0') == NULL)
            return fail("workload executable must be an absolute path");
        execv(command[0], command);
        return fail("exec allowlisted workload");
    }

    int status = 0;
    while (waitpid(init, &status, 0) < 0) {
        if (errno == EINTR) continue;
        return fail("wait for workload");
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 70;
}

int main(int argc, char **argv) {
    if (argc < 15 ||
        strcmp(argv[1], "--rootfs-fd") != 0 ||
        strcmp(argv[3], "--uid") != 0 ||
        strcmp(argv[5], "--gid") != 0 ||
        strcmp(argv[7], "--network") != 0 ||
        strcmp(argv[8], "deny-all") != 0 ||
        strcmp(argv[9], "--attest-fd") != 0 ||
        strcmp(argv[11], "--release-fd") != 0 ||
        strcmp(argv[13], "--") != 0) {
        fprintf(stderr,
                "usage: %s --rootfs-fd FD --uid UID --gid GID --network deny-all --attest-fd FD --release-fd FD -- COMMAND [ARGS...]\n",
                argv[0]);
        return 64;
    }

    char *rootfs_end = NULL;
    errno = 0;
    long rootfs_fd_long = strtol(argv[2], &rootfs_end, 10);
    if (errno != 0 || rootfs_end == argv[2] || *rootfs_end != '\0' ||
        rootfs_fd_long < 0 || rootfs_fd_long > INT_MAX)
        return 64;
    int rootfs_fd = (int)rootfs_fd_long;

    char *attest_end = NULL;
    errno = 0;
    long attest_fd_long = strtol(argv[10], &attest_end, 10);
    if (errno != 0 || attest_end == argv[10] || *attest_end != '\0' ||
        attest_fd_long < 0 || attest_fd_long > INT_MAX)
        return 64;
    int attest_fd = (int)attest_fd_long;

    char *release_end = NULL;
    errno = 0;
    long release_fd_long = strtol(argv[12], &release_end, 10);
    if (errno != 0 || release_end == argv[12] || *release_end != '\0' ||
        release_fd_long < 0 || release_fd_long > INT_MAX)
        return 64;
    int release_fd = (int)release_fd_long;

    char *uid_end = NULL;
    char *gid_end = NULL;
    errno = 0;
    unsigned long uid = strtoul(argv[4], &uid_end, 10);
    unsigned long gid = strtoul(argv[6], &gid_end, 10);
    if (errno != 0 || uid == 0 || gid == 0 ||
        uid_end == argv[4] || *uid_end != '\0' ||
        gid_end == argv[6] || *gid_end != '\0')
        return 64;

    struct stat root_meta;
    if (fstat(rootfs_fd, &root_meta) != 0 ||
        !S_ISDIR(root_meta.st_mode) ||
        root_meta.st_uid != 0 ||
        (root_meta.st_mode & 0022) != 0) {
        fprintf(stderr, "axyron-ns: rootfs must be an existing private directory\\n");
        return 64;
    }

    int ready[2], release[2];
    if (pipe2(ready, O_CLOEXEC) != 0 || pipe2(release, O_CLOEXEC) != 0)
        return fail("create synchronization pipes");

    pid_t child = fork();
    if (child < 0) return fail("fork namespace child");

    if (child == 0) {
        close(ready[0]);
        close(release[1]);
        if (unshare(CLONE_NEWUSER) != 0) _exit(78);
        if (!write_all(ready[1], "R", 1)) _exit(70);
        close(ready[1]);

        char release_byte = 0;
        ssize_t got;
        do { got = read(release[0], &release_byte, 1); }
        while (got < 0 && errno == EINTR);
        close(release[0]);
        if (got != 1 || release_byte != 'G') _exit(70);

        if (setresgid(0, 0, 0) != 0 || setresuid(0, 0, 0) != 0)
            _exit(70);
        _exit(run_namespaced(rootfs_fd, attest_fd, release_fd, &argv[14]));
    }

    close(ready[1]);
    close(release[0]);
    char ready_byte = 0;
    ssize_t got = read(ready[0], &ready_byte, 1);
    close(ready[0]);

    int mapped = got == 1 && ready_byte == 'R' &&
                 deny_setgroups(child) &&
                 map_id(child, "uid_map", uid) &&
                 map_id(child, "gid_map", gid);
    char release_byte = mapped ? 'G' : 'N';
    (void)write_all(release[1], &release_byte, 1);
    close(release[1]);

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        return fail("wait for namespace supervisor");
    }
    if (!mapped) return 78;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 70;
}

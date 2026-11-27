from __future__ import annotations

from pathlib import Path
import re
import unittest


class NamespaceLauncherContractTests(unittest.TestCase):
    def _source(self) -> str:
        return (Path(__file__).parents[1] / "native/linux/axyron_namespace_launcher.c").read_text(
            encoding="utf-8"
        )

    def test_launcher_requires_complete_argument_contract(self):
        source = self._source()
        self.assertIn("if (argc < 15 ||", source)
        self.assertIn('strcmp(argv[1], "--rootfs-fd")', source)
        self.assertIn('strcmp(argv[3], "--uid")', source)
        self.assertIn('strcmp(argv[5], "--gid")', source)
        self.assertIn('strcmp(argv[7], "--network")', source)
        self.assertIn('strcmp(argv[8], "deny-all")', source)
        self.assertIn('strcmp(argv[9], "--attest-fd")', source)
        self.assertIn('strcmp(argv[11], "--release-fd")', source)
        self.assertIn('strcmp(argv[13], "--")', source)
        self.assertIn("attest_fd", source)
        self.assertIn("&argv[14]", source)

    def test_seccomp_architecture_gate_allows_supported_architectures(self):
        source = self._source()
        self.assertIn(
            "AUDIT_ARCH_X86_64, 2, 0",
            source,
        )
        self.assertIn(
            "AUDIT_ARCH_AARCH64, 1, 0",
            source,
        )
        self.assertIn("SECCOMP_RET_KILL_PROCESS", source)
        self.assertIn("BPF_JMP | BPF_JSET | BPF_K, __X32_SYSCALL_BIT, 0, 1", source)
        self.assertIn("x32 shares AUDIT_ARCH_X86_64", source)
        # The supported-architecture branches must jump past the kill rule.
        gate = source[source.index("AUDIT_ARCH_X86_64"):source.index("BPF_STMT(BPF_LD | BPF_W | BPF_ABS,\n                  (unsigned int)offsetof(struct seccomp_data, nr))")]
        self.assertIn("AUDIT_ARCH_X86_64, 2, 0", gate)
        self.assertIn("AUDIT_ARCH_AARCH64, 1, 0", gate)

    def test_seccomp_blocks_namespace_creation_via_clone_abis(self):
        source = self._source()
        self.assertIn("#ifdef __NR_clone3", source)
        self.assertIn(
            "BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1)",
            source,
        )
        clone3_start = source.index("#ifdef __NR_clone3")
        clone3_end = source.index("#endif", clone3_start)
        clone3_rule = source[clone3_start:clone3_end]
        self.assertIn("SECCOMP_RET_ERRNO | ENOSYS", clone3_rule)
        self.assertNotIn("SECCOMP_RET_ERRNO | EPERM", clone3_rule)
        self.assertIn("libc fall back to legacy clone()", clone3_rule)
        self.assertIn("#ifdef __NR_clone", source)
        self.assertIn(
            "offsetof(struct seccomp_data, args[0])",
            source,
        )
        for namespace_flag in (
            "CLONE_NEWNS",
            "CLONE_NEWCGROUP",
            "CLONE_NEWUTS",
            "CLONE_NEWIPC",
            "CLONE_NEWUSER",
            "CLONE_NEWPID",
            "CLONE_NEWNET",
        ):
            self.assertIn(namespace_flag, source)
        self.assertIn("CLONE_NEWTIME", source)
        self.assertIn("BPF_JMP | BPF_JSET | BPF_K", source)
        # The original syscall number is restored after inspecting clone flags.
        self.assertIn(
            "offsetof(struct seccomp_data, nr)),\n#endif\n\n#ifdef __NR_mount",
            source,
        )

    def test_modern_syscall_denies_survive_older_kernel_headers(self):
        source = self._source()
        for syscall_name, syscall_number in (
            ("__NR_io_uring_setup", 425),
            ("__NR_io_uring_enter", 426),
            ("__NR_io_uring_register", 427),
            ("__NR_clone3", 435),
        ):
            self.assertIn(f"#ifndef {syscall_name}", source)
            self.assertIn(f"#define {syscall_name} {syscall_number}", source)
        fallback = source[source.index("These syscall numbers are stable"):source.index("static int write_all")]
        self.assertIn("defined(__x86_64__) || defined(__aarch64__)", fallback)

    def test_seccomp_blocks_io_uring_bypass_interface(self):
        source = self._source()
        for syscall_name in (
            "__NR_io_uring_setup",
            "__NR_io_uring_enter",
            "__NR_io_uring_register",
        ):
            self.assertIn(f"#ifdef {syscall_name}", source)
            self.assertIn(
                f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                source,
            )
        self.assertIn(
            "io_uring operations are submitted through shared rings",
            source,
        )
        self.assertLess(
            source.index("__NR_io_uring_setup"),
            source.index("BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)"),
        )

    def test_launcher_has_no_implicit_network_mode(self):
        source = self._source()
        self.assertIn('--network deny-all', source)
        self.assertNotIn('"allow-all"', source)
        self.assertNotIn('"default"', source)
        self.assertIn("AXYRON-ISOLATION-V1", source)

    def test_landlock_setup_failure_is_fail_closed(self):
        source = self._source()
        self.assertIn("if (!install_workload_landlock()) return 70;", source)

    def test_filesystem_boundary_requires_private_mounts_and_landlock(self):
        source = self._source()
        self.assertIn('mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)', source)
        self.assertIn("LANDLOCK_ABI_REQUIRED = 5", source)
        self.assertIn("LANDLOCK_ACCESS_FS_REFER", source)
        root_start = source.index("struct landlock_path_beneath_attr root_rule")
        root_block = source[root_start:source.index("struct landlock_path_beneath_attr dev_rule", root_start)]
        self.assertNotIn("LANDLOCK_ACCESS_FS_WRITE_FILE", root_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_REMOVE_FILE", root_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_REMOVE_DIR", root_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_REFER", root_block)
        self.assertIn("LANDLOCK_ACCESS_FS_TRUNCATE", source)
        self.assertIn("LANDLOCK_ACCESS_FS_IOCTL_DEV", source)
        writable_start = source.index("const unsigned long long writable_access")
        writable_block = source[writable_start:source.index("for (size_t i =", writable_start)]
        self.assertNotIn("LANDLOCK_ACCESS_FS_MAKE_CHAR", writable_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_MAKE_BLOCK", writable_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_IOCTL_DEV", writable_block)
        self.assertIn('const char *writable[] = {"/tmp", "/run", "/work"};', source)
        self.assertIn("MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV", source)
        self.assertIn('mount("proc", "/proc", "proc"', source)
        self.assertIn('mount("tmpfs", "/dev", "tmpfs"', source)
        dev_mount = source[source.index('mount("tmpfs", "/dev", "tmpfs"'):source.index('mount("tmpfs", "/tmp", "tmpfs"')]
        self.assertNotIn("MS_NODEV", dev_mount)
        self.assertIn('mount("tmpfs", "/tmp", "tmpfs"', source)
        self.assertIn('mount("tmpfs", "/run", "tmpfs"', source)
        self.assertIn('mount("tmpfs", "/work", "tmpfs"', source)
        self.assertIn("SYS_pivot_root", source)
        self.assertIn("fstat(rootfs_fd, &root_meta)", source)
        self.assertNotIn("lstat(rootfs, &root_meta)", source)
        self.assertIn('umount2("/.oldroot", MNT_DETACH)', source)

    def test_mount_propagation_is_private_before_namespace_init_fork(self):
        source = self._source()
        private_pos = source.index('mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)')
        fork_pos = source.index("pid_t init = fork();")
        self.assertLess(private_pos, fork_pos)

    def test_workload_numa_information_and_home_node_controls_are_denied(self):
        source = self._source()
        self.assertIn("#ifdef __NR_get_mempolicy", source)
        self.assertIn("__NR_get_mempolicy", source)
        self.assertIn("#ifdef __NR_set_mempolicy_home_node", source)
        self.assertIn("__NR_set_mempolicy_home_node", source)
        numa_pos = source.index("#ifdef __NR_get_mempolicy")
        sync_pos = source.index("#ifdef __NR_sync", numa_pos)
        self.assertLess(numa_pos, sync_pos)

    def test_workload_core_dump_boundary_is_verified_before_exec(self):
        source = self._source()
        self.assertIn("verify_workload_core_dump_boundary", source)
        self.assertIn("getrlimit(RLIMIT_CORE", source)
        self.assertIn("PR_GET_DUMPABLE", source)
        run_block = source[source.index("static int run_namespaced("):source.index("int main(int argc")]
        self.assertIn("verify_workload_core_dump_boundary", run_block)
        self.assertLess(run_block.index("if (!verify_workload_core_dump_boundary()) _exit(70);"), run_block.index("execv(command[0], command);"))

    def test_seccomp_locks_persistent_core_dump_limit(self):
        source = self._source()
        self.assertIn("#include <sys/resource.h>", source)
        for syscall_name in ("__NR_setrlimit", "__NR_prlimit64"):
            self.assertIn(f"#ifdef {syscall_name}", source)
            self.assertIn(
                f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 5)",
                source,
            )
        self.assertIn("args[0]", source)
        self.assertIn("args[1]", source)
        self.assertIn("RLIMIT_CORE", source)
        self.assertIn("Deny only attempts to change that resource", source.replace("Deny only\n         * attempts", "Deny only attempts"))

    def test_seccomp_locks_workload_securebits_after_initial_lock(self):
        source = self._source()
        self.assertIn("PR_SET_SECUREBITS", source)
        self.assertIn(
            "BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 4)",
            source,
        )
        securebits_pos = source.index("PR_SET_SECUREBITS", source.index("install_workload_seccomp"))
        deny_pos = source.index(
            "SECCOMP_RET_ERRNO | EPERM",
            securebits_pos,
        )
        allow_pos = source.rfind("BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)")
        self.assertLess(securebits_pos, allow_pos)
        self.assertLess(deny_pos, allow_pos)

    def test_seccomp_locks_workload_dumpability_after_initial_disable(self):
        source = self._source()
        self.assertIn("#ifdef __NR_prctl", source)
        self.assertIn("offsetof(struct seccomp_data, args[0])", source)
        self.assertIn("PR_SET_DUMPABLE", source)
        self.assertIn("SECCOMP_RET_ERRNO | EPERM", source)
        prctl_pos = source.index("__NR_prctl")
        dumpable_pos = source.index("PR_SET_DUMPABLE", prctl_pos)
        allow_pos = source.index("SECCOMP_RET_ALLOW", dumpable_pos)
        self.assertLess(dumpable_pos, allow_pos)

    def test_seccomp_denies_workload_pidfd_process_control(self):
        source = self._source()
        for syscall_name in ("__NR_pidfd_open", "__NR_pidfd_send_signal"):
            self.assertIn(f"#ifdef {syscall_name}", source)
            self.assertIn(
                f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                source,
            )
        pidfd_pos = source.index("#ifdef __NR_pidfd_open")
        allow_pos = source.index("SECCOMP_RET_ALLOW", pidfd_pos)
        self.assertLess(pidfd_pos, allow_pos)

    def test_seccomp_denies_workload_capset_mutation(self):
        source = self._source()
        self.assertIn("#ifdef __NR_capset", source)
        self.assertIn(
            "BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_capset, 0, 1)",
            source,
        )
        capset_pos = source.index("#ifdef __NR_capset")
        allow_pos = source.index("BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)", capset_pos)
        self.assertLess(capset_pos, allow_pos)

    def test_workload_securebits_are_locked_before_exec(self):
        source = self._source()
        self.assertIn("#include <linux/securebits.h>", source)
        for bit in (
            "SECBIT_NOROOT",
            "SECBIT_NOROOT_LOCKED",
            "SECBIT_NO_SETUID_FIXUP",
            "SECBIT_NO_SETUID_FIXUP_LOCKED",
            "SECBIT_NO_CAP_AMBIENT_RAISE",
            "SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED",
        ):
            self.assertIn(bit, source)
        self.assertIn("PR_SET_SECUREBITS", source)
        self.assertIn("lock_workload_securebits", source)
        lock_call = source.index("if (!lock_workload_securebits()) _exit(70);")
        exec_call = source.index("execv(command[0], command);")
        self.assertLess(lock_call, exec_call)

    def test_seccomp_denies_workload_cpu_affinity_changes(self):
        source = self._source()
        self.assertIn("#ifdef __NR_sched_setaffinity", source)
        self.assertIn(
            "BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sched_setaffinity, 0, 1)",
            source,
        )
        self.assertIn("Keep CPU placement under the supervisor/cgroup boundary", source)

    def test_seccomp_denies_workload_realtime_scheduler_controls(self):
        source = self._source()
        for syscall_name in (
            "__NR_sched_setscheduler",
            "__NR_sched_setparam",
            "__NR_sched_setattr",
            "__NR_ioprio_set",
        ):
            self.assertIn(f"#ifdef {syscall_name}", source)
            self.assertIn(
                f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                source,
            )
        allow_pos = source.rfind("BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)")
        for syscall_name in (
            "__NR_sched_setscheduler",
            "__NR_sched_setparam",
            "__NR_sched_setattr",
            "__NR_ioprio_set",
        ):
            self.assertLess(
                source.index(syscall_name),
                allow_pos,
            )

    def test_securebits_initializer_has_single_definition_and_single_pre_exec_application(self):
        source = self._source()
        self.assertEqual(source.count("static int lock_workload_securebits(void)"), 1)
        run_block = source[source.index("if (init == 0)"):source.index("struct stat userns_meta")]
        self.assertEqual(run_block.count("lock_workload_securebits()"), 1)
        self.assertEqual(run_block.count("drop_workload_capabilities()"), 1)

    def test_workload_securebits_are_locked_before_capability_drop(self):
        source = self._source()
        self.assertIn("#include <linux/securebits.h>", source)
        self.assertIn("SECBIT_NOROOT_LOCKED", source)
        self.assertIn("SECBIT_NO_SETUID_FIXUP_LOCKED", source)
        self.assertIn("SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED", source)
        self.assertIn("PR_SET_SECUREBITS", source)
        self.assertIn("PR_GET_SECUREBITS", source)
        lock_pos = source.index("PR_SET_SECUREBITS")
        drop_pos = source.index("PR_CAPBSET_DROP")
        self.assertLess(lock_pos, drop_pos)

    def test_workload_capability_bounding_set_is_cleared_before_exec(self):
        source = self._source()
        self.assertIn("PR_CAPBSET_DROP", source)
        self.assertIn("PR_CAPBSET_READ", source)
        self.assertIn("CAP_LAST_CAP", source)
        self.assertIn("drop workload capability bounding set", source)
        self.assertIn("verify_workload_capability_bounding_set", source)
        drop_pos = source.index("PR_CAPBSET_DROP")
        capset_pos = source.index("SYS_capset")
        self.assertLess(drop_pos, capset_pos)
        run_block = source[source.index("static int run_namespaced("):source.index("int main(int argc")]
        self.assertLess(run_block.index("if (!verify_workload_capability_bounding_set()) _exit(70);"), run_block.index("execv(command[0], command);"))

    def test_workload_privilege_invariants_are_verified_before_exec(self):
        source = self._source()
        self.assertIn("static int verify_no_new_privs(void)", source)
        self.assertIn("PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0", source)
        self.assertIn("static int verify_workload_capabilities_dropped(void)", source)
        self.assertIn("SYS_capget", source)
        self.assertIn("data[i].effective != 0", source)
        self.assertIn("data[i].permitted != 0", source)
        self.assertIn("data[i].inheritable != 0", source)
        verify_caps_pos = source.index("if (!verify_workload_capabilities_dropped()) _exit(70);")
        verify_nnp_pos = source.index("if (!verify_no_new_privs()) _exit(70);")
        exec_pos = source.index("execv(command[0], command);")
        self.assertLess(verify_caps_pos, exec_pos)
        self.assertLess(verify_nnp_pos, exec_pos)

    def test_workload_disables_core_dumps_before_exec(self):
        source = self._source()
        self.assertIn("static int disable_workload_core_dumps(void)", source)
        self.assertIn("PR_SET_DUMPABLE, 0", source)
        self.assertIn("RLIMIT_CORE", source)
        self.assertIn("setrlimit(RLIMIT_CORE", source)
        disable_pos = source.index("if (!disable_workload_core_dumps()) _exit(70);")
        exec_pos = source.index("execv(command[0], command);")
        self.assertLess(disable_pos, exec_pos)

    def test_inherited_tty_descriptors_are_neutralized_before_landlock(self):
        source = self._source()
        self.assertIn("static int neutralize_inherited_tty_fds(void)", source)
        self.assertIn("isatty(fd) != 1", source)
        self.assertIn('open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW)', source)
        self.assertIn("dup2(null_fd, fd)", source)
        neutralize_pos = source.index("if (!neutralize_inherited_tty_fds()) return 70;")
        landlock_pos = source.index("if (!install_workload_landlock()) return 70;")
        self.assertLess(neutralize_pos, landlock_pos)

    def test_inherited_descriptors_are_closed_before_workload_exec(self):
        source = self._source()
        close_pos = source.index("if (!close_inherited_fds()) _exit(70);")
        exec_pos = source.index("execv(command[0], command);")
        self.assertLess(close_pos, exec_pos)

    def test_launcher_creates_private_network_namespace(self):
        source = self._source()
        self.assertIn("CLONE_NEWNET", source)
        self.assertIn("run_namespaced", source)


    def test_seccomp_blocks_quota_and_xattr_mutation_surface(self):
        source = self._source()
        for syscall_name in (
            "__NR_quotactl", "__NR_setxattr", "__NR_lsetxattr", "__NR_fsetxattr",
            "__NR_removexattr", "__NR_lremovexattr", "__NR_fremovexattr",
        ):
            with self.subTest(syscall=syscall_name):
                self.assertIn(f"#ifdef {syscall_name}", source)
                self.assertIn(
                    f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                    source,
                )

    def test_seccomp_blocks_host_control_and_kernel_introspection_surface(self):
        source = self._source()
        for syscall_name in (
            "__NR_sethostname", "__NR_setdomainname", "__NR_syslog", "__NR_acct",
            "__NR_adjtimex", "__NR_clock_settime", "__NR_settimeofday",
            "__NR_stime", "__NR_vhangup", "__NR_uselib", "__NR_kcmp",
            "__NR_process_mrelease", "__NR_memfd_create",
        ):
            with self.subTest(syscall=syscall_name):
                self.assertIn(f"#ifdef {syscall_name}", source)
                self.assertIn(
                    f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                    source,
                )
        control_block = source[source.index("#ifdef __NR_reboot"):source.index("#ifdef __NR_swapon")]
        self.assertIn("__NR_sethostname", control_block)
        self.assertIn("__NR_setdomainname", control_block)
        self.assertIn("__NR_memfd_create", control_block)
        self.assertIn("alternate in-memory code/data loading surface", source)

    def test_seccomp_blocks_kernel_kexec_and_introspection_surface(self):
        source = self._source()
        for syscall_name in (
            "__NR_kexec_load", "__NR_kexec_file_load", "__NR_sysfs", "__NR_lookup_dcookie",
        ):
            with self.subTest(syscall=syscall_name):
                self.assertIn(f"#ifdef {syscall_name}", source)
                self.assertIn(
                    f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                    source,
                )
        self.assertIn("Prevent loading a new kernel image", source)
        self.assertIn("exposes host kernel/device metadata", source)
        self.assertIn("host filesystem event cookies", source)

    def test_seccomp_blocks_fanotify_filesystem_monitoring_surface(self):
        source = self._source()
        for syscall_name in ("__NR_fanotify_init", "__NR_fanotify_mark"):
            with self.subTest(syscall=syscall_name):
                self.assertIn(f"#ifdef {syscall_name}", source)
                self.assertIn(
                    f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                    source,
                )
        self.assertIn("filesystem-wide event monitoring", source)
        self.assertIn("fanotify mount/filesystem watches", source)

    def test_seccomp_blocks_process_abi_personality_and_legacy_ldt_surface(self):
        source = self._source()
        for syscall_name in ("__NR_personality", "__NR_modify_ldt"):
            with self.subTest(syscall=syscall_name):
                self.assertIn(f"#ifdef {syscall_name}", source)
                self.assertIn(
                    f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                    source,
                )
        self.assertIn("disable ASLR", source)
        self.assertIn("Legacy x86 LDT manipulation", source)

    def test_seccomp_blocks_legacy_sysctl_surface(self):
        source = self._source()
        self.assertIn("#ifdef __NR_sysctl", source)
        self.assertIn(
            "BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sysctl, 0, 1)",
            source,
        )
        self.assertIn("Legacy sysctl() is a host-kernel configuration/metadata interface", source)

    def test_deny_all_network_policy_blocks_socket_syscall_surface(self):
        source = self._source()
        self.assertIn("The production profile is deny-all networking", source)
        for syscall_name in (
            "__NR_socket", "__NR_socketpair", "__NR_connect", "__NR_bind",
            "__NR_listen", "__NR_accept", "__NR_accept4", "__NR_sendto",
            "__NR_recvfrom", "__NR_sendmsg", "__NR_recvmsg", "__NR_shutdown",
            "__NR_getsockname", "__NR_getpeername", "__NR_getsockopt",
            "__NR_setsockopt", "__NR_sendmmsg", "__NR_recvmmsg",
        ):
            with self.subTest(syscall=syscall_name):
                self.assertIn(f"#ifdef {syscall_name}", source)
                self.assertIn(
                    f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                    source,
                )
        network_block = source[source.index("The production profile is deny-all networking"):source.index("BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)")]
        self.assertGreaterEqual(network_block.count("SECCOMP_RET_ERRNO | EPERM"), 18)
        self.assertIn("CLONE_NEWNET", source)


    def test_private_dev_exposes_only_supervisor_created_standard_devices(self):
        source = self._source()
        self.assertIn('mount("tmpfs", "/dev", "tmpfs"', source)
        self.assertIn("mknod(safe_devices[i].path, S_IFCHR | safe_devices[i].mode", source)
        for device in ("/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"):
            self.assertIn(f'{{"{device}"', source)
        dev_start = source.index("struct landlock_path_beneath_attr dev_rule")
        dev_block = source[dev_start:source.index("const char *writable[]", dev_start)]
        self.assertIn("LANDLOCK_ACCESS_FS_WRITE_FILE", dev_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_MAKE_CHAR", dev_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_MAKE_BLOCK", dev_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_REMOVE_FILE", dev_block)
        self.assertNotIn("LANDLOCK_ACCESS_FS_REFER", dev_block)


    def test_isolation_attestation_includes_user_namespace(self):
        source = self._source()
        self.assertIn("userns=", source)
        self.assertIn("/proc/self/ns/user", source)

    def test_runtime_attestation_reader_is_bounded_and_reads_complete_line(self):
        sandbox = (Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py").read_text(encoding="utf-8")
        self.assertIn("def _read_attestation_line(fd: int, *, max_bytes: int = 192)", sandbox)
        self.assertIn("namespace launcher closed the attestation channel early", sandbox)
        self.assertIn("namespace launcher attestation exceeds the size limit", sandbox)
        self.assertIn('newline = chunk.find(b"\\n")', sandbox)
        self.assertIn("asyncio.to_thread(_read_attestation_line, attest_read)", sandbox)
        self.assertNotIn("asyncio.to_thread(os.read, attest_read, 64)", sandbox)

    def test_runtime_attestation_is_bound_to_child_and_supervisor_namespace_identity(self):
        sandbox = (Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py").read_text(encoding="utf-8")
        self.assertIn("attestation_match = re.fullmatch(", sandbox)
        self.assertIn('"/proc/self/ns/{namespace_name}"', sandbox)
        self.assertIn('f"/proc/{process.pid}/ns/{namespace_name}"', sandbox)
        self.assertIn("workload {namespace_name} namespace is shared with the supervisor", sandbox)
        self.assertIn("workload {namespace_name} namespace attestation does not match the child", sandbox)

    def test_isolation_attestation_requires_private_cgroup_namespace(self):
        source = self._source()
        self.assertIn('stat("/proc/self/ns/cgroup"', source)
        self.assertIn("cgroupns=", source)

    def test_isolation_attestation_requires_landlock(self):
        source = self._source()
        self.assertIn("landlock=5", source)
        self.assertIn("seccomp=2 landlock=5", source)

    def test_seccomp_blocks_filesystem_wide_flush_interfaces(self):
        source = self._source()
        for syscall in ("__NR_sync", "__NR_syncfs"):
            self.assertIn(syscall, source)

    def test_seccomp_blocks_clock_adjustment_interface(self):
        source = self._source()
        self.assertIn("__NR_clock_adjtime", source)

    def test_seccomp_blocks_numa_memory_control_interfaces(self):
        source = self._source()
        for syscall in ("__NR_set_mempolicy", "__NR_mbind", "__NR_move_pages"):
            self.assertIn(syscall, source)

    def test_seccomp_blocks_complete_modern_mount_api_surface(self):
        source = self._source()
        for syscall_name in (
            "__NR_open_tree", "__NR_move_mount", "__NR_fsopen",
            "__NR_fsconfig", "__NR_fsmount", "__NR_fspick",
            "__NR_mount_setattr",
        ):
            with self.subTest(syscall=syscall_name):
                self.assertIn(f"#ifdef {syscall_name}", source)
                self.assertIn(
                    f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                    source,
                )
        self.assertIn("complete modern mount API", source)

    def test_seccomp_blocks_post_boundary_identity_mutation_surface(self):
        source = self._source()
        for syscall_name in (
            "__NR_setuid", "__NR_setgid", "__NR_setgroups",
            "__NR_setresuid", "__NR_setresgid", "__NR_setreuid",
            "__NR_setregid", "__NR_setfsuid", "__NR_setfsgid",
        ):
            with self.subTest(syscall=syscall_name):
                self.assertIn(f"#ifdef {syscall_name}", source)
                self.assertIn(
                    f"BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, {syscall_name}, 0, 1)",
                    source,
                )
        identity_block = source[source.index("#ifdef __NR_setuid"):source.index("#ifdef __NR_reboot")]
        self.assertEqual(identity_block.count("SECCOMP_RET_ERRNO | EPERM"), 9)
        self.assertIn("Keep workload identity fixed", identity_block)



if __name__ == "__main__":
    unittest.main()

    def test_runtime_attestation_requires_supervisor_release_before_exec(self):
        source = (Path(__file__).parents[1] / "native/linux/axyron_namespace_launcher.c").read_text(
            encoding="utf-8"
        )
        self.assertIn("--release-fd", source)
        self.assertIn("release_read = read(release_fd, &release_token, 1)", source)
        self.assertIn("release_token != 'G'", source)
        self.assertIn("run_namespaced(rootfs_fd, attest_fd, release_fd", source)

    def test_runner_passes_release_pipe_and_releases_only_after_attestation(self):
        source = (Path(__file__).parents[1] / "core/agent_runtime/process_sandbox.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("release_read = release_write = None", source)
        self.assertIn('"--release-fd", str(release_read)', source)
        self.assertIn("fd for fd in (gate_read, attest_write, release_read, helper_fd, rootfs_fd)", source)
        self.assertIn('os.write(release_write, b"G")', source)

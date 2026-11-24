# Linux native isolation primitives

The native Linux layer contains two deliberately separate components:

- `axyron_isolation_helper.c`: disposable namespace/filesystem/seccomp self-tests. It never launches a workload.
- `axyron_namespace_launcher.c`: workload launcher primitive. It creates user, mount, network, PID and cgroup namespaces, pivots into a caller-supplied private rootfs, detaches the host root, mounts controlled `/proc`, `/dev`, `/tmp`, `/run`, and `/work`, sets `no_new_privs`, and then executes the already-selected command.

## Security boundary

The launcher is **not setuid/setgid** and must not be installed with elevated file capabilities. The caller/supervisor remains responsible for:

1. exact command allowlisting;
2. dedicated non-root workload identity;
3. cgroup-v2 attachment before releasing the workload;
4. resource limits and cancellation;
5. constructing and validating the trusted root filesystem.

The launcher itself does not accept arbitrary host paths as workload mounts and does not expose a host filesystem bind mount after `pivot_root`.

The current launcher uses a read-only bind of the trusted rootfs plus private tmpfs mounts. It is a primitive for the Axyron runner, not a complete production sandbox. Seccomp now adds a default-allow BPF deny-list for namespace changes, mount APIs, kernel module loading, kernel instrumentation, keyring APIs, and other host-impacting syscalls. It is an additional reduction layer, not a complete syscall allowlist. Landlock now adds a filesystem object policy: the trusted root is read/execute-only and only `/tmp`, `/run`, and `/work` are writable. Device policy, rootfs population/provenance, adversarial integration testing, and network policy remain separate controls. The launcher queries the running Landlock ABI and requires ABI 5; kernels that cannot provide the required ABI fail closed instead of silently running with a weaker filesystem policy. The cgroup namespace prevents the workload from inheriting the supervisor's cgroup hierarchy view. After namespace setup, the launcher clears effective/permitted/inheritable capabilities and ambient capabilities before the final exec (using the kernel capset interface), then closes inherited file descriptors above standard I/O.

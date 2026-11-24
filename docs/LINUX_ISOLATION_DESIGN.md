# Linux Native Isolation Backend — Design Decision

## Decision status
Proposed architecture contract only. No native helper is implemented or enabled. The existing Python runner remains restricted to exact trusted allowlisted commands and must not be used for hostile-code execution.

## Goals
Provide a small Linux launcher that establishes OS isolation before executing a fixed trusted workload. It must be fail-closed, unprivileged, auditable and independent of model/task-supplied command construction.

## Rejected approaches
- Python preexec_fn: unsafe as a general isolation boundary in a multithreaded process and insufficient for namespace/mount/cgroup/seccomp setup.
- Setuid-root helper: rejected because it creates a high-impact privileged parser and installation surface.
- Path-based verify then execute: rejected due to TOCTOU replacement between integrity check and execution.
- Fallback to current runner: rejected for untrusted workloads because it silently removes the intended boundary.
- Treating preflight checks as enforcement: rejected; capability detection is not enforcement.

## Process and trust model
The installed service runs as the logged-in user. A normally installed native helper is owned by the trusted installer account, stored beneath trusted non-user-writable parent directories, and is not setuid/setgid. The helper receives a narrowly defined request over an inherited pipe or socketpair created by the trusted service. It does not accept shell commands, arbitrary environments, arbitrary mount sources, arbitrary cgroup paths or model-controlled executable paths.

The service selects a command from an administrator-controlled local registry. The request carries a registered workload identifier and bounded typed parameters only. The helper rejects unknown protocol versions, duplicate/unknown fields, overlong strings, NUL bytes, excessive counts and trailing data.

## Startup sequence
1. Service verifies helper location, parent-directory ownership/modes, file type, link count and pinned digest.
2. Service opens helper without following symlinks and retains the descriptor. Production launcher executes that same descriptor rather than reopening its pathname.
3. Service authorizes workload and creates a private IPC channel. Request is versioned, length-prefixed and bounded; no network listener is introduced.
4. Helper validates protocol, closes unrelated inherited descriptors and establishes namespaces.
5. Helper makes mount propagation private, constructs a minimal read-only runtime view and size-bounded writable scratch area. It never mounts the user's home or host secrets.
6. Helper creates or joins a delegated cgroup v2 subtree and applies CPU, memory and PID ceilings. It verifies effective limits and membership before execution.
7. Helper applies UID/GID mapping, drops capabilities, sets no_new_privs and installs reviewed seccomp policy before executing workload.
8. Helper executes the already-authorized target using descriptor-based execution where available. Target cannot replace trusted configuration or inherit service credentials.
9. Service supervises workload, enforces wall-clock/output ceilings, records lifecycle/evidence and performs bounded cleanup on cancellation/failure.

Any failed step aborts before target execution. No partial isolation and no fallback are permitted.

## Required Linux primitives
- User, mount, PID and network namespaces.
- Private mount propagation and minimal mount namespace.
- Read-only runtime filesystem plus bounded scratch tmpfs or equivalent.
- Delegated cgroup v2 subtree with cpu, memory and pids controllers.
- Seccomp-BPF with architecture validation and reviewed syscall policy.
- PR_SET_NO_NEW_PRIVS, capability drop and explicit UID/GID mapping.
- Descriptor-based executable handling and close-on-exec discipline.
- Namespace-init supervision with reliable descendant cleanup.

Availability probes are hints only. The helper must attempt each operation and validate resulting state. A probe result never substitutes for successful enforcement.

## Protocol contract
- Fixed magic and protocol version.
- Fixed-width length prefix with strict maximum request size.
- Explicit message type and workload ID; no free-form command string.
- Bounded argument count, per-argument length and total encoded size.
- Defined byte/UTF-8 semantics; reject NUL and malformed encoding.
- Reject duplicate keys, unknown mandatory fields and trailing bytes.
- Explicit response status, stage identifier and bounded diagnostic code; do not leak secrets or host paths.
- Monotonic request ID for correlation; caller cannot supply privilege or policy claims.
- Parser fuzzing and malformed/truncated/oversized-message tests.

## Build and supply chain
- Prefer a memory-safe implementation language where a supported toolchain and dependency policy permit; otherwise keep C minimal and use compiler hardening.
- Reproducible, pinned build inputs; no network access during release build.
- Compiler/linker hardening, dependency/SBOM inventory and signed release artifact.
- Helper digest comes from signed release manifest or pinned trusted installation metadata, never the same untrusted directory as the binary.
- Atomic installation/update; parent directories are not writable by service account.
- No dynamic plugin loading or runtime compilation in privileged boundary.
- Independent review of parser, namespace setup, mount construction, cgroup handling and seccomp policy.

## Acceptance tests before enabling
- Protocol fuzzing, truncation, oversized lengths, duplicate fields, invalid encodings and descriptor confusion.
- Helper/target replacement races and symlink/hardlink/parent-directory attacks.
- Confirm no host home, secrets, host network or writable host filesystem is visible.
- Confirm effective CPU, memory and PID limits under stress.
- Confirm seccomp blocks prohibited syscalls and permits only documented workload needs.
- Confirm UID/GID and capability state inside workload.
- Confirm cancellation/timeout terminate descendants, including double-fork attempts within supported namespace.
- Confirm every unavailable primitive rejects before target start.
- Test each explicitly supported distro/kernel/container/VM configuration.
- Record kernel, distro, architecture and configuration in test evidence.

## Current implementation boundary
LinuxIsolationProbe checks interfaces and cgroup/seccomp prerequisites. verify_linux_helper_artifact verifies staged file metadata and digest but does not protect parent directories or provide an execution token. RestrictedProcessRunner provides resource limits for exact allowlisted commands but does not isolate filesystem or network. These limitations remain until native launcher is implemented, reviewed and tested.


## Bounded scratch-mount primitive self-test

The disposable namespace child now mounts a 16 MiB tmpfs beneath a freshly created private temporary directory after making mount propagation private. The mount uses `nosuid`, `nodev` and `noexec`; the helper verifies the filesystem type and reported size ceiling, creates and removes a probe file, then detaches the mount and removes the directory. Any failed step rejects the self-test.

This validates that a bounded scratch filesystem can be mounted in the disposable user/mount namespace on the current host. It does **not** create a new root, hide host paths, make host mounts read-only, enforce a per-workload cgroup, install seccomp, or launch a workload. The host filesystem remains visible to the disposable test process; no claim of filesystem sandboxing is made.


## Disposable pivot_root isolation proof

The PID-namespace init performs a destructive self-test in its disposable mount namespace. It mounts a fresh 16 MiB tmpfs with `nosuid,nodev`, creates the required old-root mountpoint, invokes `pivot_root`, detaches the old root, and verifies that `/` is tmpfs and representative host paths (`/etc/passwd` and `/proc/1/root`) are absent. The init exits immediately; namespace teardown removes the temporary root.

This demonstrates an empty-root transition in a disposable namespace. It is **not a production workload root**: there is no curated runtime filesystem, read-only system mount layout, controlled device/proc mounts, descriptor allowlist, cgroup enforcement or seccomp policy. No workload is executed, and the service must not infer execution authorization from this probe. Any setup or verification failure rejects the probe.


## Disposable seccomp enforcement proof

After the empty-root pivot test, the disposable PID-namespace init installs a tiny architecture-checked seccomp-BPF filter under `no_new_privs`. The filter kills on an unexpected syscall architecture and returns `EPERM` for the native-ABI `socket` syscall; the helper then attempts that syscall and requires the kernel to deny it.

This is an enforcement self-test for filter installation and one deny action, not a production syscall policy. It does not establish a safe syscall allowlist, cover every ABI/compatibility entry point, or authorize workload execution. Unsupported build architectures fail the self-test closed. The helper still launches no workload.


## Disposable root-layout and writable-mount proof

The disposable PID-namespace init constructs a fixed empty directory skeleton (`/dev`, `/proc`, `/etc`, `/usr`, `/bin`, `/lib`, `/tmp`, `/work`, `/run`) after the empty-root pivot. It mounts independent size-bounded tmpfs filesystems at `/tmp` (4 MiB), `/work` (8 MiB) and `/run` (2 MiB), each with `nosuid,nodev,noexec`. It then remounts the root filesystem read-only, verifies the read-only flag, requires a write attempt under `/etc` to fail with `EROFS`, and verifies create/delete operations on each designated writable mount.

This remains a disposable primitive test, not a production root filesystem. It imports no runtime binaries or libraries, does not mount a controlled `/dev` or fresh `/proc`, and does not execute a workload. The fixed directory skeleton is not yet populated with a curated trusted runtime. Failure at any stage rejects the self-test.


## Delegated cgroup v2 lease manager

`core.agent_runtime.cgroup_v2` provides an initial fail-closed API for an administrator-delegated cgroup v2 subtree. It opens every path component without following symlinks, requires cpu/memory/pids controllers to be available and already enabled for child cgroups, creates a workload-named child, applies `cpu.max`, `memory.max` and `pids.max`, and reads each value back before returning a lease. It only accepts attachment of a trusted pre-exec child process and verifies membership. Cleanup refuses to remove a non-empty cgroup.

The module does not enable host controllers, create delegation, launch/supervise tasks, or provide a race-free spawn handshake. It is not yet integrated with the native helper or process runner. Regular-file unit fixtures are not substitutes for cgroupfs integration tests; isolated workload execution remains disabled.


## Hardened delegated cgroup v2 lease manager

The lease manager verifies the opened delegated directory's filesystem type
using Linux `statfs(2)` (cgroup2 magic `0x63677270`) and independently checks
`/proc/self/mountinfo` for a cgroup2 mountpoint containing the requested
delegated path. Mountinfo escape sequences are decoded and the most specific
matching mountpoint is selected. A path that merely contains cgroup-like
control filenames on an ordinary filesystem is rejected before controller
inspection or child creation.

Directory traversal remains descriptor-relative and rejects symlink
components. The manager requires cpu, memory and pids controllers to be
available and already enabled by the administrator; it never changes
`cgroup.subtree_control` or creates delegation. Configured limits are read
back before a lease is returned.

The API is deliberately named `attach_pre_exec_child`: the caller must create
a trusted child that is blocked from exec, attach and verify it, and only then
release its execution gate. The lease manager does not itself spawn a process
or implement that gate, so it must not be treated as a race-free launcher or
integrated as though it provided one.

Cleanup now attempts `rmdir` while descriptors remain open. If removal fails,
the lease retains its descriptors and can be retried; after successful removal,
each descriptor is closed independently and its state is updated. Non-empty
cgroups are never removed.

Regular-file fixtures can exercise parsing and fail-closed checks but cannot
prove kernel cgroup enforcement. A real integration test still requires a
Linux environment with an explicitly delegated cgroup v2 subtree. The runner
does not yet use this lease manager, and workload execution remains outside
the native isolation backend.


## Parent-controlled pre-exec gate and cgroup runner integration

The restricted process runner now starts its wrapper with an inherited,
close-on-exec pipe descriptor. The wrapper first applies its per-process
resource limits, then blocks reading the gate. When a delegated cgroup root is
configured, the parent creates and configures a fresh lease, attaches the
blocked wrapper PID to the child cgroup, verifies membership, and only then
writes the one-byte release token. A failed attachment closes the gate without
a release token, kills and reaps the child, and closes the lease; the approved
command is never exec'd outside the configured cgroup.

The cgroup root is an explicit local configuration input. When it is omitted,
the runner retains its existing rlimit-only behavior, but still uses the
pre-exec gate to keep process startup sequencing explicit. A configured but
unavailable or incorrectly delegated cgroup fails closed before workload
execution. The runner does not create host-wide delegation or enable
controllers.

This is a process-placement and resource-control integration, not a complete
sandbox. Filesystem and network isolation, a trusted root filesystem,
comprehensive seccomp policy, descendant containment against deliberate
cgroup migration, and native workload launch integration remain outstanding.
Tests for ordering and fail-closed attachment are authored; they have not yet
been executed in a local Linux environment.


### Cancellation-safe cgroup lease creation

Lease creation is performed in a worker thread because cgroup filesystem
operations are blocking. The await is shielded so cancellation of the calling
coroutine cannot silently abandon a still-running thread. If cancellation
arrives during creation, the runner waits for the worker result, closes any
lease it successfully created, and then propagates cancellation. Lease
creation now occurs only after the private work directory has been prepared;
pipe-creation and process-spawn failures close the lease before returning.
This protects the cgroup lifecycle from common cancellation and startup
failure paths, but does not replace kernel-level cgroup delegation and
containment validation.


## Descendant termination and cgroup-empty barrier

A delegated lease now requires the kernel's recursive `cgroup.kill` control
before it is returned. The runner uses it after the main command exits and
during timeout/cancellation cleanup, then waits for `cgroup.events` to report
`populated 0` before removing the cgroup. This prevents background descendants
from silently surviving a completed command or holding the lease open. If the
kernel lacks `cgroup.kill`, the configured cgroup runner fails before
launching a workload. If the subtree cannot become empty within the bounded
wait, cleanup reports failure and does not pretend the lease was safely removed.

This containment applies only when the administrator explicitly configures a
delegated cgroup v2 root. The runner remains an allowlisted process executor,
not a complete filesystem/network sandbox. Tests for the kernel-control
sequence are authored but have not been executed here.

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


## Implemented protocol-gate tranche (not an isolation backend)

The first native C helper source is located at `native/linux/axyron_isolation_helper.c`. It accepts exactly one bounded binary frame: magic `AXIS`, protocol version 1, message type 1, a big-endian body length, a 16-byte correlation identifier, and a length-prefixed workload identifier restricted to lowercase ASCII letters, digits, dot, underscore and hyphen. The frame is capped at 66 body bytes. Truncated frames, unknown versions/types, invalid identifiers, oversized lengths and trailing bytes are rejected.

A valid frame is still refused with exit status 78. This is intentional: the parser is not an authorization mechanism, does not resolve a workload to an executable, and does not establish namespaces, mounts, cgroups, seccomp or privilege dropping. The helper must never be installed setuid/setgid. The Python tests compile it with compiler hardening flags when a C compiler is available and verify malformed-frame rejection plus the mandatory no-execution behavior.


## Implemented unprivileged namespace self-test

The native helper now performs a short-lived namespace bootstrap self-test after validating its protocol frame. It forks a disposable child, creates an unprivileged user namespace, asks the parent to install a single-UID and single-GID mapping for the invoking account (with setgroups denied), then enters mount, network and PID namespaces. It marks mount propagation private, applies no_new_privs and verifies the PID-namespace child is PID 1. The disposable process exits without executing any workload.

The operation returns success only if every requested namespace and mapping step succeeds; unavailable namespace support returns status 78. This is a capability self-test, not a workload sandbox: no filesystem root is constructed, no cgroup limits or seccomp filter are installed, no executable descriptor is accepted, and no task is launched. The service must not interpret this result as permission to execute arbitrary code. The helper remains non-setuid and must fail closed.

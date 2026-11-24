# Restricted process execution (Linux MVP)

Axyron-Core has an explicit, opt-in subprocess runner for allowlisted executable
files. It never invokes a shell. The executable path is resolved and compared with
a local allowlist before launch. The child receives a minimal environment, a private
temporary working directory, a new process session, and OS resource ceilings for
CPU time, address space, file size, open file descriptors and core dumps. Wall-clock
timeouts, caller cancellation and combined stdout/stderr overflow terminate the
child process group.

## Security boundary and limitations

This is a **restricted process runner, not a complete sandbox**. It does not yet
provide filesystem namespace isolation, network namespace isolation, seccomp,
cgroups, Windows Job Objects, macOS sandbox profiles, or protection against a
privileged host user. A child running under the user's identity may still access
files and network resources permitted to that identity. The private working
directory is not a filesystem jail.

Do not use this MVP for malware detonation, untrusted binaries, privileged actions,
or workloads requiring network/filesystem containment. Keep it disabled unless an
operator has explicitly allowlisted the exact executable. Unsupported operating
systems fail closed rather than silently running without resource limits.

## Resource controls

ProcessLimits provides positive values for CPU seconds, address-space bytes,
maximum file size, open file descriptors, combined captured output bytes, and
wall-clock seconds. The runner applies kernel resource limits inside a short-lived
isolated Python launcher before replacing it with the target executable. The parent
does not use preexec_fn, avoiding unsafe post-fork Python work in the multithreaded
service process.

The initial `RestrictedProcessAgent` adapter now exposes fixed, locally configured
commands through the orchestrator. It requires the orchestrator's authorization
and passes the execution context's durable cancellation checker to the runner.
Task targets and task parameters are never translated into executable paths or
arguments. Each command must still match the runner's exact allowlist. The adapter
is Linux-only through the runner and is not a complete sandbox. In-process agents
remain in-process and do not receive these protections. Production adoption
requires OS-specific enforcement, adversarial tests and a reviewed policy for
exact command and environment allowlists.

## Working-directory protection

When a caller supplies `work_root`, the runner rejects a symbolic-link root,
requires the resolved path to be a directory owned by the current user, and
requires group and other permission bits to be clear. It does not silently
weaken an existing directory's permissions. Each per-run temporary directory is
created beneath that private root and explicitly set to mode `0700`. The root's
parent path and host filesystem remain outside the runner's isolation boundary.

## Process-group cleanup guarantees

Timeouts, caller cancellation, output-budget overflow and cancellation-checker
failures terminate the entire process session, not only its original leader.
Cleanup waits for the leader and drains/cancels the pipe readers and cancellation
monitor before the private temporary directory is removed. Cleanup is shielded
against a second coroutine cancellation so cancellation does not intentionally
abandon child reaping. Descendants that escape the process session, become
unkillable in kernel sleep, or exploit host-level privileges are outside this
runner's guarantees; this is not a substitute for namespaces, cgroups or a VM.

## Bounded process concurrency

The runner has a process-wide `max_concurrent_processes` limit (default: two).
A caller waiting for a slot has not spawned a child; cancelling that queued
coroutine therefore cannot launch the configured command later. The limit is
per runner instance, not a host-wide quota or per-agent fairness mechanism.

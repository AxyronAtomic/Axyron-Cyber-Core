# Linux isolation readiness and enforcement boundary

The existing `RestrictedProcessRunner` is a resource-limited subprocess runner,
not a security sandbox. Do not use it for malware detonation, hostile executables,
or workloads requiring filesystem/network containment.

## Read-only host capability preflight

`core.agent_runtime.linux_isolation.LinuxIsolationProbe` inspects exposed user,
mount, PID and network namespace interfaces; cgroup v2; the required `cpu`,
`memory` and `pids` controllers; and seccomp's `kill_process` and `errno`
actions. It can inspect a pre-provisioned delegated cgroup directory by passing
its path through `cgroup_path`. The probe verifies that the directory is
writable and exposes `cgroup.procs` and `cgroup.subtree_control`, without
writing to it. An injectable filesystem root supports deterministic unit tests.

Mountinfo and filesystem checks reduce false positives from fabricated cgroup files, path traversal and symlink redirection. They still cannot establish effective write permissions or prove kernel enforcement. These checks are only a static preflight. Directory mode/access checks do not
prove that cgroup controller activation or child creation will succeed under
the service's actual credentials, and the probe does not attempt namespace
creation, mount operations, cgroup writes or seccomp installation. A positive
result is **not proof of isolation**.

## Fail-closed contract

Readiness remains false until a reviewed enforcement backend is actually
installed and explicitly represented as enforced. `require_linux_isolation`
rejects execution while any prerequisite is missing or the backend is absent.
The current restricted runner is not silently upgraded or described as isolated.

## Required backend work

Before enabling hostile-code execution, implement and independently review a
small privilege-transition helper that establishes user/mount/PID/network
namespaces, a private mount layout, read-only host mounts, private writable
scratch storage, cgroup v2 limits, seccomp policy and privilege dropping before
executing a fixed command. The parent must verify helper identity, configuration
integrity and exit status. Missing kernel features, delegated controllers,
permissions or helper integrity must cause refusal, never fallback to the
current runner.

Do not solve this with a privileged setuid helper or Python `preexec_fn`.
Do not assume that an existing namespace path means namespace creation is
permitted. The application must not rewrite host-wide kernel settings.

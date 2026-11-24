# Linux isolation readiness and enforcement boundary

The existing `RestrictedProcessRunner` is a resource-limited subprocess runner,
not a security sandbox. Do not use it for malware detonation, hostile executables,
or workloads requiring filesystem/network containment.

## Read-only host capability preflight

`core.agent_runtime.linux_isolation.LinuxIsolationProbe` inspects exposed user,
mount, PID and network namespace interfaces, cgroup v2 controller files, and the
seccomp action interface. Missing interfaces are reported as blockers. An
injectable filesystem root makes these checks deterministic in unit tests.

A positive probe is **not proof that the service can create or configure these
facilities**. It does not test namespace creation, mount permissions, cgroup
delegation/controller writes, seccomp filter installation, privilege dropping,
or resistance to escape. These require an enforcement helper and active
integration/adversarial tests on each supported kernel and deployment profile.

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

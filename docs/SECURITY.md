# Security Policy

## Mandatory invariants
1. Deny by default; least privilege for every agent and integration.
2. Authenticate identity and authorize each action at execution time.
3. Grant explicit, scoped capabilities; no wildcard tool access by default.
4. Keep secrets out of prompts, logs, events, evidence exports and training datasets. Pass references, not values.
5. Require human approval for destructive, external-impacting or privilege-changing actions.
6. Validate tool/MCP inputs and outputs; treat all external content as untrusted.
7. Record privileged decisions and actions with correlation IDs and tamper-evident audit metadata.
8. Isolate agent workloads and constrain filesystem, network, CPU and memory.
9. Checkpoint data must be versioned, integrity-checked and safe to resume.
10. Security controls cannot be overridden by agent instructions or tool output.
11. Operational logs, incidents and customer data are not training data by default.
12. Training exports require classification, minimization, sanitization, provenance, usage-rights checks, quality validation and explicit approval.
13. Reject or quarantine attacker-controlled, poisoned, unverified or improperly licensed examples.
14. Keep dataset lineage, hashes, approvals, retention and deletion/correction records auditable.
15. Dataset submission and model training are separate operations; model promotion requires evaluation and approval.
16. Local installation must use OS-appropriate filesystem permissions and protected credential storage.
17. Local installation must not expose a public inbound listener by default; platform communication is outbound over authenticated TLS. The multiuser server platform is a separate application (`core/server/`) published only through the reviewed TLS edge with the boundaries in `docs/ARCHITECTURE.md` and `docs/SERVER_DEPLOYMENT.md`; the local loopback service must never be exposed publicly.
18. Installation, updates and uninstall must verify package integrity and preserve or erase user data only according to an explicit user choice.
19. Local security controls and safe shutdown must continue to work if Axyron Platform is unreachable.

## Vulnerability reporting
Do not publish exploit details or secrets in public issues. Report suspected vulnerabilities privately to the repository maintainers with reproduction steps and impact.

## Authorized testing
Red-team and scanning modules may only target systems for which the operator has explicit authorization and a defined scope.

20. An agent cannot grant itself retry authority. Automatic retries require both an idempotency declaration in its manifest and an explicit local orchestrator allowlist entry for that exact agent ID; retries remain disabled by default.


21. Cancellation is cooperative and durably recorded. A task is marked cancelled only after the agent acknowledges the request; a cancellation request must never be represented as proof that an external process or side effect has stopped.


22. The Linux subprocess runner is a restricted execution primitive, not a complete sandbox. It must not be used for malware detonation or untrusted binaries until filesystem/network isolation and adversarial validation exist. Unsupported platforms must fail closed.

23. When cgroup v2 enforcement is enabled, workloads must execute under a dedicated non-root UID/GID distinct from the local supervisor identity. The supervisor retains cgroup-management authority; the workload must not share that identity. This is required for cgroup v2 delegation containment: a non-root writer must have permission on both the destination cgroup and the common ancestor of the source and destination before migration is accepted.


24. Linux namespace isolation may be enabled only by a trusted local supervisor using the native namespace launcher. The launcher must run as root, map a dedicated non-root workload UID/GID into a new user namespace, create private mount/network/PID namespaces, pivot into a pre-provisioned private trusted rootfs, detach the host root, mount only controlled /proc, /dev, /tmp, /run and /work filesystems, apply no_new_privs, and exec only the command already approved by the Core allowlist. The launcher is not setuid/setgid and must fail closed if the rootfs or launcher is not private.

25. A namespace-isolated workload must not receive host filesystem paths merely because they were used to resolve an allowlisted executable. The executable and its required libraries/interpreter must exist inside the trusted rootfs. Host filesystem access is not granted by bind-mounting arbitrary paths into the workload.

26. The native namespace launcher is a filesystem/process isolation primitive, not the complete security boundary. cgroup v2 resource enforcement, seccomp policy, capability reduction, device policy, adversarial validation and platform-specific hardening remain mandatory layers before production malware detonation or hostile binary execution is authorized.

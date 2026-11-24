# Axyron-Core Threat Model

## Status and scope
Initial product-level threat model for the local cybersecurity engine. It covers the local service, GUI/CLI, agent runtime, model/API boundary, tool execution, operational memory, evidence and dataset export. This is a design baseline, not a certification or proof of mitigation.

## Security objectives
1. Protect the host and user data when agents, model responses, documents, repositories, alerts or tool output are malicious.
2. Ensure model output cannot grant authority or select arbitrary executable commands, arguments, paths or network targets.
3. Require independent policy authorization for every privileged action and preserve an auditable decision trail.
4. Confine untrusted workloads with OS-enforced resource, filesystem, process and network boundaries; fail closed if any required control is unavailable.
5. Protect credentials, task state, checkpoints, evidence and datasets against unauthorized access, tampering and disclosure.
6. Keep the local service private by default and make outbound platform communication authenticated, encrypted and bounded.
7. Prevent unreviewed operational data from becoming training data.

## Assets
- Host OS, user files, processes, network identity and availability.
- Local API authentication material and OS-protected secrets.
- Policy, identity, permission and trusted tool configuration.
- Task state, cancellation records, checkpoints and event history.
- Evidence, findings, case data and security telemetry.
- Platform API credentials, model requests/responses and dataset export packages.
- Integrity pins, signed releases, helper binaries and update metadata.

## Trust boundaries

| Boundary | Untrusted input | Required control |
|---|---|---|
| GUI/CLI to local service | Local processes, malformed requests, replay | Loopback-only listener, client authentication, authorization, schema validation, rate limits and audit |
| Model/API to orchestrator | Model text, plans and tool suggestions | Treat as data; strict schemas; independently authorize every action |
| Agent to tool gateway | Agent arguments and task parameters | Fixed local registry, per-tool schemas/scopes, policy decision before invocation |
| Tool process to host | Executable behavior, descendants, file/network access | OS-enforced isolation, resource limits, least privilege and bounded I/O; fail closed |
| Files to model/agent | Prompt injection, poisoned content, secrets | Provenance labels, content isolation, secret redaction; retrieved content has no authority |
| Runtime data to dataset export | PII, credentials, customer data, attacker examples | Classification, minimization, sanitization, provenance/rights, quality checks and human approval |
| Core to Axyron Platform | Credentials, inference and approved datasets | TLS, authenticated/versioned API, scoped credentials, bounded retries, audit and explicit export approval |
| Update source to installed code | Compromised package, rollback, path substitution | Signed artifacts, pinned trust roots, anti-rollback, atomic update and verified ownership/modes |

## Adversaries and abuse cases
- A malicious or compromised agent attempts command injection, privilege escalation, persistence, data theft or resource exhaustion.
- Prompt-injected repositories, tickets, emails, webpages, alerts or files attempt to override policy or exfiltrate secrets.
- A compromised local process attempts privileged service calls or GUI/CLI impersonation.
- Malicious tool output attempts to poison memory, evidence, retrieval indexes or future training datasets.
- A compromised dependency, build pipeline, release artifact or update channel attempts code substitution.
- A remote attacker attempts to reach the local service, abuse outbound connections or exploit model/API responses.
- A local user or tenant attempts to read another user's tasks, secrets or evidence.

## Assumptions and non-goals
- Initial release is single-user unless multi-user isolation is separately designed and validated.
- Host kernel, boot chain and administrator/root account are trusted. A host administrator can generally inspect or alter a local process; protection against a fully compromised host is not claimed.
- Kernel vulnerabilities and hardware side channels are residual risks outside the initial sandbox guarantee.
- Current Linux subprocess runner is an exact-allowlist, resource-limited MVP, not a hostile-code sandbox; it does not isolate filesystem or network access.
- Current Linux isolation probe and helper digest verifier are preflight/integrity checks only. They do not create namespaces, enforce cgroups/seccomp or authorize execution.
- Windows, macOS and BSD isolation are not implied by Linux controls.
- Malware detonation, arbitrary binaries, unrestricted shell access and internet-facing control endpoints are prohibited until dedicated controls are implemented and validated.

## Required security invariants
1. Deny by default: absent, ambiguous, stale or failed authorization means deny.
2. No model authority: model output never grants permissions or changes trusted configuration.
3. No input-to-argv path: task/model fields never become executable paths or command arguments.
4. No unsafe fallback: unavailable/partial isolation never falls back to the current runner for untrusted workloads.
5. Least privilege: helper and workload run without setuid/setgid-root; workload retains no unnecessary privilege.
6. No verify-then-reopen: the verified executable object must be the same object executed.
7. Contain descendants: timeout, cancellation and output overflow terminate the workload tree within the documented boundary.
8. Bound resources: CPU, memory, process count, descriptors, disk writes, output, wall time and network access need enforceable ceilings.
9. No implicit replay: interrupted/cancelled tasks are not automatically replayed when side effects may have occurred.
10. No raw-data training export: export requires classification, sanitization, provenance and explicit approval.

## Linux isolation acceptance gates
A Linux backend is not production-ready until all gates are implemented and independently tested:
- Small native launcher with versioned, length-bounded protocol; no shell parsing or arbitrary helper options.
- Trusted installation directories with verified ownership and non-writable parent components.
- Open, verify and execute the same helper/target file descriptors; descriptor-based execution where supported.
- User, mount, PID and network namespaces; private mount propagation; no host network by default.
- Minimal read-only runtime view and size-bounded scratch filesystem; no host home/secrets mounts.
- Delegated cgroup v2 CPU, memory and PID controls, with verified placement before target execution.
- Reviewed seccomp policy installed before target execution, including architecture checks.
- Capability drop, no_new_privs, controlled UID/GID mappings and closed inherited descriptors.
- Parent-death handling, process-tree cleanup, bounded logs and cancellation semantics.
- Fail-closed behavior for every missing namespace, mount, cgroup, seccomp or credential transition.
- Adversarial integration tests on supported kernels/distributions, including namespace-disabled and read-only cgroup environments.
- Documented residual-risk review; no claim of protection against kernel compromise.

## Data handling
Operational state, evidence, retrieval knowledge and training candidates remain separate data classes. Every export candidate needs source/provenance, collection time, classification, tenant scope, rights/consent basis, sanitization status, integrity hash, retention policy and approval record. Secrets and personal/customer data are excluded or removed before export. Platform receipt does not imply training or model promotion.

## Review checklist
- [ ] Validate assumptions against deployment and user model.
- [ ] Assign owners and severity to each threat.
- [ ] Review local IPC authentication and OS-specific client identity.
- [ ] Review secret storage, audit tamper resistance and evidence retention.
- [ ] Complete native Linux isolation and adversarial tests.
- [ ] Define Windows/macOS isolation designs before claiming support.
- [ ] Review dataset poisoning, deletion and tenant-boundary controls.
- [ ] Conduct independent security review before production release.

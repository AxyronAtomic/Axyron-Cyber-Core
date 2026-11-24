# Axyron-Core

Axyron-Core is an independent autonomous engine dedicated exclusively to cybersecurity. It is not the general-purpose core for other AXYRON ATOMIC projects.

## Responsibility split
- **Axyron Platform** connects to and manages the AI model, then exposes model inference through a secured API.
- **Axyron-Core** owns cybersecurity orchestration, specialist agents, memory and task state, security tools, policies, controlled execution, evidence and audit.
- **The model does not authorize actions.** Axyron-Core validates model output and independently checks policy and permissions before every tool action.

## Runtime and deployment
- Primary implementation language: Python 3.12.
- Axyron-Core is deployed independently from Axyron Platform.
- The hosting target has not yet been selected.
- Model access is through the versioned Axyron Platform API. An internal provider interface will isolate the rest of the core from platform-specific API details.

## Canonical layout
- `core/`: orchestrator, agent runtime, policy, identity, permissions, secrets, audit, evidence and event bus.
- `security/`: SOC, threat hunting, incident response, malware, red/blue team, DevSecOps, MCP and agent security.
- `integrations/`: Axyron Platform API, GitHub, Docker, Kubernetes, Linux, cloud and security tools.
- `tests/`: security, agents, permissions, MCP and resilience.
- `docs/`: architecture and security policy.
- `config/`: example deny-by-default policy.
- `Makefile`, `bootstrap_repo.sh`, `.github/workflows/ci.yml`: local checks, bootstrap and CI.

## Controlled execution path
`Authorized Request → Identity → Policy → Context → Axyron Platform Model API → Validated Plan → Permission Check → Tool Gateway → Execution → Evidence → Audit`

Deny by default, least privilege, scoped capabilities, and human approval for high-impact operations. Secrets must never be exposed in prompts or logs.

## Getting started
Run `bash bootstrap_repo.sh` and then `make check` using Python 3.12.

The repository currently establishes the initial scaffold. The implementation sequence and completion criteria are tracked in [ROADMAP.md](ROADMAP.md).

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Security](docs/SECURITY.md)
- [Development roadmap](ROADMAP.md)

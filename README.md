# Axyron-Core

Security and agent orchestration core for Axyron Atomic.

## Canonical layout
- `core/`: orchestrator, agent runtime, policy, identity, permissions, secrets, audit, evidence and event bus.
- `security/`: SOC, threat hunting, incident response, malware, red/blue team, DevSecOps, MCP and agent security.
- `integrations/`: GitHub, Docker, Kubernetes, Linux, cloud and security tools.
- `tests/`: security, agents, permissions, MCP and resilience.
- `docs/`: architecture and security policy.
- `config/`: example deny-by-default policy.
- `Makefile`, `bootstrap_repo.sh`, `.github/workflows/ci.yml`: local checks, bootstrap and CI.

## Security path
`Agent → Identity → Policy → Permission → Tool/MCP Gateway → Execution → Evidence → Audit → Verification`

Deny by default, least privilege, explicit capabilities, and human approval for destructive or externally impactful operations. Secrets are referenced, not exposed in prompts or logs.

## Getting started
Run `bash bootstrap_repo.sh` and then `make check` (Python 3.12+).

The repository currently establishes the canonical scaffold. Runtime implementation and executable validation remain tracked in ROADMAP.md.

## Docs
- [Architecture](docs/ARCHITECTURE.md)
- [Security](docs/SECURITY.md)
- [Roadmap](ROADMAP.md)

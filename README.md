# Axyron-Core

Axyron-Core is an independent cybersecurity platform. Its scope is exclusively cybersecurity: threat detection, security analysis, authorized testing, defensive operations, incident response, and auditable security automation.

It is **not** the central controller or general-purpose core for the other AXYRON ATOMIC projects.

## Runtime and integration
- **Primary implementation language:** Python 3.12.
- **Deployment:** independent of this GitHub repository and not fixed to a hosting environment yet.
- **Platform connection:** Axyron-Core will integrate with Axyron Platform through a secured, versioned API. The platform connection is an integration boundary; it does not change Axyron-Core's independent cybersecurity mission.
- API authentication, authorization, request validation, rate limits, audit correlation and versioning must be enforced before production integration.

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
Run `bash bootstrap_repo.sh` and then `make check` using Python 3.12.

The repository currently establishes the canonical scaffold. Runtime implementation, API contract and executable validation remain tracked in ROADMAP.md.

## Docs
- [Architecture](docs/ARCHITECTURE.md)
- [Security](docs/SECURITY.md)
- [Roadmap](ROADMAP.md)

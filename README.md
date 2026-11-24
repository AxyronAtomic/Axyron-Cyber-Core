# Axyron-Core

Axyron-Core is an independent autonomous engine dedicated exclusively to cybersecurity. It is not the general-purpose core for other AXYRON ATOMIC projects.

## Responsibility split
- **Axyron Platform** connects to and manages the AI model, exposes model inference through a secured API, and owns dataset storage and model training/fine-tuning operations.
- **Axyron-Core** owns cybersecurity orchestration, specialist agents, operational memory, security tools, policies, controlled execution, evidence, audit and preparation of approved cybersecurity training datasets.
- **The model does not authorize actions.** Axyron-Core validates model output and independently checks policy and permissions before every tool action.
- **Training data is not uploaded automatically.** Core classifies, sanitizes, checks provenance and usage rights, labels and obtains approval before submitting curated datasets to Axyron Platform.

## Runtime and installation
- Primary implementation language: Python 3.12.
- **Installation target: the user's own computer.** Axyron-Core runs locally on the user's machine, not hosted inside Axyron Platform.
- Axyron-Core connects outbound to Axyron Platform over secured APIs for model inference and separately approved dataset submission.
- The local installation must not require publicly exposing an inbound service port by default.
- User experience: graphical control application + CLI, both controlling a local background service.
- The local control service binds to loopback only by default; its initial health endpoint is read-only.
- The supported operating systems, GUI framework, installer format and minimum hardware requirements will be specified during deployment engineering.
- Model inference and approved dataset exchange use separate, versioned Axyron Platform API contracts.

## Data lifecycle
Operational logs, incidents and evidence remain operational data by default. Approved retrieval knowledge can be used as context without changing model weights. Only curated, sanitized and authorized examples can enter a training dataset. Axyron Platform manages dataset storage, training jobs, model evaluation and model promotion.

## Canonical layout
- `core/`: orchestrator, agent runtime, policy, identity, permissions, secrets, audit, evidence and event bus.
- `security/`: SOC, threat hunting, incident response, malware, red/blue team, DevSecOps, MCP and agent security.
- `integrations/`: Axyron Platform APIs, GitHub, Docker, Kubernetes, Linux, cloud and security tools.
- `tests/`: security, agents, permissions, MCP and resilience.
- `docs/`: architecture and security policy.
- `config/`: example deny-by-default policy.
- `Makefile`, `bootstrap_repo.sh`, `.github/workflows/ci.yml`: local checks, bootstrap and CI.

## Controlled execution path
`Authorized Local Request → Identity → Policy → Context → Axyron Platform Model API → Validated Plan → Permission Check → Local Tool Gateway → Execution → Evidence → Audit`

Deny by default, least privilege, scoped capabilities, and human approval for high-impact operations. Secrets must never be exposed in prompts, logs or training datasets.

## Getting started
Run `bash bootstrap_repo.sh` and then `make check) using Python 3.12. This is the developer bootstrap, not yet a finished end-user installer.

The runtime foundation now includes typed task contracts, an event bus, agent interface, bounded orchestrator, fail-closed authorization contract, in-memory state adapter, and a loopback-only read-only health service. Durable persistence, production policy integration, GUI, packaging and full installer are still pending. The implementation sequence and completion criteria are tracked in [ROADMAP.md](ROADMAP.md).

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Security](docs/SECURITY.md)
- [Development roadmap](ROADMAP.md)

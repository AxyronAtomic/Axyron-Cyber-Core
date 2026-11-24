# Axyron-Core Architecture

## Design
Axyron-Core is the governed execution and security foundation for Axyron Atomic. The core owns orchestration, agent lifecycle, identity, authorization, policy, secrets boundaries, events, state, evidence and audit. Domain security agents and external integrations remain adapters/modules outside the kernel.

## Execution path
`Agent → Identity → Policy → Permission → Tool/MCP Gateway → Execution → Evidence → Audit → Verification`

Every action is denied by default until identity, capability, target scope and policy have been validated. High-impact actions require explicit approval. Agents never receive unrestricted credentials or direct access to arbitrary tools.

## Module ownership
- `core/orchestrator`: job coordination, scheduling and lifecycle.
- `core/agent_runtime`: isolated agent execution and lifecycle contracts.
- `core/policy_engine`: policy evaluation; deny by default.
- `core/identity`, `permissions`: identities, roles, capabilities and authorization.
- `core/secrets`: secret references and controlled retrieval; never log secret values.
- `core/event_bus`: typed internal events.
- `core/audit`, `evidence`: append-oriented audit trail and verifiable artifacts.
- `security/`: SOC, hunting, response, malware analysis, authorized red/blue team, DevSecOps and agent/MCP security.
- `integrations/`: adapters for GitHub, Docker, Kubernetes, Linux, cloud and security tools.

## Reliability
Long-running jobs must persist state through checkpoints, use bounded retries with backoff, and resume only from validated checkpoints. Events and audit records must carry correlation IDs. State transitions must be explicit and idempotent where possible.

## Trust boundaries
Treat prompts, tool output, repository content, external alerts and MCP responses as untrusted input. Validate schemas and scope at every boundary. Red-team operations are restricted to explicitly authorized targets.

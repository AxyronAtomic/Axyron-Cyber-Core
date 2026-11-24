# Axyron-Core Architecture

## Mission and ownership
Axyron-Core is an independent platform dedicated exclusively to cybersecurity. It provides threat detection and hunting, security analysis, malware analysis, authorized security testing, defensive operations, incident response and auditable security automation.

Axyron-Core is **not** the general-purpose central core or orchestrator for other AXYRON ATOMIC projects. It owns its cybersecurity domain, security agents, policies, evidence and execution controls.

## Runtime and deployment boundary
- Primary implementation language: **Python 3.12**.
- The service is designed to be deployed independently from the Axyron Platform and from this source repository.
- The final hosting environment is intentionally deployment-neutral at this stage; do not couple the runtime to a specific VPS, cloud provider or host.
- Axyron Platform connects to Axyron-Core through a secured, versioned API. The API is an integration boundary, not a transfer of security-kernel authority to the platform.

## Platform API principles
The API contract must define versioning, authentication, authorization scopes, request/response schemas, idempotency for state-changing requests, rate limits, timeouts, error semantics and correlation IDs.

Every API request is untrusted input. Validate identity, caller permissions, target scope and policy before executing a cybersecurity action. Return only the minimum result and evidence metadata needed by the caller; never expose secrets, internal credentials or unrestricted tool access. Record security-relevant requests and outcomes in the audit trail.

The platform integration must fail closed: unavailable authentication, invalid scopes, malformed requests or policy-service failures must never grant execution. High-impact or destructive operations require explicit approval according to policy.

## Execution path
`Agent → Identity → Policy → Permission → Tool/MCP Gateway → Execution → Evidence → Audit → Verification`

Every action is denied by default until identity, capability, target scope and policy have been validated. Agents never receive unrestricted credentials or direct access to arbitrary tools.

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
- `integrations/axyron_platform_api` (planned): authenticated API adapter/client for the Axyron Platform boundary; it must not bypass core authorization or policy checks.

## Reliability
Long-running jobs must persist state through checkpoints, use bounded retries with backoff, and resume only from validated checkpoints. Events and audit records must carry correlation IDs. State transitions must be explicit and idempotent where possible.

## Trust boundaries
Treat prompts, tool output, repository content, external alerts, API payloads and MCP responses as untrusted input. Validate schemas and scope at every boundary. Red-team operations are restricted to explicitly authorized targets.

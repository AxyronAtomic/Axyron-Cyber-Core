# Axyron-Core Architecture

## Mission and ownership

Axyron-Core is an independent engine dedicated exclusively to cybersecurity: threat detection, security analysis, vulnerability assessment, malware analysis, authorized testing, defensive operations, incident response and auditable security automation.

It is not the general-purpose core or central controller for other AXYRON ATOMIC projects.

## Responsibility split

### Axyron Platform
- Connects to and manages the AI model.
- Exposes model inference to Axyron-Core through a secured, versioned API.
- Owns the model-provider connection and platform-side model configuration.

### Axyron-Core
- Owns cybersecurity task planning and orchestration.
- Runs specialist security agents and manages their lifecycle.
- Owns cybersecurity memory, task state, case history and evidence.
- Selects and invokes approved tools through controlled gateways.
- Enforces identity, authorization, policy, approvals and execution limits.
- Verifies results and records auditable evidence.

The model supplies inference, not authority. Model output, plans, tool suggestions and generated arguments are untrusted until validated by Axyron-Core. No model response can bypass the security kernel or directly execute a tool.

## Runtime and deployment boundary
- Primary implementation language: **Python 3.12**.
- Axyron-Core is deployed and operated independently from Axyron Platform.
- The hosting environment is intentionally undecided; do not couple the runtime to a specific VPS, cloud provider or host.
- Axyron Platform and Axyron-Core communicate through a secured API. Loss of that API may suspend model-dependent operations, but must not disable local policy enforcement, audit integrity or safe shutdown.

## Model API boundary
Implement a versioned API client and an internal model-provider interface. The API contract must specify authentication, authorization scopes, request/response schemas, context limits, timeouts, retries, rate limits, streaming/asynchronous behavior where supported, error semantics and correlation IDs.

Keep the platform-specific API adapter separate from agent and orchestration logic. Normalize provider responses into internal types so model changes behind Axyron Platform do not require rewriting agents or the core runtime.

Treat all model responses as untrusted input. Validate structured outputs against schemas, enforce context and resource budgets, redact secrets, and record safe metadata for observability. Never place credentials or unrestricted tool access in model prompts.

## Autonomous cybersecurity execution loop
1. Receive a cybersecurity task from an authorized caller.
2. Authenticate the caller and resolve scope and permissions.
3. Assemble relevant case context and approved security knowledge.
4. Request model inference through the Axyron Platform API when needed.
5. Convert the proposed plan into validated, policy-checked actions.
6. Require human approval when risk policy demands it.
7. Execute approved actions through isolated tool/MCP gateways.
8. Collect results, evidence and provenance.
9. Evaluate outcomes and continue, revise or stop within bounded limits.
10. Return a report and evidence references through the API; append audit events.

## Execution and trust path
`Authorized Request → Identity → Scope/Policy → Context → Model API → Validated Plan → Permission Check → Tool Gateway → Execution → Evidence → Audit → Report`

Every action is denied by default until identity, capability, target scope and policy have been validated. Agents never receive unrestricted credentials or direct access to arbitrary tools.

## Module ownership
- `core/orchestrator`: task coordination, scheduling, delegation and lifecycle.
- `core/agent_runtime`: isolated agent execution and lifecycle contracts.
- `core/policy_engine`: policy evaluation; deny by default.
- `core/identity`, `permissions`: identities, roles, capabilities and authorization.
- `core/secrets`: secret references, controlled retrieval and redaction.
- `core/event_bus`: typed internal events.
- `core/audit`, `evidence`: append-oriented audit trail and verifiable artifacts.
- `security/`: SOC, hunting, response, malware analysis, authorized red/blue team, DevSecOps and agent/MCP security.
- `integrations/axyron_platform_api` (planned): model API client and platform adapter; it must not bypass core authorization or policy checks.
- `integrations/`: adapters for GitHub, Docker, Kubernetes, Linux, cloud and security tools.

## Memory and context
Axyron-Core owns task state, case history, checkpoints and cybersecurity knowledge retrieval. It assembles only relevant, authorized context for model requests, applies retention/access rules, and tracks source provenance. Memory is not an authority source: retrieved content is untrusted and must be validated like other input.

## Reliability and safety
Long-running jobs must persist state through checkpoints, use bounded retries with backoff, enforce timeouts and support cancellation. Events and audit records must carry correlation IDs. State transitions must be explicit and idempotent where possible. API or model failures must fail safely; they must never relax authorization.

## Trust boundaries
Treat prompts, model output, tool output, repository content, external alerts, API payloads and MCP responses as untrusted input. Validate schemas and scope at every boundary. Red-team operations are restricted to explicitly authorized targets.

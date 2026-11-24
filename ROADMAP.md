# Axyron-Core Roadmap

## Phase 0 — Foundation
- [x] Repository created
- [x] Canonical directory structure defined
- [x] Architecture documented
- [x] Security boundaries documented
- [x] Example deny-by-default policy added
- [x] Bootstrap script and Makefile added
- [ ] Threat model review
- [ ] Contribution and coding standards

## Phase 1 — Core Runtime
- [ ] Agent lifecycle and runtime contracts
- [ ] Typed event bus
- [ ] Job execution and orchestration
- [ ] Durable state management
- [ ] Integrity-checked checkpoint/resume
- [ ] Bounded retry/backoff and failure policies

## Phase 2 — Security Kernel
- [ ] Identity and authentication
- [ ] RBAC/ABAC
- [ ] Deny-by-default policy engine
- [ ] Capability-based permissions
- [ ] Secrets boundary
- [ ] Append-only audit events
- [ ] Evidence store and integrity verification
- [ ] Risk scoring and approval workflow

## Phase 3 — Tool/MCP Security
- [ ] Tool and MCP registries
- [ ] Explicit allow/deny policies and target scopes
- [ ] Input/output validation
- [ ] Prompt/tool injection defenses
- [ ] Tool provenance
- [ ] Sandboxed execution

## Phase 4 — Security Agents
- [ ] SOC and threat-hunting agents
- [ ] Incident-response agent
- [ ] Malware-analysis agent
- [ ] Authorized red-team agent
- [ ] Blue-team agent
- [ ] DevSecOps agent
- [ ] MCP/agent-security agents

## Phase 5 — Integrations
- [ ] GitHub and Linux/VPS
- [ ] Docker and Kubernetes
- [ ] Cloud
- [ ] Security scanners
- [ ] SIEM/SOAR and threat intelligence

## Phase 6 — Verification
- [ ] Unit and integration tests
- [ ] Security regression suite
- [ ] Permission and MCP tests
- [ ] Resilience and checkpoint recovery tests
- [ ] Agent isolation tests
- [ ] End-to-end validation

## Phase 7 — Production
- [ ] Observability and runbooks
- [ ] Backup/recovery and key rotation
- [ ] Signed releases and SBOM
- [ ] Dependency scanning and deployment hardening

## Definition of done
A feature is complete only when implementation, tests, security controls, auditability, documentation and rollback/recovery are validated. Scaffold presence does not count as runtime implementation.

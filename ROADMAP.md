# Axyron-Core Development Roadmap

## Product definition

Axyron-Core is an independent, autonomous cybersecurity engine. It is not the general-purpose core for AXYRON ATOMIC projects.

Axyron Platform owns the connection to and management of the AI model, and provides model inference to Axyron-Core through a secured API. Axyron-Core owns cybersecurity workflows, orchestration, agents, operational memory, tools, policy enforcement, controlled execution, evidence and the production of curated cybersecurity data.

Axyron-Core must also be able to send approved, curated cybersecurity information and training examples to Axyron Platform for storage, dataset management, evaluation and future model training or fine-tuning. **Sending data does not itself train the model**: Axyron Platform owns the training pipeline and model lifecycle. Core must never upload raw operational data automatically.

The model proposes and reasons; **Axyron-Core remains the authority that validates, authorizes and controls every tool action**. Model output is untrusted until validated.

**Implementation language:** Python 3.12  
**Model inference and training destination:** Axyron Platform API  
**Deployment:** Axyron-Core runs independently; hosting target will be selected later.

---

## Phase 0 — Product foundation and architecture
- [x] Repository created
- [x] Canonical directory structure defined
- [x] Python 3.12 selected as primary implementation language
- [x] Independent cybersecurity mission defined
- [x] Axyron Platform selected as model inference and data/training platform boundary
- [x] Independent deployment boundary established
- [x] Initial architecture and security documentation added
- [x] Example deny-by-default policy added
- [x] Bootstrap script and Makefile added
- [ ] Threat model review
- [ ] Coding standards and contribution rules

## Phase 1 — Core Runtime and agent operating system
- [ ] Agent contracts, lifecycle and isolated runtime
- [ ] Typed internal event bus
- [ ] Task/job model, scheduler and orchestrator
- [ ] Agent registry, discovery and capability declarations
- [ ] Task planning, delegation and controlled hand-offs
- [ ] Durable state and task history
- [ ] Integrity-checked checkpoints and resume
- [ ] Bounded retries, timeouts, cancellation and failure handling
- [ ] Concurrency limits and resource budgets

## Phase 2 — Security Kernel and trust controls
- [ ] Identity and authentication
- [ ] RBAC/ABAC authorization
- [ ] Deny-by-default policy engine
- [ ] Capability-based permissions and scoped targets
- [ ] Secrets management and redaction
- [ ] Append-only audit trail
- [ ] Evidence storage, hashes and integrity verification
- [ ] Risk classification and human-approval workflow
- [ ] Isolation boundaries and safe execution defaults

## Phase 3 — Axyron Platform model API
- [ ] Define and version the Axyron Platform inference API contract
- [ ] Implement authenticated Python API client and connection lifecycle
- [ ] Define request/response schemas, timeouts, retries and error handling
- [ ] Support streaming/asynchronous responses if available
- [ ] Normalize model responses behind an internal provider interface
- [ ] Preserve task context, correlation IDs and bounded conversation history
- [ ] Handle context budgets, truncation and model/API failures
- [ ] Validate and treat all model output as untrusted data
- [ ] Add safe model/API observability
- [ ] Test authentication, malformed responses, outages and rate limits

**Boundary:** Axyron Platform supplies model inference and owns model operations. Axyron-Core supplies the cybersecurity runtime, policies, agents, operational memory, tools and controlled execution.

## Phase 4 — Cybersecurity intelligence, operational memory and agent workflows
- [ ] Security knowledge and retrieval layer with source/provenance tracking
- [ ] Working memory, task memory and durable case history
- [ ] Context assembly and relevance filtering for model requests
- [ ] Plan → validate → execute → observe → revise workflow
- [ ] Multi-agent collaboration with explicit roles and bounded delegation
- [ ] Findings confidence, evidence links and uncertainty reporting
- [ ] Defenses against prompt injection in documents, alerts, repositories and tool output
- [ ] Human review gates for high-impact decisions

## Phase 5 — Cybersecurity data curation and model-improvement pipeline
Build a governed path for Axyron-Core to contribute useful cybersecurity knowledge to Axyron Platform.
- [ ] Define a versioned data-submission API and dataset schema with Axyron Platform
- [ ] Define data categories: sanitized findings, analyst corrections, incident summaries, detections, false positives, tool results and labeled examples
- [ ] Separate operational memory/evidence from data approved for model training
- [ ] Data minimization, sanitization and secret/credential/PII redaction
- [ ] Track source, provenance, license/usage rights, timestamp, tenant and classification
- [ ] Quality checks, deduplication, labeling and confidence scoring
- [ ] Human approval and policy checks before export
- [ ] Consent/authorization and retention rules for each data source
- [ ] Secure, authenticated, encrypted and auditable transfer to Axyron Platform
- [ ] Dataset versioning, lineage, integrity hashes and deletion/correction propagation
- [ ] Platform-side dataset storage, review and training-job status integration
- [ ] Evaluation sets and benchmarks to measure whether training improves security performance
- [ ] Prevent poisoning, malicious examples, prompt injection and untrusted-source contamination
- [ ] Never train automatically on raw logs, secrets, customer data or unverified tool output
- [ ] Keep retrieval/RAG knowledge updates distinct from model fine-tuning or retraining

**Responsibility boundary:** Axyron-Core prepares and submits approved datasets. Axyron Platform stores and governs datasets and runs training/fine-tuning if supported. A training job must be separately approved, evaluated and versioned before any model is promoted.

## Phase 6 — Tool, MCP and execution gateway
- [ ] Tool registry and typed tool contracts
- [ ] MCP registry and server identity/trust validation
- [ ] Per-agent tool allowlists and target scopes
- [ ] Input/output schema validation and output sanitization
- [ ] Policy check before every tool invocation
- [ ] Sandboxed execution and least-privilege credentials
- [ ] Command/network/resource limits and execution timeouts
- [ ] Tool provenance, execution logs and evidence capture
- [ ] Prompt/tool injection defenses and malicious-output handling
- [ ] Safe cancellation, cleanup and rollback where possible

## Phase 7 — Specialist cybersecurity agents
- [ ] SOC monitoring and alert-triage agent
- [ ] Threat-hunting agent
- [ ] Vulnerability assessment agent
- [ ] Incident-response agent
- [ ] Malware-analysis agent (safe, isolated analysis)
- [ ] Authorized red-team agent (strictly scoped engagements)
- [ ] Blue-team and hardening agent
- [ ] DevSecOps and secure-code-review agent
- [ ] MCP and AI-agent security agent
- [ ] Reporting and evidence-compilation agent

## Phase 8 — External cybersecurity integrations
- [ ] Linux and VPS administration/security telemetry
- [ ] GitHub repositories and security workflows
- [ ] Docker and container security
- [ ] Kubernetes security
- [ ] Cloud security integrations
- [ ] Vulnerability and configuration scanners
- [ ] SIEM/SOAR platforms
- [ ] Threat-intelligence sources
- [ ] Integration credentials, scopes and health checks

## Phase 9 — Verification, resilience and security validation
- [ ] Unit tests for runtime, policy, identity and API clients
- [ ] Integration tests with mocked Axyron Platform APIs
- [ ] Contract tests against real platform APIs when available
- [ ] Agent isolation and permission-boundary tests
- [ ] Prompt-injection and malicious-tool-output regression tests
- [ ] Dataset privacy, provenance, poisoning and export-authorization tests
- [ ] Model evaluation and training-data quality tests
- [ ] MCP and tool gateway security tests
- [ ] Checkpoint, recovery, cancellation and retry tests
- [ ] Load, concurrency and resource-exhaustion tests
- [ ] End-to-end cybersecurity workflow tests
- [ ] CI quality and security gates

## Phase 10 — Independent deployment and production readiness
- [ ] Choose deployment environment and topology
- [ ] Containerized and reproducible deployment
- [ ] Externalized configuration and secret injection
- [ ] TLS, network boundaries and service authentication
- [ ] Observability, metrics, tracing and operational runbooks
- [ ] Backup, restore, key rotation and disaster recovery
- [ ] Dependency scanning, SBOM and signed releases
- [ ] Deployment hardening and rollback procedure
- [ ] Production acceptance and operational readiness review

---

## Definition of done

A feature is complete only when implementation, tests, security controls, auditability, documentation and recovery behavior are validated. A directory or placeholder does not count as implementation. No model response may authorize or execute a tool action. No operational data may be sent for training without classification, sanitization, provenance, authorization and approval. Dataset submission is not the same as model training; training and model promotion remain controlled by Axyron Platform.

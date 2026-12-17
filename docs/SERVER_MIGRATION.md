# Server-first migration — VPS + Web + API

**Status:** M0–M6 are implemented in `core/server/` on `main` and verified by local tests plus the CI infrastructure runner (Linux full suite, real PostgreSQL 18 migrations/adapter, real bubblewrap sandbox and worker job execution, deployment artifact checks). M7/M8 staging deployment, load/restore drills and production cutover remain pending real infrastructure authorization. Nothing in this repository state has been deployed; no public service, domain, database or VPS is claimed to exist.

**Target decision:** dedicated VPS infrastructure; both browser-based user panel and public API. The existing desktop/local runtime is no longer the product delivery target. Reusable security, agent, policy, catalog, audit, and evidence components remain in the repository, but they must be hosted behind a server trust boundary.

## 1. Target architecture

```text
Browser / API clients
        |
   HTTPS edge (reverse proxy, TLS, request limits)
        |
   Web application + API gateway
        |
   Authentication / session validation
        |
   Tenant context resolver (server-verified identity only)
        |
   Entitlement + quota admission (authoritative Platform subscription)
        |
   Security Kernel / Policy Engine
        |
   Durable job queue ---- Audit / usage ledger / evidence metadata
        |
   Isolated execution workers (non-root, per-job isolation)
        |
   Existing agent / skill / tool runtime
        |
   AXYRON ATOMIC Platform (plans, billing, credits, inference, licensing)
```

### Service boundaries

- **Web/API gateway:** public entry point. No tool, shell, scanner, or worker execution in the request process.
- **Identity:** validate Platform-issued access tokens or an explicitly integrated identity provider. Never trust user IDs, tenant IDs, plan names, roles, or quota values supplied in request bodies or headers.
- **Tenant resolver:** create an immutable request context from verified identity claims. Every database lookup, job, artifact, event, and audit record must be scoped to the resolved tenant and principal.
- **Entitlements:** AXYRON ATOMIC Platform is the source of truth for account status, plan, paid period, credits, and subscription changes. Core may cache signed/validated entitlement snapshots briefly, but must fail closed when a snapshot is expired, invalid, or unavailable for a protected action.
- **Quota admission:** reserve usage atomically before enqueueing work. A reservation must be idempotent and tied to tenant, principal, job, plan snapshot, and usage period. Settle once on terminal state; release only when the job is known not to have started. Never trust client-side counters.
- **Execution workers:** separate process/container boundary from web/API. Run as non-root with read-only base filesystem, bounded CPU/memory/PIDs/time/output, per-job temporary storage, restricted egress, and no host Docker socket. No privileged containers or host namespace sharing. If required isolation cannot be attested, reject execution rather than downgrade to an ordinary subprocess.
- **Data:** PostgreSQL is the target for multi-user transactional state. SQLite remains suitable for local development/tests only; do not put a shared SQLite file on network storage. Store large artifacts in private object storage with tenant-scoped keys and short-lived access URLs.
- **Audit:** append-only, tenant-scoped audit events; include actor, action, resource, policy decision, job, correlation ID, and timestamp. Do not store credentials, raw secrets, or unnecessary sensitive request bodies.
- **Platform integration:** use server-to-server credentials held only in the VPS secret manager/environment. The browser must never receive Platform service credentials, signing private keys, worker credentials, or internal tokens.

## 2. Tenant isolation invariants

1. A tenant/principal context is created only after cryptographic authentication succeeds.
2. A caller cannot select or override its tenant by passing `tenant_id`, `owner_id`, `principal_id`, or plan data in payloads.
3. Every query and mutation uses tenant-scoped repository methods; object IDs alone never authorize access.
4. Background jobs persist tenant and principal IDs from the authenticated context, then revalidate entitlement and policy before execution.
5. Workers receive a short-lived, job-scoped capability, not a user's general bearer token.
6. Cross-tenant access is denied by default and tested with two independent tenants for every resource family.
7. Administrative access is a separate role/scope, audited, time-bounded where practical, and never inferred from email address or client metadata.
8. Tenant deletion, export, retention, and support access require explicit workflows and audit records.

## 3. Plan and quota model

The following are the product plan defaults implemented in `core/server/plans.py`, not a claim that live Platform billing is provisioned. There is no Free Cyber Core plan: using Cyber Core requires an active paid subscription (Starter or higher). A user may have a free AXYRON ATOMIC account, but that does not grant Cyber Core execution access. The Platform subscription/entitlement service remains authoritative and can override these defaults without a Core release. All quotas are per tenant unless stated otherwise; user-level sub-limits can be added later.

| Capability | Starter | Professional | Advanced | Business | Business Plus | Enterprise |
|---|---:|---:|---:|---:|---:|---:|
| Concurrent jobs | 1 | 2 | 5 | 10 | 20 | Configurable |
| Executions / month | 200 | 1,000 | 5,000 | 20,000 | 50,000 | Contract |
| Enabled agents | 5 | 15 | 30 | 50 | 80 | Contract |
| Tool access | Read-only + proposals | Controlled | Controlled | Controlled | Controlled | Contract |
| Artifact storage | 1 GB | 5 GB | 20 GB | 100 GB | 250 GB | Contract |
| Audit retention | 30 days | 90 days | 180 days | 365 days | 365 days | Contract |

**Important controls:**
- There is no Free Cyber Core plan. Using Cyber Core requires an active paid subscription (Starter or higher). A free AXYRON ATOMIC account does not grant Cyber Core execution access.
- A paid plan does not itself authorize a dangerous action. Exact tool grant, target scope, policy decision, risk checks, and any human approval remain mandatory.
- Concurrency and monthly execution counters must be enforced atomically in the Platform/usage ledger. Core must not implement a local in-memory counter as a billing control.
- Usage must be reserved before job admission. On a duplicate idempotency key, return the original reservation/job rather than charging twice.
- On quota exhaustion, return a stable `quota_exceeded` response with reset time when known; do not silently queue or overrun.
- Plan downgrade/expiry must block new jobs immediately after entitlement refresh. Existing jobs follow a documented safe-drain policy; never terminate an active security operation blindly.
- Credit consumption for model inference is separate from execution count and must be charged through Platform's credit ledger.

## 4. API and web surface

Versioned API namespaces implemented by the server application (every route is authenticated, tenant-scoped and audited as appropriate; see `core/server/app.py` and `tests/server/`):

- `/api/v1/auth/*` — login/session exchange delegated to Platform identity; logout/revocation.
- `/api/v1/me` — current verified principal, tenant, plan summary, and quota view.
- `/api/v1/agents` — catalog filtered by entitlement; catalog visibility is not execution permission.
- `/api/v1/jobs` — submit, inspect, cancel, and list tenant-owned jobs.
- `/api/v1/approvals` — review/decide pending high-impact operations.
- `/api/v1/audit` — tenant-authorized audit history.
- `/api/v1/usage` — authoritative usage and reservation status.
- `/api/v1/health/live` and `/api/v1/health/ready` — non-sensitive liveness/readiness.

Web application pages: sign-in, overview, agent catalog, job submission/status, approvals, usage/plan, audit, account. The UI is not a security boundary; all checks repeat in the API and worker.

## 5. VPS deployment topology

Initial production topology should be a single dedicated VPS only if it can run separate services and an isolated worker pool. Start with:
- reverse proxy on public ports 80/443;
- web/API container on a private Docker network;
- PostgreSQL on a private network with persistent encrypted storage and tested backups;
- queue service on a private network;
- worker container(s) with a stricter security profile and no public port;
- private artifact storage (local encrypted volume initially, object storage when available);
- centralized logs/metrics with secrets and payload redaction.

Do not expose PostgreSQL, queue, worker control ports, Docker daemon, or internal admin endpoints to the public internet. SSH must use key authentication, least-privilege operator accounts, firewall allowlists where feasible, and patch management. TLS termination, security headers, request/body limits, rate limits, health checks, backup restore drills, and incident procedures are release gates.

A single VPS is a first deployment topology, not high availability. It remains a single point of failure; production launch needs an explicit recovery-time/recovery-point target and tested restore procedure. Do not promise uptime until measured.

## 6. Migration sequence

| Stage | Deliverable | Acceptance gate |
|---|---|---|
| M0 — architecture baseline | This document, threat boundaries, plan matrix | Product/server contract reviewed |
| M1 — server application foundation | ASGI app, config validation, health endpoints, structured errors | Starts without desktop dependencies; binds only configured private interface in development |
| M2 — identity and tenancy | Platform token validation, immutable tenant context, tenant-scoped repositories | Invalid/expired tokens fail closed; cross-tenant tests pass |
| M3 — entitlement and quotas | Platform entitlement adapter, atomic reservation/settlement, plan catalog | Race tests prove no quota overspend or double charge |
| M4 — web + API | Authenticated dashboard and versioned job/catalog/usage APIs | Browser and API clients share the same authorization path |
| M5 — queue and workers | Durable queue, isolated job worker, cancellation and recovery | Worker cannot access another tenant's data or host control plane |
| M6 — data migration | PostgreSQL schema, artifact storage, audit migration policy | Transaction, retention, backup and restore tests pass |
| M7 — VPS deployment | Compose/systemd deployment, reverse proxy, secrets, monitoring | Hardened staging deploy + restore + security checks |
| M8 — release gate | E2E, tenant isolation, abuse, load, backup restore, operational runbook | All critical gates pass; operator explicitly approves production cutover |

Do not delete the desktop modules during migration. They remain useful for tests and compatibility until server parity and data/export requirements are proven. The server must not expose the existing loopback-only local control service as a public API.

## 7. Current repository findings that affect implementation

- The project is Python 3.12 with a local-first CLI/GUI/service package. The documented local service forces `127.0.0.1`; it is not safe to publish directly.
- `core/platform/capabilities.py` already models Platform-issued grants, plan subject rules, principal binding, and usage reservation/settlement callbacks. Reuse and harden this boundary rather than create a second quota authority.
- `core/platform/connection.py` and the platform client/inference modules already provide a Platform integration path. Their contracts must be reviewed before adding a second auth/token implementation.
- Existing tests include Platform isolation and integration suites. They are a starting point, not proof of server-side multi-tenant isolation.
- The Linux process runner is explicitly documented as not being a complete hostile-workload sandbox and is not integrated with agent execution. It must not be promoted to a public multi-tenant worker without a separately verified isolation backend.
- Current service configuration explicitly rejects non-loopback host binding. Do not weaken this guard to make the service internet-facing; build a distinct server application and deployment boundary.

## 8. Security and release gates

- No public route may execute a tool synchronously in the API process.
- No unauthenticated registration flow may grant admin, paid plan, or elevated scopes.
- No user-controlled URL may be fetched by a privileged worker without SSRF controls and target policy.
- All request schemas are strict, bounded, and reject unknown fields for security-sensitive operations.
- Rate limiting applies by IP at the edge and by principal/tenant at the API; expensive jobs additionally use plan quotas.
- Passwords, if Core ever owns credentials, require a vetted password hashing scheme; preference is Platform-managed identity and short-lived tokens.
- Cookies for browser sessions must be Secure, HttpOnly, SameSite, CSRF-protected, and rotated/revoked appropriately.
- CORS is explicit allowlist, never wildcard with credentials.
- Secrets are injected at runtime, never committed; signing private keys remain outside the application repository and workers.
- Audit and logs are tenant-scoped and redacted; users cannot read other tenants' events or evidence.
- CI must run unit, API, migration, cross-tenant, container configuration, and dependency checks before a deployment is considered.
- Production cutover requires a staging environment, operator review, and a verified rollback/restore plan.

## 9. Implementation status and next gates

Implemented in-repository:

1. separate server package (`core/server/`) with strict environment configuration, health endpoints, versioned API and CSP-strict panel backed by the real API;
2. local/platform authentication, rotated refresh tokens, CSRF cookies, sessions, devices and tenant-scoped stores;
3. plan catalog (no free Cyber Core plan), fail-closed signed entitlements, atomic quota reservations and single settlement;
4. durable queue with claim leases, cancellation, job isolation runner and artifact storage (SQLite adapter for development/tests, PostgreSQL adapter and migrations for staging/production);
5. remote `axyron` CLI with HTTPS verification, OS credential storage, token renewal and device binding;
6. deployment artifacts in `deploy/` (Dockerfile for API packaging, PostgreSQL compose service, nginx TLS edge, systemd API/worker units, environment template) and the on-demand `infra-verification.yml` CI runner.

Next gates require real infrastructure and credentials not present in this repository:

1. provision and authorize a staging VPS/domain; deploy with the `docs/SERVER_DEPLOYMENT.md` runbook, verify TLS, firewall, systemd and bwrap attestation on the host;
2. issue real Platform service token, endpoints and entitlement verification public keys; validate the Platform browser/token contract against staging;
3. execute backup/restore drills, tenant-isolation abuse tests, load tests and browser dogfooding required by M7/M8 before any production cutover.

No VPS credentials, host address, domain, or provider access were supplied in this task. Therefore infrastructure provisioning, paid resource creation, DNS changes, firewall changes, and deployment are not performed here.

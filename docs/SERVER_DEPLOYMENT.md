# Server deployment

Status: applied and running on a single reference host (Linux Mint 22.3 /
Python 3.12, PostgreSQL 18, nginx, certbot, bubblewrap + systemd). The
deployed instance runs in `production` with the self-hosted autonomous mode
(`AXYRON_SERVER_AUTH_MODE=self_hosted`) and does **not** depend on external
identity or billing services to create tenants, users or paid plans.

Reference domains:

- <https://sevyron.duckdns.org> — web panel;
- <https://api-sevyron.duckdns.org> — REST `/api/v1` and MCP `/mcp`;
- <https://admin-sevyron.duckdns.org> — reserved for an operator admin UI
  (proxied by the same hardened vhost until that UI exists).

The architecture and security invariants are summarized in
[`../README.md`](../README.md) and [`ARCHITECTURE.md`](ARCHITECTURE.md). This
document covers the single-host topology that matches the application's
current guards and the commands actually applied to the reference host. For
step-by-step guides, see
[`../DESPLIEGUE_FLY_IO.md`](../DESPLIEGUE_FLY_IO.md) (Fly.io) and
[`DEPLOYMENT_STEP_BY_STEP.md`](DEPLOYMENT_STEP_BY_STEP.md) (local/VPS and
Railway).

## Topology

```
Internet 443 (router forwards 80/443 to the host LAN IP)
  ──> nginx (host, TLS, port 80 ACME + redirect)
        ──> API 127.0.0.1:8080 (systemd, non-root axyron-core-svc)
              ├── PostgreSQL 127.0.0.1:5433 (compose, TLS required)
              └── artifacts /var/lib/axyron/artifacts
                        ▲
      worker (systemd, non-root) ──┘  bubblewrap sandbox per job

DuckDNS A records for the three domains are maintained by the
axyron-duckdns timer every 5 minutes.
```

- The API binds loopback only. nginx is the only public process.
- The worker is a separate process and never runs inside the API process.
- Every job runs in a bubblewrap namespace sandbox with dropped capabilities,
  a private workspace, resource limits and no network namespace.
- PostgreSQL, the queue tables, the worker and the artifact directory have no
  public port.

The API and worker image/units are not interchangeable with the desktop
runtime. The loopback `core.service.local_api` service is never published.

### Why the worker is not containerised by default

The verified sandbox backend (`bwrap`) needs unprivileged user namespaces and
a fresh `/proc`. Docker's default seccomp profile blocks the namespace
syscalls, AppArmor blocks the mounts, and Docker's masked `/proc` prevents
bubblewrap from mounting procfs. Making that work requires relaxing seccomp
and system paths, which weakens the boundary for hostile workloads. Until a
container-native sandbox backend is implemented and attested, the worker runs
under systemd on the host. `deploy/Dockerfile` is provided for packaging and
API-only experiments; it is not the reviewed production topology.

## Prerequisites

- Linux host with a supported kernel, root access.
- Python 3.12+ (3.12 recommended; the package supports 3.14).
- PostgreSQL 16 or 18 with TLS enabled.
- nginx 1.24+ and certbot (or organisation certificates).
- `bubblewrap` installed (`apt-get install bubblewrap`).
- Unprivileged user namespaces allowed:

```bash
# Ubuntu 24.04+ restricts them through AppArmor.
sysctl kernel.unprivileged_userns_clone=1
sysctl kernel.apparmor_restrict_unprivileged_userns=0
sysctl kernel.dmesg_restrict=1
printf 'kernel.unprivileged_userns_clone=1\nkernel.apparmor_restrict_unprivileged_userns=0\nkernel.dmesg_restrict=1\n' \
  > /etc/sysctl.d/90-axyron-userns.conf
sysctl --system
```

Verify the sandbox before installing the units. This command must print
`sandbox-ok`; the worker runs the same probe at startup and refuses to start
when it fails:

```bash
bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL \
  --proc /proc --dev /dev --tmpfs /tmp --ro-bind /usr /usr \
  --ro-bind /lib /lib --ro-bind /lib64 /lib64 --ro-bind /bin /bin \
  --ro-bind /etc /etc -- /usr/bin/true && echo sandbox-ok
```

## Applied deployment layout

| Path | Purpose | Owner / mode |
| --- | --- | --- |
| `/opt/axyron` | Code checkout + `.venv` with `.[server]` | `root:root` |
| `/etc/axyron/server.env` | Production environment (no secrets in repo) | `root:axyron-core-svc` `0640` |
| `/etc/axyron/tls/` | TLS certificate and private key served by nginx | `root:root` (`privkey.pem` `0600`) |
| `/etc/axyron/duckdns/` | DuckDNS token, last IP and updater script | `root:root` (`0700`) |
| `/var/lib/axyron/artifacts` | Private tenant-scoped artifact store | `axyron-core-svc` `0700` |
| `/etc/systemd/system/axyron-api.service` | API unit | `root:root` `0644` |
| `/etc/systemd/system/axyron-worker.service` | Worker unit | `root:root` `0644` |
| `/etc/systemd/system/axyron-duckdns.{service,timer}` | DuckDNS updater every 5 min | `root:root` `0644` |
| `/etc/nginx/conf.d/axyron.conf` | Hardened TLS reverse proxy | `root:root` `0644` |
| `/var/www/axyron-acme` | ACME HTTP-01 webroot used by certbot | `root:root` |

System accounts created during install:

```bash
groupadd --system axyron-core-svc
useradd --system --gid axyron-core-svc --home /var/lib/axyron \
  --shell /usr/sbin/nologin --no-create-home axyron-core-svc
install -d -o axyron-core-svc -g axyron-core-svc -m 0750 /var/lib/axyron
install -d -o axyron-core-svc -g axyron-core-svc -m 0700 /var/lib/axyron/artifacts
install -d -o root -g axyron-core-svc -m 0750 /etc/axyron
```

## Production configuration (`self_hosted`)

`/etc/axyron/server.env` is loaded by both units. The effective production
values on the reference host are:

```dotenv
AXYRON_SERVER_ENV=production
AXYRON_SERVER_AUTH_MODE=self_hosted
AXYRON_SERVER_PUBLIC_BASE_URL=https://api-sevyron.duckdns.org
AXYRON_SERVER_BIND_HOST=127.0.0.1
AXYRON_SERVER_PORT=8080
AXYRON_SERVER_TRUSTED_PROXIES=127.0.0.1
AXYRON_SERVER_ALLOWED_ORIGINS=https://sevyron.duckdns.org,https://api-sevyron.duckdns.org,https://admin-sevyron.duckdns.org
AXYRON_SERVER_COOKIE_SECURE=1
AXYRON_SERVER_DATABASE_URL=postgresql://axyron:<db-password>@127.0.0.1:5433/axyron?sslmode=require
AXYRON_SERVER_SECRET_KEY=<48 random bytes, base64url without padding>
AXYRON_SERVER_ARTIFACT_BACKEND=filesystem
AXYRON_SERVER_ARTIFACT_ROOT=/var/lib/axyron/artifacts
AXYRON_SERVER_ISOLATION_BACKEND=bwrap
AXYRON_SERVER_REQUIRE_NONROOT_WORKER=1
AXYRON_SERVER_WORKER_MEMORY_MB=1024
AXYRON_SERVER_WORKER_CONCURRENCY=1
AXYRON_SERVER_JOB_LEASE_SECONDS=120
AXYRON_SERVER_JOB_TIMEOUT_SECONDS=180
AXYRON_SERVER_RATE_LIMIT=300
AXYRON_SERVER_AUTH_RATE_LIMIT=20
AXYRON_SERVER_DB_POOL_SIZE=10
AXYRON_SERVER_API_WORKERS=2
AXYRON_SERVER_ACCESS_TOKEN_TTL=900
AXYRON_SERVER_REFRESH_TOKEN_TTL=2592000
```

Generate the HMAC secret once and never commit it:

```bash
python3 -c "import base64,secrets;print(base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b'=').decode())"
```

Configuration guards enforced at startup in `staging`/`production`:

- `AXYRON_SERVER_AUTH_MODE` must be `self_hosted` or `platform` (legacy
  `local` is rejected); `self_hosted` requires no Platform URLs, service token
  or entitlement keys, and rejects a configured `PlatformServiceClient`.
- `AXYRON_SERVER_ENV=production` rejects SQLite and requires PostgreSQL with
  `sslmode=require` (or stronger).
- `AXYRON_SERVER_PUBLIC_BASE_URL` must be HTTPS.
- The process must bind loopback; TLS terminates at nginx.
- `AXYRON_SERVER_ISOLATION_BACKEND=bwrap` is mandatory and the worker exits
  if bubblewrap attestation fails at startup.
- `AXYRON_SERVER_ARTIFACT_BACKEND` is `filesystem` (default) or `database`.
  `database` stores artifact objects in PostgreSQL (`artifact_objects`) for
  hosts or Railway VM services without a persistent disk; readiness checks
  that the table is reachable.

`server.env` is not part of the repository; `deploy/secrets/` is gitignored.

## Database

PostgreSQL 18 runs via the repository compose file on loopback only:

```bash
mkdir -p deploy/secrets
openssl rand -base64 36 > deploy/secrets/postgres_password   # keep 0600
bash deploy/postgres/generate-certs.sh
docker compose -f deploy/compose.postgres.yaml up -d
docker compose -f deploy/compose.postgres.yaml ps
```

The container publishes `127.0.0.1:5433 -> 5432` and presents its TLS
certificate; `sslmode=require` is verified by the API connection string. The
`axyron` role/database are provisioned with the password from
`deploy/secrets/postgres_password`.

Migrations are applied by the API at startup (`0001_init`, then
`0002_self_hosted` adding `self_hosted_subscriptions`). Until they succeed,
`GET /api/v1/health/ready` stays `503` with `migrations-not-applied`.

Backups: `pg_dump --format=custom` on a schedule plus a filesystem snapshot or
`restic`/`borg` backup of `/var/lib/axyron/artifacts`. Store backups encrypted
off-host and rehearse a restore into a scratch database before launch.
Artifacts are private, tenant-scoped files protected by filesystem permissions;
encrypt the volume or the backups at rest (LUKS, provider disk encryption,
restic/borg).

## Operator provisioning (`self_hosted`)

In `self_hosted` mode the operator creates tenants, local accounts and paid
plans with the admin CLI. Passwords are read from stdin (`--password-stdin`)
or an interactive prompt; never pass them as command-line arguments.

```bash
ADMIN="/opt/axyron/.venv/bin/python -m core.server.admin --env-file /etc/axyron/server.env"

# 1. Tenant
sudo $ADMIN tenant create --name "Operator Tenant"
sudo $ADMIN tenant list

# 2. Local account (roles: owner, admin, member)
printf '%s\n' "$PASSWORD" | sudo $ADMIN user create \
  --tenant <tenant-id> --email operator@example.com \
  --display-name "Operator" --role owner --password-stdin

# 3. Paid plan (starter, professional or enterprise; free is rejected)
sudo $ADMIN plan set --tenant <tenant-id> --plan starter
# Optional: restrict entitled agents / tool access / limit overrides
sudo $ADMIN plan set --tenant <tenant-id> --plan starter \
  --agent agent.python_engineering_agent \
  --limits-json '{"enabled_agents":60}'
sudo $ADMIN plan show --tenant <tenant-id>

# 4. Rotate the password: revokes all existing sessions of the user
printf '%s\n' "$NEW_PASSWORD" | sudo $ADMIN user password \
  --tenant <tenant-id> --email operator@example.com --password-stdin
```

Notes:

- `user create` rejects empty passwords and hashes them with scrypt for local
  login; `user password` atomically replaces the hash and revokes sessions.
- `plan set --agent` may be repeated; omitting it entitles the first
  `enabled_agents` catalog entries. Agent ids are ordered alphabetically, so an
  explicit agent such as `agent.python_engineering_agent` (index 56) requires
  `--limits-json '{"enabled_agents":60}'` on top of `--agent`; the Starter
  default is 5.
- `--tool-access` accepts `read_only_proposals`, `controlled` or `contract`.
- Only `AXYRON_SERVER_AUTH_MODE=self_hosted` accepts these commands.

## systemd

```bash
install -m 0644 deploy/systemd/axyron-api.service /etc/systemd/system/
install -m 0644 deploy/systemd/axyron-worker.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now axyron-api axyron-worker
systemctl status axyron-api axyron-worker
journalctl -u axyron-api -u axyron-worker -f
```

The API logs `server-listening` with `"environment":"production",
"auth_mode":"self_hosted"`. The worker logs `worker.started` with
`"isolation":"bwrap"` after successful sandbox attestation. If it exits with
`worker refused to start: sandbox attestation failed`, fix the host namespace
policy; do not switch to `restricted-process`.

### Worker sandbox and kernel-log protection

On kernels that enforce `FS_USERNS_MOUNT_RESTRICTED`, a worker unit with
`ProtectKernelLogs=yes` cannot start its sandbox. The worker exits during
attestation and the journal shows:

```
bwrap: Can't mount proc on /newroot/proc: Operation not permitted
worker refused to start: sandbox attestation failed: bwrap: Can't mount proc on /newroot/proc: Operation not permitted
```

The kernel log reports the refusal as `VFS: Mount too revealing`.

Cause: systemd implements `ProtectKernelLogs=yes` by bind-mounting an
inaccessible file over `/proc/kmsg`. When unprivileged bubblewrap then creates
its user and mount namespaces, that locked non-directory child mount under
`/proc` is carried into the new namespace. The kernel refuses to mount a fresh
procfs inside a user namespace when a visible procfs has locked child mounts
(`mount_too_revealing()` / `mnt_already_visible()`), so bwrap's `--proc /proc`
fails with `EPERM`. This is not a usrmerge issue, a mount ordering issue or a
missing bwrap flag: bubblewrap 0.9.0 always uses recursive binds
(`MS_BIND|MS_REC`).

`deploy/systemd/axyron-worker.service` therefore keeps equivalent kernel-log
protection without masking `/proc`:

- `CapabilityBoundingSet=` drops `CAP_SYSLOG` (and every other capability);
- `SystemCallFilter=~syslog` with `SystemCallErrorNumber=EPERM` makes the
  `syslog(2)` call fail with `EPERM`;
- `InaccessiblePaths=-/dev/kmsg` hides the device node.

`/proc/kmsg` is not masked: it remains unreadable for the non-root worker
(`0400 root:root`), and bwrap's `--dev` never exposes `/dev/kmsg`. Keep
`kernel.dmesg_restrict=1` as extra defense in depth.

Do not replace these with `ProtectKernelLogs=yes` in the worker unit. The API
unit (`deploy/systemd/axyron-api.service`) keeps `ProtectKernelLogs=yes`
because it never launches bubblewrap.

To confirm the cause on a host without starting the worker, run the same
sandbox probe inside a transient unit that carries the worker hardening and
`ProtectKernelLogs=yes`. This only runs the probe; it does not start the
worker or touch the queue or `/var/lib/axyron`:

```bash
systemd-run --wait --pipe --uid=axyron-core-svc --gid=axyron-core-svc \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes \
  -p ProtectProc=invisible -p ProtectKernelLogs=yes \
  -- bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL \
     --proc /proc --dev /dev --tmpfs /tmp --ro-bind /usr /usr \
     --ro-bind /lib /lib --ro-bind /lib64 /lib64 --ro-bind /bin /bin \
     --ro-bind /etc /etc -- /usr/bin/true
```

It fails with the same proc mount error. Replacing `-p ProtectKernelLogs=yes`
with the three properties from the unit (`-p SystemCallFilter=~syslog`,
`-p SystemCallErrorNumber=EPERM`, `-p InaccessiblePaths=-/dev/kmsg`) runs the
same probe successfully with no output. The plain probe under
[Prerequisites](#prerequisites) runs outside systemd and is unaffected.

The authoritative check remains the worker's own attestation: after
`systemctl restart axyron-worker`, the unit must log `worker.started`. Keep
`ProtectProc=invisible`, `ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes` and the rest of the worker hardening; only the kernel-log
control differs from the API unit.

## nginx, DuckDNS and TLS

The deployed vhost is `/etc/nginx/conf.d/axyron.conf` based on
`deploy/nginx/axyron.conf` with:

- `server_name sevyron.duckdns.org api-sevyron.duckdns.org
  admin-sevyron.duckdns.org;`
- HTTP/2 on 443, TLS 1.2/1.3, HSTS (`max-age=63072000; includeSubDomains`),
  `server_tokens off`;
- HTTP port 80 serves `/.well-known/acme-challenge/` from
  `/var/www/axyron-acme` and redirects everything else to HTTPS;
- auth endpoints rate-limited at the edge (`20r/m`), API at `300r/m`; uploads
  and downloads stream without buffering;
- `X-Forwarded-For` overwritten (never appended), trusted proxy is loopback;
- CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy` and `Cross-Origin-Opener-Policy` from the API are
  preserved end to end.

```bash
install -d -o root -g root -m 0755 /var/www/axyron-acme
install -m 0644 deploy/nginx/axyron.conf /etc/nginx/conf.d/axyron.conf
# adjust server_name and certificate paths for the real domains
nginx -t && systemctl reload nginx
```

Issue/renew a single SAN certificate for all three names with the HTTP-01
webroot (requires inbound port 80 to reach nginx):

```bash
certbot certonly --webroot -w /var/www/axyron-acme \
  -d sevyron.duckdns.org -d api-sevyron.duckdns.org -d admin-sevyron.duckdns.org \
  --cert-name axyron
```

If HTTP-01 cannot reach the host because of the router/NAT, use DNS-01 with
the DuckDNS token (`/etc/axyron/duckdns/token`): publish
`_acme-challenge.<domain>` TXT via DuckDNS `txt=` updates for each name, run
certbot `--manual --preferred-challenges dns`, then have renewal deploy the
renewed files and reload nginx. The vhost points at the issued certificate
and private key (`/etc/axyron/tls/fullchain.pem` and `privkey.pem`, `0600`).

### DuckDNS dynamic IP updater

Public IP changes are tracked by `/etc/axyron/duckdns/update.sh` under
`axyron-duckdns.timer` (`OnBootSec=1min`, `OnUnitActiveSec=5min`,
`Persistent=true`). The script updates `sevyron,api-sevyron,admin-sevyron` to
the detected egress IP only while the default route is not through `proton0`,
so a ProtonVPN tunnel never publishes the VPN exit address. The token lives in
`/etc/axyron/duckdns/token` (`0600 root:root`).

Inbound access additionally requires the NAT/router to forward TCP 80 and 443
to the host's LAN IPv4 address. A mobile hotspot / carrier CGNAT uplink cannot
accept inbound connections: check with an external probe (for example
`certbot --dry-run` or a public TCP check) and connect the host to the router
that owns the public IP before expecting HTTPS from the internet.

## Verification from outside

```bash
curl -fsS https://api-sevyron.duckdns.org/api/v1/health/live
curl -fsS https://api-sevyron.duckdns.org/api/v1/health/ready
curl -fsS https://sevyron.duckdns.org/ | head -n 5
curl -sSI https://api-sevyron.duckdns.org/api/v1/health/live \
  | grep -Ei 'strict-transport|content-security|x-frame'
ss -ltnp | grep -E ':8080|:5433'   # API and PostgreSQL loopback only
ss -ltnp | grep -E ':80 |:443 '    # nginx only
journalctl -u axyron-worker -n 20 --no-pager | grep worker.started
```

End-to-end with the standalone CLI and a real worker job:

```bash
python3 axyron.pyz login --server https://api-sevyron.duckdns.org
python3 axyron.pyz agents list
python3 axyron.pyz run agent.python_engineering_agent \
  --skill skill.python_engineering.type_safety \
  --target ./project --mode analyze --download result.zip
python3 axyron.pyz jobs list
```

MCP handshake over HTTPS with the same bearer token:

```bash
curl -fsS https://api-sevyron.duckdns.org/mcp \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0.1"}}}'
```

## User guide: standalone CLI (`axyron.pyz`)

End users do not need the repository, Python packages or a virtualenv; they
need Python 3.12+ and one file from the GitHub Release. The zipapp is built
from `core/server/cli.py`, is standard-library only, and uses the OS keyring
when available with a `0600` credentials file fallback.

Download and log in:

```bash
curl -L https://github.com/AxyronAtomic/Axyron-Cyber-Core/releases/latest/download/axyron.pyz -o axyron
chmod +x axyron
./axyron login --server https://api-sevyron.duckdns.org
# or: python3 axyron login --server https://api-sevyron.duckdns.org
```

`login` prompts for email and password (or use `--email` with
`--password-stdin` for scripts) and registers a device session. Credentials
are stored in the OS keyring, or a `0600` file under the user config
directory when no keyring is available; `axyron logout` revokes the session
and removes the local copy.

Common commands:

```text
axyron account
axyron agents list
axyron agents show agent.python_engineering_agent
axyron tools list
axyron run agent.python_engineering_agent --target ./project --mode analyze \
  --skill skill.python_engineering.type_safety --param name=value --download result.zip
axyron jobs list | show <job-id> | cancel <job-id>
axyron approvals list | approve <id> | reject <id>
axyron usage
axyron devices list | revoke <device-id>
axyron sessions list | revoke <session-id>
axyron config | version | logout
```

Global flags: `--json` for machine-readable output, `--server URL` (or
`AXYRON_API_URL`), `--config PATH` (or `AXYRON_CLI_CONFIG`). Build the zipapp
from a checkout with `make cli` (output `dist/axyron.pyz`).

## MCP connection guide

External clients connect to the control plane as a remote MCP client:

- **Endpoint:** `https://api-sevyron.duckdns.org/mcp`
- **Transport:** MCP streamable HTTP — `POST` JSON-RPC 2.0 bodies with
  `Content-Type: application/json` and `Accept: application/json`.
- **Authentication:** `Authorization: Bearer <access_token>`, using the same
  short-lived bearer token issued by `POST /api/v1/auth/login` (or refresh)
  that the CLI and panel use. There is no separate MCP credential.
- **Session:** `initialize` returns an opaque `Mcp-Session-Id` header (32 hex
  characters); echo it on subsequent requests. It is a correlation id, not an
  authentication token — every request is still authorized by the bearer.
- **Authorization / scopes:** there are no independent OAuth scopes. Each call
  resolves the principal's tenant and paid plan entitlement: entitled agents,
  `tool_access` (`read_only_proposals` / `controlled` / `contract`), monthly
  quota and concurrent job limits, policy approval requirements and the
  append-only audit trail. A tenant without an active paid subscription gets a
  tool error (`active-paid-subscription-required`); missing entitlement for an
  agent returns `agent-not-entitled`.
- **Protocol:** `initialize`, `notifications/initialized` (202, empty body),
  `ping`, `tools/list`, `tools/call`. JSON-RPC errors use standard codes
  (`-32700`, `-32600`, `-32601`, `-32602`, `-32603`); tool execution errors
  return `result.isError == true` with `structuredContent.code`.

Tools exposed:

| Tool | Required arguments | Purpose |
| --- | --- | --- |
| `agents_list` | — (`domain` optional) | List entitled agents |
| `agents_show` | `agent_id` | Show one agent, skills and modes |
| `tools_catalog` | — | List tools visible to the subscription |
| `artifacts_upload` | `filename`, `content_base64` | Upload a zip/tar.gz project archive |
| `jobs_create` | `agent_id`, `mode`, `target`, `input_artifact_id`, `idempotency_key` | Queue an analysis job (`skill_id`, `params` optional) |
| `jobs_list` | — (`status`, `limit`, `offset` optional) | List tenant jobs |
| `jobs_status` | `job_id` | Job state, events and result artifacts |
| `jobs_cancel` | `job_id` | Request cancellation |
| `artifacts_download` | `artifact_id` | Issue a short-lived private download URL |
| `approvals_list` | — (`status`, `limit`, `offset` optional) | List approval requests |
| `approvals_decide` | `approval_id`, `approved`, `reason` | Approve or reject a pending request |
| `ai_explain_finding` | `finding` (`max_output_tokens` optional) | Bounded advisory explanation and remediation for a redacted finding |
| `ai_interpret_risk` | `finding` (`max_output_tokens` optional) | Bounded risk interpretation and contributing factors for a redacted finding |
| `ai_summarize_report` | `findings` or aggregate counts (`max_output_tokens` optional) | Bounded summary of a report from redacted findings or severity counts |

The `ai_*` tools validate a bounded 512 KiB input, enforce an active paid subscription and append audit events (`ai.explain_finding`, `ai.interpret_risk`, `ai.summarize_report`). They return deterministic, size-limited advisory text derived from the supplied redacted context; they do not call an external model provider, execute tools or mutate findings, and their output remains untrusted advice.

Minimal Python 3.12 stdlib client (login + initialize + `tools/list` +
`tools/call`):

```python
import json, urllib.request

BASE = "https://api-sevyron.duckdns.org"

def post(path, body, token=None, session=None):
    headers = {"Content-Type": "application/json",
               "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if session:
        headers["Mcp-Session-Id"] = session
    req = urllib.request.Request(
        BASE + path, data=json.dumps(body).encode(), headers=headers,
        method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read()
        return (json.loads(raw) if raw else None,
                resp.headers.get("Mcp-Session-Id"))

session = json.loads(urllib.request.urlopen(urllib.request.Request(
    BASE + "/api/v1/auth/login",
    data=json.dumps({"email": "...", "password": "...",
                     "device_name": "cyber-core-client",
                     "platform": "linux"}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")).read())
token = session["access_token"]

init, mcp_session = post("/mcp", {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "cyber-core-client", "version": "0.1"}},
}, token)

tools, _ = post("/mcp", {
    "jsonrpc": "2.0", "id": 2, "method": "tools/list",
}, token, mcp_session)

agents, _ = post("/mcp", {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "agents_list", "arguments": {}},
}, token, mcp_session)
```

For `artifacts_upload` + `jobs_create`, base64-encode a zip of the target
project, pass the returned artifact id as `input_artifact_id`, and poll
`jobs_status` until the job reaches `succeeded`/`failed`/`cancelled`.

## Upgrade and rollback

1. Back up PostgreSQL and artifacts; record the current release commit.
2. Build a release tarball or update the checkout, extract to a new
   `/opt/axyron-releases/<sha>` and point `current`/`/opt/axyron` at it.
   `rsync` the repository into `/opt/axyron` and re-run
   `/opt/axyron/.venv/bin/pip install --no-cache-dir '/opt/axyron[server]'`.
3. Install the new units and reload; migrations are forward-only.
4. Run the external checks above. Roll back by repointing the release and
   restoring the database backup if a migration is incompatible.

Never roll back by running an older binary against a newer schema without a
tested restore.

## Operational checks

- `GET /api/v1/health/ready` returns 503 with explicit reasons when migrations,
  artifact storage or entitlement trust anchors are missing.
- Audit events are append-only per tenant; export them before retention
  changes.
- Quota reservations settle exactly once. Reconcile `usage_reservations` with
  jobs and alert on stuck `reserved` rows older than the lease.
- Rotate `AXYRON_SERVER_SECRET_KEY` only with a planned re-login: it signs
  access/refresh tokens, CSRF secrets and download capabilities.
- Verify DuckDNS resolves to the current public IP and the router forwards
  80/443 to the host LAN IP.

## Infrastructure verification worker

`.github/workflows/infra-verification.yml` is the on-demand runner for checks
that a development host cannot execute:

- the full Linux test suite with the server extra installed;
- PostgreSQL migrations and the adapter against a real PostgreSQL 18 service;
- real bubblewrap namespaces: attestation, egress and read-only confinement,
  and a complete job through the worker (`tests/server/test_sandbox_bwrap.py`,
  gated by `AXYRON_TEST_BWRAP=1`);
- container build, compose validation, nginx syntax and systemd unit checks.

Trigger it with `gh workflow run infra-verification.yml --ref main` and follow
it with `gh run watch`. When `AXYRON_TEST_BWRAP=1` is set, a broken or
unavailable sandbox fails the job instead of skipping: that is the same
fail-closed rule the worker applies in production.

## Not covered here

- Staging load, restore drill and abuse tests required by M7/M8.
- Containerised worker isolation and a tested Docker seccomp/userns profile.

Those require infrastructure and credentials that are not present in this
repository and must be completed before scaling beyond the single host.

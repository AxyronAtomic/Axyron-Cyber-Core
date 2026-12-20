# Server deployment

Status: deployment artifacts for a single dedicated VPS. They have **not**
been applied to a real host from this repository state. Treat the commands as
the reviewed runbook to execute on staging, not as evidence of a live service.

The authoritative architecture and release gates remain
[`docs/SERVER_MIGRATION.md`](SERVER_MIGRATION.md). This document covers the
single-host topology that matches the application's current guards.

## Topology

```
Internet 443 ──> nginx (host, TLS) ──> API 127.0.0.1:8080 (systemd, non-root)
                                        │
                                        ├── PostgreSQL 127.0.0.1:5432
                                        └── artifacts /var/lib/axyron/artifacts
                                                  ▲
                        worker (systemd, non-root) ─┘  bubblewrap per job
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

- Linux VPS with a supported kernel, root SSH access with key authentication.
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

## Install

```bash
# 1. Service account and layout
groupadd --system axyron-core-svc
useradd --system --gid axyron-core-svc --home /var/lib/axyron --shell /usr/sbin/nologin --no-create-home axyron-core-svc
install -d -o axyron-core-svc -g axyron-core-svc -m 0750 /var/lib/axyron /var/lib/axyron/artifacts
install -d -o root -g axyron -m 0750 /etc/axyron

# 2. Code and virtualenv (copy the reviewed release tarball or git checkout)
rsync -a --delete ./ /opt/axyron/
python3 -m venv /opt/axyron/.venv
/opt/axyron/.venv/bin/pip install --no-cache-dir '/opt/axyron[server]'
chown -R root:root /opt/axyron

# 3. Configuration and secrets (never commit these)
install -o root -g axyron -m 0600 deploy/server.env.example /etc/axyron/server.env
python3 -c "import base64,secrets;print(base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b'=').decode())"
# paste the value into AXYRON_SERVER_SECRET_KEY, then fill the Platform values
install -o root -g axyron -m 0640 entitlement-keys.json /etc/axyron/entitlement-keys.json
```

The Platform must issue the entitlement verification public keys, the service
token, the base URL and the entitlement URL. There is no local fallback in
staging or production: `AXYRON_SERVER_AUTH_MODE=local` is rejected.

## Database

Use the optional compose service or a managed PostgreSQL instance:

```bash
mkdir -p deploy/secrets
openssl rand -base64 36 > deploy/secrets/postgres_password
bash deploy/postgres/generate-certs.sh
docker compose -f deploy/compose.postgres.yaml up -d
docker compose -f deploy/compose.postgres.yaml ps
```

Create the role/database if you do not use compose, using a strong password and
`scram-sha-256`. The API applies migrations on startup; the readiness endpoint
stays 503 (`migrations-not-applied`) until they succeed. Watch the first start
with `journalctl -u axyron-api -f`.

Backups: `pg_dump --format=custom` on a schedule plus a filesystem snapshot or
`restic`/`borg` backup of `/var/lib/axyron/artifacts`. Store backups encrypted
off-host and rehearse a restore into a scratch database before launch.
Artifacts are private, tenant-scoped files protected by filesystem permissions;
encrypt the volume or the backups at rest (LUKS, provider disk encryption,
restic/borg) and preserve file names, sizes and metadata for the download
capability to keep working.

## systemd

```bash
install -m 0644 deploy/systemd/axyron-api.service /etc/systemd/system/
install -m 0644 deploy/systemd/axyron-worker.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now axyron-api axyron-worker
systemctl status axyron-api axyron-worker
journalctl -u axyron-api -u axyron-worker -f
```

The worker logs `worker.started` after successful sandbox attestation. If it
exits with `worker refused to start: sandbox attestation failed`, fix the
host namespace policy; do not switch to `restricted-process`.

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

## nginx and TLS

```bash
certbot certonly --nginx -d core.example.com     # or install organisation certs
install -m 0644 deploy/nginx/axyron.conf /etc/nginx/conf.d/axyron.conf
# replace core.example.com and certificate paths in the installed file
nginx -t && systemctl reload nginx
```

The site config adds HSTS, request limits, edge rate limits, streams uploads
and sends the real client IP. The application still enforces its own rate
limits, CSRF, CSP and authorization; nginx is not the security boundary.

## Verification from outside

```bash
curl -fsS https://core.example.com/api/v1/health/live
curl -fsS https://core.example.com/api/v1/health/ready
curl -fsS https://core.example.com/ | head -n 5
curl -sSI https://core.example.com/ | grep -Ei 'strict-transport|content-security|x-frame'
ss -ltnp | grep -E ':8080|:5432'      # only loopback listeners
```

Use the remote CLI for an authenticated end-to-end check:

```bash
axyron login --server https://core.example.com
axyron agents list
axyron run agent.python_engineering_agent --target ./project --mode analyze
axyron jobs list
```

## Upgrade and rollback

1. Back up PostgreSQL and artifacts; record the current release commit.
2. Build a release tarball, verify its signature, extract to a new
   `/opt/axyron-releases/<sha>` and point the `current` symlink at it.
3. Install the new units and reload; migrations are forward-only.
4. Run the external checks above. Roll back by repointing `current` and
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

- Real Platform endpoints, service token and entitlement key issuance.
- DNS, TLS issuance and firewall changes for a real domain.
- Staging load, restore drill and abuse tests required by M7/M8.
- Containerised worker isolation and a tested Docker seccomp/userns profile.

Those require infrastructure and credentials that are not present in this
repository and must be completed before any production cutover.

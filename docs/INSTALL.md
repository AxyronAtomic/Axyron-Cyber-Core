# Local installation (developer/packaging baseline)

This repository now includes a minimal packaging baseline, not a finished end-user installer.

## Requirements
- Python 3.12+
- Linux/macOS/Windows supported by Python runtime; production OS support matrix is defined in `docs/SUPPORTED_PLATFORMS.md` and `docs/INSTALL_MATRIX.md`.
- Local loopback-only control service by default (`127.0.0.1`). The multiuser server platform has a separate deployment runbook: `docs/SERVER_DEPLOYMENT.md`.

## Install from source
```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install uv==0.13.6
uv lock
UV_PROJECT_ENVIRONMENT=.venv uv sync --python .venv/bin/python --no-dev --no-editable
```

The supported OS install scripts (`scripts/install/linux.sh`, `macos.sh`, and `windows.ps1`) install the pinned Astral `uv` executable inside the application's virtual environment, resolve the project and create/update `uv.lock`, then install from that resolved graph. No global `uv` installation is required. The `dependency_analyzer` catalog tool uses `uv tree --locked` to inspect the resolved direct/transitive dependency graph without changing the analyzed project. It returns `PARTIAL` when the lockfile is missing/stale and does not silently resolve or rewrite it. Because the current repository does not yet ship a reviewed, committed `uv.lock`, the source installer generates it during installation; dependency versions can therefore differ between installation dates until a lockfile is reviewed and committed with a release.

## Bootstrap explicit local admin
```bash
axyron-core bootstrap-admin --principal-id operator --agent-id local-admin --supported-task-types identity.principal.create,identity.credential.issue
```
Store the returned credential in an OS-protected secret manager. It is displayed once.

## Connect this local installation to AXYRON ATOMIC

Obtain the matching Ed25519 public-key trust file from a separately trusted, signed AXYRON-CORE release package. Do not download a trust key from an arbitrary URL, accept one from an account response, or generate a replacement key locally.

After installing the developer package and provisioning that trusted key file:

```bash
axyron-core core-activate --license-public-keys /trusted/path/axyron-core-license-keys.json
```

The command opens the system browser. Sign in to AXYRON ATOMIC and approve the CORE authorization request. The local client uses OAuth authorization-code + PKCE, registers this computer against the signed-in account, obtains a lease, verifies the signature and device binding, then stores the verified lease in encrypted local state. The bearer session is not persisted by the activation client.

Start the local service with license enforcement enabled:

```bash
axyron-core serve --require-license --license-public-keys /trusted/path/axyron-core-license-keys.json
```

The local service refuses startup if the cached lease is missing, invalid, expired, or signed by an untrusted key. The desktop now supports explicit online license synchronization: it checks subscription and installation status, clears the cached lease on confirmed inactivity/revocation, and fetches a fresh signed lease for an active device. It renews automatically when six hours or less remain on the signed lease, while the authenticated Platform session is still active. The desktop checks periodically and before each inference operation. If a transport-level failure (no HTTP response) proves Platform is unreachable, the local verifier may accept the lease only until its signed `offline_until` claim; HTTP errors, denials, and confirmed revocations never activate grace. A successful online check clears offline mode. Revocation cannot be discovered while the device is offline, so offline grace is a bounded availability trade-off, not proof that the subscription remains active. The public-key trust file must remain pinned and must be distributed through the trusted release channel.

**Release limitation:** this is a developer/source activation path, not a finished customer installer. Signed OS installers, verified native credential-manager operation in the packaged service context, trusted keyring packaging, fully packaged customer activation and production acceptance are still pending. The source credential-store allowlist includes the official macOS Keychain backend, but this is not yet validated against the installed LaunchAgent or a clean macOS account. Lease renewal is attempted automatically before expiry while the authenticated session remains valid, and can also be triggered manually. The OAuth session itself still expires after 24 hours and requires browser sign-in again; no refresh token is stored. Do not sell or advertise production-ready activation until those release requirements are complete.

## AXYRON ATOMIC model inference from local CORE

The Python integration boundary now includes `PlatformChatInferenceProvider`. It sends Core task context through the authenticated Platform chat API and requires a specific NanoGPT catalog model ID; `auto-model` is rejected so Core requests do not fall through to the private GPU worker route. Platform remains responsible for model-provider credentials, credit reservation/settlement and inference job reconciliation.

The adapter requires three dependencies from the local application composition:
- `PlatformAPIClient("https://api.axyronatomic.com")`
- A short-lived bearer `token_provider` callback. The callback must obtain an authenticated Platform session for the current user; the adapter does not persist bearer credentials.
- A `license_guard` callback that verifies the locally cached signed Core lease is active before each inference request.

The Core package now provides `EphemeralPlatformSession` as a thread-safe, process-memory token bridge. After the user completes the Platform sign-in flow, the desktop application can pass the returned access token and its verified Unix expiry to `session.activate(...)`; pass the session object itself as `token_provider`. Call `session.clear()` on logout, account switch, or authentication failure. The token is not persisted by this bridge and expires closed. This utility does not implement the browser OAuth callback or refresh flow; the desktop application remains responsible for obtaining and refreshing the authenticated session.

```python
from core.platform import EphemeralPlatformSession, PlatformAPIClient, PlatformChatInferenceProvider

platform_session = EphemeralPlatformSession()
# Call only after the user's Platform sign-in succeeds and token expiry is verified.
platform_session.activate(access_token, expires_at=access_token_expires_at)

provider = PlatformChatInferenceProvider(
    client=PlatformAPIClient("https://api.axyronatomic.com"),
    token_provider=platform_session,
    license_guard=verify_active_core_license,
    model_id=selected_nanogpt_model_id,
)

# On logout or account switch:
# platform_session.clear()
```

Example composition (the application must supply real callbacks and a model ID obtained from the authenticated `GET /api/chat/models` catalog):

```python
from core.platform import PlatformAPIClient, PlatformChatInferenceProvider

provider = PlatformChatInferenceProvider(
    client=PlatformAPIClient("https://api.axyronatomic.com"),
    token_provider=current_platform_access_token,
    license_guard=verify_active_core_license,
    model_id=selected_nanogpt_model_id,
)
```

For an explicitly selected NanoGPT catalog model, Platform accepts up to 8,192 output tokens, further capped by that model's advertised `maxOutputTokens` when supplied. The generic/automatic route and the native AXYRON checkpoint remain capped at 256 output tokens; this change does not raise the native model's runtime limit. NanoGPT prompt content is accepted up to 65,536 characters by the API, with the Core adapter using a 60,000-character transcript budget to leave room for role labels. Larger generations consume more provider cost and remain subject to the configured per-request USD reservation ceiling and actual usage settlement. The adapter polls accepted asynchronous jobs only through Platform's authenticated sync endpoint and returns text only after a confirmed successful job. A timeout raises `PlatformInferencePending` with the job ID; callers must preserve that state and must not retry as a new paid request or release credits.

**Integration status:** the adapter is wired as an optional Orchestrator agent through `LocalSecurityRuntime(inference_provider=...)`. The desktop now composes the selected provider with the durable local identity, capability, audit and license stores, and submits inference through `LocalSecurityRuntime.submit_catalog_task`; it does not call the provider directly from the GUI. Pending-job resume and explicit online license synchronization are exposed in the GUI. OAuth refresh is not implemented, and production-account acceptance remains outstanding. Do not claim that every Core agent is already using Platform inference. GPU.ai remains internal worker infrastructure and is not exposed as a customer model provider.

### Dispatch NanoGPT through the authorized local agent runtime

The provider can now be injected into `LocalSecurityRuntime`. This registers a dedicated `platform.inference.generate` agent with the existing Orchestrator; it does not bypass the Security Kernel. The application still owns the interactive sign-in flow and must supply a short-lived session-token callback, a locally verified license guard, and the selected model ID.

```python
from core.platform import PlatformAPIClient, PlatformChatInferenceProvider
from core.service.security_runtime import LocalSecurityRuntime

provider = PlatformChatInferenceProvider(
    client=PlatformAPIClient("https://api.axyronatomic.com"),
    token_provider=current_platform_access_token,
    license_guard=verify_active_core_license,
    model_id=selected_nanogpt_model_id,
)

runtime = LocalSecurityRuntime(
    identities=identity_store,
    capabilities=capability_set,
    audit=audit_trail,
    license_guard=local_core_license_guard,
    inference_provider=provider,
)
```

Submit inference as an ordinary authenticated task with type `platform.inference.generate`, a target/prompt, and the selected `requested_by` principal. The Orchestrator authorizes the registered agent and revalidates authorization before dispatch; the provider independently verifies the license and obtains the Platform bearer token for the request. Supply `messages` as a list of role/content objects to preserve conversation context, or use a single `prompt` string. The model output is marked untrusted and must never be passed directly to tool execution.

If Platform accepts a paid job but it is not complete before the adapter polling deadline, the Orchestrator persists the task as `pending` in the per-user SQLite task store with its existing NanoGPT job ID and conversation ID. This is deliberately not marked successful or automatically retried as a new paid request. Submit a new authenticated task of type `platform.inference.resume` with those existing IDs to poll the same paid job; this resume path never creates a second inference. The local UI still needs to expose this resume action and retain the pending task details.

The connection API and desktop screen expose resume for the same existing job without constructing a new chat request:

```python
result = await connection.resume_inference(
    conversation_id=pending_conversation_id,
    job_id=pending_job_id,
    request_id=pending_request_id,
)
```

This method requires an active Platform session, a currently selected catalog model, and a valid local signed lease. It calls the provider's existing-job sync path; it does not submit another message or create another paid inference. The desktop persists only opaque pending identifiers in its encrypted local index and exposes pending/completed states. Do not persist bearer tokens.

## Run service
```bash
axyron-core serve --port 8765
axyron-core status --port 8765
```

## systemd user service (Linux)

After running `scripts/install/linux.sh`, provision the trusted license
public-key JSON file at the path configured by
`license_public_keys_path` (the installer defaults to
`~/.local/share/axyron-core/trust/core-license-keys.json`). Then install and
start the user-scoped service:

```bash
bash scripts/service/install_systemd_user.sh
systemctl --user status axyron-core.service
~/.local/share/axyron-core/venv/bin/axyron-core status --port 8765
```

To request a controlled user-service restart and wait up to 30 seconds for
both systemd's active state and the loopback health endpoint:

```bash
~/.local/share/axyron-core/venv/bin/axyron-core systemd-restart-check --port 8765
```

For a deployment-specific version assertion, pass the expected installed
package version:

```bash
~/.local/share/axyron-core/venv/bin/axyron-core systemd-restart-check --port 8765 --expected-version 0.1.0
```

The health endpoint reports the installed `axyron-core` package version.
When running from an uninstalled source tree, that value can be
`unknown`; a version assertion will then fail closed.

To remove only the systemd unit while preserving the installation, config,
trusted license keys, license state, and databases:

```bash
bash scripts/service/uninstall_systemd_user.sh
```

The helper refuses to install/start the service unless the existing service
config explicitly has `license_required: true` and its pinned public-key file
exists. It starts the installed virtual-environment executable with the
existing `config/service.json`; it does not replace that config or reset the
license, trust file, or local databases. The unit uses systemd hardening (including private devices, namespace and realtime restrictions, a restricted address-family set, and a private umask) and
allows writes only under the installation prefix and the default per-user
state directory (`$XDG_STATE_HOME/axyron-core/state`, or
`~/.local/state/axyron-core/state`). If the config explicitly places a database or alert sink elsewhere, the
helper resolves its path relative to the installation prefix (unless
absolute), creates its parent directory, and adds that directory to the
unit's `ReadWritePaths`.

The installer requires systemd 233 or newer before writing the unit, because the configured sandbox uses directives introduced by that generation. Older versions fail closed without writing or starting the service.

This is a systemd **user** service: it runs with the logged-in user's
permissions and normally starts when that user session is active. The helper
does not enable lingering or change login-session policy. It does not yet
connect the release lifecycle's restart/health-check callbacks to systemd, and
it is not an unattended updater.

## Security defaults
- Control service binds loopback only.
- No secrets in config files; config loader rejects secret-like keys.
- Identity/capability/audit/state DBs are per-user local SQLite files.
- Assessment outbox alert sink path can be configured; payload-free JSONL only.

## Still missing for production
Signed installers, SBOM/dependency scanning in CI release, OS-native service managers for macOS/Windows, update/rollback/uninstall, OS-protected credential/key stores, backup/restore/key rotation runbooks, and production acceptance review are tracked in `docs/RELEASE.md`, `docs/INSTALL_MATRIX.md` and `docs/SERVER_DEPLOYMENT.md`.


### Composed desktop-to-Platform connection

The Core package now provides `CorePlatformConnection` to compose the already-implemented PKCE browser login, device/license activation, in-memory session, authenticated NanoGPT catalog, and locally verified license guard. The host application must call this from its explicit Connect action and provide the trusted public-key file from the signed release channel.

```python
import asyncio
from core.platform import CorePlatformConnection

connection = CorePlatformConnection(
    license_public_keys_path="/trusted/path/axyron-core-license-keys.json",
)

# Run from the desktop application's async integration layer.
activation = await connection.connect()
available_models = connection.models
provider = connection.select_model(available_models[0].id)

# Compose the existing identity/capability/audit stores from the local host.
runtime = LocalSecurityRuntime(
    identities=identity_store,
    capabilities=capability_set,
    audit=audit_trail,
    license_guard=connection.license_guard,
    inference_provider=provider,
)

# On logout/account switch, stop dispatching tasks before disconnecting:
connection.disconnect()
```

`connect()` opens the system browser for explicit AXYRON ATOMIC sign-in, validates the returned session, registers/renews this installation, verifies and caches the signed lease, and loads the authenticated NanoGPT catalog. Automatic mode is excluded from the selectable Core model list. `select_model()` accepts only an ID from the current catalog and re-verifies the local signed lease before returning a provider. The token remains process-memory-only and `disconnect()` clears it. `renew_license()` renews the existing installation; it does not create a second device. `sync_license()` first checks the authenticated subscription and installation list, disables the cached lease if the server confirms inactivity or revocation, and otherwise obtains and verifies a fresh signed lease. Revocation is enforced on the next successful online sync; it is not instantaneous while the device is offline.

**Boundary:** the Tkinter desktop now has an AXYRON ATOMIC tab with browser Connect, Disconnect, authenticated NanoGPT catalog loading, and model selection. A separate NanoGPT tab submits prompts through a locally composed `LocalSecurityRuntime`; the AXYRON ATOMIC tab also provides an explicit **Sincronizar licencia** action that checks server-side subscription and device status before renewing the signed lease; the local principal must already have narrowly scoped `task.execute` capabilities for agent `platform.nanogpt.inference` and resources `task:platform.inference.generate:*` and `task:platform.inference.resume:*`. No capability is silently created by the desktop. When a provider accepts an asynchronous job, the GUI retains its opaque job, conversation and original request identifiers in memory and enables **Reanudar trabajo pendiente**. Resume uses the existing job-sync endpoint and preserves the original request ID; it does not submit another chat completion or create another inference charge. Pending references (`task_id`, `job_id`, `conversation_id`, and the original `request_id`) are persisted across desktop restarts in the local encrypted secrets database using AES-256-GCM. Each encrypted record is scoped to the local principal; prompts, model responses, and bearer tokens are not stored in this index. The encryption key is kept in a separate local key file with owner-only POSIX permissions. This is encryption at rest, not a hardware-backed keystore: malware or an attacker controlling the same OS user account may be able to access both files. Resume still requires a fresh authenticated Platform session, a valid local license, and the narrowly scoped local capability. The current AXYRON Platform API does not expose a refresh-token/session-renewal endpoint for this desktop OAuth flow, so Core deliberately does not attempt silent renewal or store OAuth refresh credentials. If the access token expires or the API returns HTTP 401, the GUI clears the in-memory session and asks the user to sign in again in the browser; encrypted pending-job references remain on disk and can be loaded again after model selection. OAuth access-token renewal/refresh is not implemented; after the 24-hour Platform session expires, the user must sign in again. This is an implemented local execution path, not production acceptance; no real account/device end-to-end acceptance has been performed.


### Launch the connected desktop shell

Start the local control service first, then export its local bearer credential into the current process environment. Launch the desktop with the pinned Core license public-key file and the local principal/agent identity:

```bash
export AXYRON_LOCAL_TOKEN="<credential-issued-by-local-bootstrap>"
axyron-core desktop \\
  --license-public-keys "/trusted/path/axyron-core-license-keys.json" \\
  --requested-by "local-principal-id" \\
  --agent-id "your-registered-agent-id" \\
  --agent-name "Axyron-Core Desktop" \\
  --supported-task-types "your.registered.task"
```

The AXYRON ATOMIC tab performs browser sign-in and device/license activation in a background worker, shows the authenticated model catalog, and allows selection of a specific NanoGPT model. The NanoGPT tab dispatches a prompt through the local Security Kernel. Before using inference, provision the local principal with a narrowly scoped grant for the inference agent, for example by running bootstrap for a new principal with `--agent-id platform.nanogpt.inference --supported-task-types platform.inference.generate,platform.inference.resume`, or by using the existing capability-provisioning workflow for that exact agent and task type. Do not grant unrelated task types. The local bearer credential is read from the environment and is never written by the desktop command.


### Session-expiry warning and renewal race handling

The desktop now checks the in-memory Platform session lifetime every minute. When 15 minutes or less remain, it warns the user to reconnect in the browser; when the session expires, it disables the connected inference path and asks for explicit sign-in. This is a warning/recovery aid, not OAuth refresh: no refresh token is stored and no silent renewal occurs. Pending-job references remain encrypted locally and can be loaded after reconnecting and selecting a model.

During lease renewal, a device can be revoked after the initial license-status check but before the signed-lease request. If lease renewal fails, Core performs a second authenticated status read. It clears the cached lease only when that second response explicitly confirms an inactive subscription or revoked/missing installation. A failed, malformed, or transient second read does not count as revocation evidence and does not erase the previously cached lease. The next successful online sync remains authoritative.

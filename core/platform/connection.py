"""End-to-end local connection from AXYRON-CORE to the authenticated Platform.

This composition owns browser sign-in, ephemeral bearer-token lifetime, local
signed-license verification, and the user's explicit NanoGPT model selection.
It does not persist Platform session tokens or execute model output as tools.
"""
from __future__ import annotations

import time
import json
import threading
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from core.licensing.keyring import load_trusted_public_keys
from core.licensing.state import LocalLicenseStateStore
from core.platform.client import PlatformAPIClient, PlatformAPIError
from core.platform.capabilities import PlatformCapabilityGrant, PlatformCapabilitySet, PlatformPlanRule
from core.platform.inference import PlatformChatInferenceProvider
from core.licensing.oauth import authorize_in_browser
from core.platform.session import EphemeralPlatformSession
from core.platform.service_auth import CoreServiceAuth, CoreServiceAuthError




class VerifiedLocalLicenseGuard:
    """Runtime guard that re-verifies the pinned local lease on every check."""

    def __init__(
        self, state: LocalLicenseStateStore, trusted_public_keys: Mapping[str, bytes],
        *, platform_unreachable: Callable[[], bool] | None = None,
    ) -> None:
        self._state = state
        self._keys = dict(trusted_public_keys)
        self._platform_unreachable = platform_unreachable or (lambda: False)

    def verify(self):
        return self._state.verify_cached_lease(
            trusted_public_keys=self._keys, now=int(time.time()),
            platform_unreachable=self._platform_unreachable(),
        )

    def verify_startup(self):
        return self.verify()



def _activation_module():
    """Resolve the activation client lazily to break the licensing/platform
    package import cycle: activation needs core.platform.client, whose package
    __init__ re-exports this connection module."""
    from core.licensing import activation as _activation
    return _activation

@dataclass(frozen=True, slots=True)
class PlatformModel:
    id: str
    name: str
    context_length: int | None
    max_output_tokens: int | None


@dataclass(frozen=True, slots=True)
class CorePlatformConnectionStatus:
    connected: bool
    licensed: bool
    account_email: str | None
    installation_id: str | None
    selected_model_id: str | None


class CorePlatformConnection:
    """Authenticated, license-gated connection used by the local Core host.

    The caller must obtain the public-key file from a separately trusted Core
    release. The access token is held only in EphemeralPlatformSession memory.
    """

    def __init__(
        self,
        *,
        api_base_url: str = "https://api.axyronatomic.com",
        web_base_url: str = "https://axyronatomic.com",
        license_public_keys_path: str,
        device_name: str = "Axyron-Core",
        core_version: str = "0.1.0",
        principal_binder: Callable[[], str | None] | None = None,
        state: LocalLicenseStateStore | None = None,
    ) -> None:
        if not isinstance(license_public_keys_path, str) or not license_public_keys_path.strip():
            raise ValueError("a trusted CORE license public-key file is required")
        # This connection carries OAuth codes and bearer tokens. Do not allow
        # environment/config overrides to redirect credentials to another HTTPS host.
        if api_base_url != "https://api.axyronatomic.com":
            raise ValueError("CORE Platform connection requires https://api.axyronatomic.com")
        if web_base_url != "https://axyronatomic.com":
            raise ValueError("CORE browser connection requires https://axyronatomic.com")
        self._api = PlatformAPIClient(api_base_url)
        self._web_base_url = web_base_url
        self._keys: Mapping[str, bytes] = load_trusted_public_keys(license_public_keys_path)
        if not self._keys:
            raise ValueError("trusted CORE license public-key file contains no keys")
        self._state = state or LocalLicenseStateStore()
        self._owns_state = state is None
        self._session = EphemeralPlatformSession()
        self._service_auth: CoreServiceAuth | None = None
        self._device_name = device_name
        self._core_version = core_version
        self._activation = _activation_module().CoreLicenseActivationClient(
            self._api, self._state, trusted_public_keys=self._keys,
        )
        self._account_email: str | None = None
        self._selected_model_id: str | None = None
        self._models: tuple[PlatformModel, ...] = ()
        # Platform grants are entitlements for ONE authenticated local principal.
        # The caller supplies a binder that resolves the currently authenticated
        # principal ID; the snapshot denies every unbound or foreign principal.
        self._principal_binder: Callable[[], str | None] | None = principal_binder
        self._capabilities = PlatformCapabilitySet()
        self._capabilities.set_usage_callbacks(self._reserve_platform_usage, self._settle_platform_usage)
        self._policy_rules: tuple[PlatformPlanRule, ...] = ()
        self._bound_capability_sets: dict[str, PlatformCapabilitySet] = {}
        self._capability_installation_id: str | None = None
        self._platform_unreachable = False
        self._lease_renewal_margin_seconds = 6 * 60 * 60
        self._lifecycle_lock = threading.RLock()
        self._active_operations = 0
        self._lifecycle_generation = 0
        self._close_requested = False

    def _get_service_auth(self) -> CoreServiceAuth:
        """Return one shared rotator so concurrent connection calls serialize refresh."""
        with self._lifecycle_lock:
            if self._service_auth is None:
                self._service_auth = CoreServiceAuth(self._api)
            return self._service_auth

    def _begin_operation(self) -> int:
        """Acquire a lifecycle lease without blocking the GUI thread on I/O."""
        with self._lifecycle_lock:
            if self._close_requested:
                raise PlatformAPIError("Axyron CORE Platform connection is closed")
            self._active_operations += 1
            return self._lifecycle_generation

    def _assert_operation_active(self, generation: int) -> None:
        with self._lifecycle_lock:
            if self._close_requested or generation != self._lifecycle_generation:
                raise PlatformAPIError("Axyron CORE Platform operation was canceled by a lifecycle change")

    def _end_operation(self) -> None:
        should_close = False
        with self._lifecycle_lock:
            self._active_operations -= 1
            if self._active_operations < 0:
                self._active_operations = 0
                raise RuntimeError("CORE Platform operation lifecycle underflow")
            should_close = self._close_requested and self._active_operations == 0 and self._owns_state
        if should_close:
            self._state.close()

    @property
    def token_provider(self) -> EphemeralPlatformSession:
        """Return the callable token provider; it never exposes token contents."""
        return self._session

    def cloud_manager_tool(self):
        """Create the read-only Railway adapter bound to this live Platform session."""
        from core.platform.cloud_manager import AuthorizedCloudManagerTool
        return AuthorizedCloudManagerTool(
            self._api, self._session, self.license_guard,
            installation_id_provider=lambda: self._capability_installation_id if self._session.active else None,
        )

    @property
    def license_guard(self) -> VerifiedLocalLicenseGuard:
        """Return the local signed-lease guard for Security Kernel composition."""
        return VerifiedLocalLicenseGuard(
            self._state, self._keys,
            platform_unreachable=lambda: self._platform_unreachable,
        )

    @property
    def models(self) -> tuple[PlatformModel, ...]:
        return self._models

    @property
    def capabilities(self) -> PlatformCapabilitySet:
        """Return the current Platform-issued capability snapshot.

        The snapshot is re-bound to the currently authenticated local
        principal on every read so a revoked or switched identity can never
        keep using grants fetched under a previous principal.
        """
        bound = self._bound_capabilities()
        return bound

    def capabilities_for_principal(self, principal_id: str) -> PlatformCapabilitySet:
        """Return one live capability view whose grants track refresh and revocation."""
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("a non-empty authenticated principal_id is required")
        with self._lifecycle_lock:
            bound_sets = getattr(self, "_bound_capability_sets", None)
            if bound_sets is None:
                bound_sets = {}
                self._bound_capability_sets = bound_sets
            bound = bound_sets.get(principal_id)
            if bound is None:
                for previous in bound_sets.values():
                    previous.replace(())
                bound_sets.clear()
                bound = PlatformCapabilitySet(
                    self._capabilities.grants,
                    principal_id=principal_id,
                    principal_provider=getattr(self, "_principal_binder", None),
                    usage_reserver=self._reserve_platform_usage,
                    usage_settler=self._settle_platform_usage,
                )
                bound.replace_policy(self._policy_rules)
                bound_sets[principal_id] = bound
            return bound

    async def _reserve_platform_usage(
        self, *, agent_id: str, skill_id: str, principal_id: str
    ) -> dict[str, Any]:
        if not self._session.active:
            raise PlatformAPIError("Platform session is not active")
        snapshot = self._state.snapshot()
        installation_id = snapshot.installation_id
        if not installation_id:
            raise PlatformAPIError("Core installation is not registered")
        key = "core-exec:" + uuid.uuid4().hex
        return await self._api.post_json(
            "api/core/usage/reservations",
            {"installationId": installation_id, "agentId": agent_id,
             "skillId": skill_id, "idempotencyKey": key},
            bearer_token=await self._platform_bearer(),
            request_id="usage-reserve-" + key[-20:],
            idempotency_key=key,
        )

    async def _settle_platform_usage(
        self, *, reservation_id: str, outcome: str, principal_id: str
    ) -> dict[str, Any]:
        if not self._session.active:
            raise PlatformAPIError("Platform session is not active")
        snapshot = self._state.snapshot()
        installation_id = snapshot.installation_id
        if not installation_id:
            raise PlatformAPIError("Core installation is not registered")
        return await self._api.post_json(
            f"api/core/usage/reservations/{reservation_id}/settle",
            {"installationId": installation_id, "outcome": outcome},
            bearer_token=await self._platform_bearer(),
            request_id="usage-settle-" + reservation_id[:20],
            idempotency_key="usage-settle:" + reservation_id,
        )

    def _replace_capabilities(self, grants: tuple[PlatformCapabilityGrant, ...]) -> None:
        """Refresh the source snapshot and every runtime-bound view."""
        self._capabilities.replace(grants)
        with self._lifecycle_lock:
            for bound in getattr(self, "_bound_capability_sets", {}).values():
                bound.replace(grants)

    def _replace_policy(self, rules: tuple[PlatformPlanRule, ...]) -> None:
        """Replace plan-level ceilings in the source and principal-bound views."""
        self._policy_rules = rules
        self._capabilities.replace_policy(rules)
        with self._lifecycle_lock:
            for bound in getattr(self, "_bound_capability_sets", {}).values():
                bound.replace_policy(rules)

    def _bound_capabilities(self) -> PlatformCapabilitySet:
        """Resolve and reuse the current authenticated principal's live view."""
        principal_binder = getattr(self, "_principal_binder", None)
        if principal_binder is None:
            return self._capabilities
        principal_id = principal_binder()
        if not isinstance(principal_id, str) or not principal_id.strip():
            return PlatformCapabilitySet()
        return self.capabilities_for_principal(principal_id)

    async def refresh_capabilities(self) -> PlatformCapabilitySet:
        """Fetch only active grants bound to this authenticated installation."""
        generation = self._begin_operation()
        try:
            self._assert_operation_active(generation)
            snapshot = self._state.snapshot()
            installation_id = snapshot.installation_id
            if not self._session.active or not installation_id:
                raise PlatformAPIError("connect and activate a CORE installation before loading capabilities")
            self._state.verify_cached_lease(
                trusted_public_keys=self._keys, now=int(time.time()),
                platform_unreachable=self._platform_unreachable,
            )
            # A valid signature alone cannot reveal server-side lease revocation.
            # Confirm the exact signed JTI before refreshing any remote grants.
            remote_lease = await self._activation.check_remote_status(bearer_token=await self._platform_bearer())
            if remote_lease.get("status") != "active":
                raise PlatformAPIError("CORE lease expired; renew the signed lease before refreshing capabilities", status_code=409)
            self._assert_operation_active(generation)
            payload = await self._api.get_json(
                f"api/core/capabilities/installations/{installation_id}",
                bearer_token=await self._platform_bearer(), request_id=f"caps-{installation_id[:24]}",
            )
            self._assert_operation_active(generation)
            if payload.get("ok") is not True or payload.get("installationId") != installation_id:
                raise PlatformAPIError("Axyron Platform returned an invalid Core capability snapshot")
            raw_grants = payload.get("grants")
            if not isinstance(raw_grants, list):
                raise PlatformAPIError("Axyron Platform returned an invalid Core capability list")
            grants: list[PlatformCapabilityGrant] = []
            for item in raw_grants:
                if not isinstance(item, dict):
                    raise PlatformAPIError("Axyron Platform returned an invalid Core capability grant")
                expires_at = item.get("expires_at", item.get("expiresAt"))
                try:
                    if isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool):
                        expiry = datetime.fromtimestamp(float(expires_at) / 1000.0, timezone.utc)
                    elif isinstance(expires_at, str):
                        expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                        if expiry.tzinfo is None:
                            raise ValueError("naive expiry")
                        expiry = expiry.astimezone(timezone.utc)
                    else:
                        raise ValueError("missing expiry")
                except (TypeError, ValueError, OverflowError):
                    raise PlatformAPIError("Core capability grant has invalid expiry") from None
                limits = item.get("limits_json", item.get("limits", {}))
                if isinstance(limits, str):
                    try:
                        limits = json.loads(limits)
                    except Exception:
                        raise PlatformAPIError("Core capability grant has invalid limits") from None
                if not isinstance(limits, dict):
                    raise PlatformAPIError("Core capability grant has invalid limits")
                required_text = (
                    "id", "agent_id", "skill_id", "tool_id",
                    "action", "resource", "risk_level",
                )
                if any(
                    not isinstance(item.get(field), str) or not item[field].strip()
                    for field in required_text
                ):
                    raise PlatformAPIError("Axyron Platform returned an invalid Core capability grant")
                approval_required = item.get("approval_required")
                if not isinstance(approval_required, bool):
                    raise PlatformAPIError("Core capability grant has invalid approval_required")
                try:
                    grants.append(PlatformCapabilityGrant(
                        grant_id=item["id"],
                        agent_id=item["agent_id"],
                        skill_id=item["skill_id"],
                        tool_id=item["tool_id"],
                        action=item["action"],
                        resource=item["resource"],
                        risk_level=item["risk_level"],
                        approval_required=approval_required,
                        limits=limits,
                        expires_at=expiry,
                    ))
                except (KeyError, TypeError, ValueError):
                    raise PlatformAPIError("Axyron Platform returned an invalid Core capability grant") from None
            policy_payload = await self._api.get_json(
                f"api/core/policy?installationId={installation_id}",
                bearer_token=await self._platform_bearer(), request_id=f"policy-{installation_id[:24]}",
            )
            self._assert_operation_active(generation)
            if policy_payload.get("ok") is True and policy_payload.get("status") == "inactive":
                # A Free account or ended subscription is an entitlement denial,
                # not a network outage. Clear all cached grants immediately.
                self._replace_capabilities(())
                self._replace_policy(())
                self._capability_installation_id = installation_id
                self._platform_unreachable = False
                return self._capabilities
            if (
                policy_payload.get("ok") is not True
                or policy_payload.get("status") != "active"
                or policy_payload.get("installationId") != installation_id
                or not isinstance(policy_payload.get("planId"), str)
            ):
                raise PlatformAPIError("Axyron Platform returned no active Core plan policy")
            raw_policy = policy_payload.get("capabilities")
            if not isinstance(raw_policy, list):
                raise PlatformAPIError("Axyron Platform returned an invalid Core plan policy")
            policy_rules: list[PlatformPlanRule] = []
            for item in raw_policy:
                if not isinstance(item, dict):
                    raise PlatformAPIError("Axyron Platform returned an invalid Core plan rule")
                subject_type = item.get("subjectType")
                subject_id = item.get("subjectId")
                access_level = item.get("accessLevel")
                enabled = item.get("enabled")
                if (
                    not isinstance(subject_type, str)
                    or not isinstance(subject_id, str)
                    or not isinstance(access_level, str)
                    or not isinstance(enabled, bool)
                ):
                    raise PlatformAPIError("Axyron Platform returned an invalid Core plan rule")
                try:
                    policy_rules.append(PlatformPlanRule(
                        subject_type=subject_type,
                        subject_id=subject_id,
                        access_level=access_level,
                        enabled=enabled,
                    ))
                except (TypeError, ValueError):
                    raise PlatformAPIError("Axyron Platform returned an invalid Core plan rule") from None
            if len({(rule.subject_type, rule.subject_id) for rule in policy_rules}) != len(policy_rules):
                raise PlatformAPIError("Axyron Platform returned duplicate Core plan rules")
            self._replace_capabilities(tuple(grants))
            self._replace_policy(tuple(policy_rules))
            self._capability_installation_id = installation_id
            self._platform_unreachable = False
            return self._capabilities
        except Exception as exc:
            # Never retain a previously fetched grant snapshot after a failed
            # refresh. Only a transport-level failure proves the API is unreachable;
            # an online denial/revocation must never be reclassified as an outage.
            self._replace_capabilities(())
            self._replace_policy(())
            self._capability_installation_id = None
            self._platform_unreachable = isinstance(exc, PlatformAPIError) and exc.status_code is None
            raise
        finally:
            self._end_operation()

    @property
    def status(self) -> CorePlatformConnectionStatus:
        snapshot = self._state.snapshot()
        licensed = False
        if snapshot.installation_id and snapshot.lease_token:
            try:
                self._state.verify_cached_lease(
                    trusted_public_keys=self._keys, now=int(time.time()),
                    platform_unreachable=self._platform_unreachable,
                )
                licensed = True
            except Exception:
                licensed = False
        return CorePlatformConnectionStatus(
            connected=self._session.active,
            licensed=licensed,
            account_email=self._account_email,
            installation_id=snapshot.installation_id,
            selected_model_id=self._selected_model_id,
        )

    async def _platform_bearer(self) -> str:
        """Return a live access token, rotating the OS-vault refresh token when needed."""
        if self._session.active and self._session.seconds_remaining > 60:
            return self._session()
        snapshot = self._state.snapshot()
        if not snapshot.installation_id:
            return self._session()
        service_auth = self._get_service_auth()
        try:
            access = await service_auth.refresh_access_token(
                installation_id=snapshot.installation_id,
            )
        except CoreServiceAuthError as exc:
            if exc.reauthentication_required:
                self._session.clear()
            raise PlatformAPIError("Axyron Platform service authentication is unavailable") from None
        self._session.activate(
            access.access_token,
            expires_at=time.time() + access.expires_in,
        )
        return self._session()

    async def connect(self) -> "LicenseActivationResult":
        """Restore the saved installation session, or perform browser sign-in once."""
        generation = self._begin_operation()
        try:
            self._assert_operation_active(generation)
            self._replace_capabilities(())
            self._replace_policy(())
            self._capability_installation_id = None
            self._platform_unreachable = False

            snapshot = self._state.snapshot()
            if snapshot.installation_id:
                service_auth = self._get_service_auth()
                try:
                    saved_access = await service_auth.refresh_access_token(
                        installation_id=snapshot.installation_id,
                    )
                except CoreServiceAuthError as exc:
                    if not exc.reauthentication_required:
                        raise PlatformAPIError(
                            "saved Core service authentication could not be refreshed"
                        ) from None
                else:
                    self._session.activate(
                        saved_access.access_token,
                        expires_at=time.time() + saved_access.expires_in,
                    )
                    try:
                        session = await self._activation.session_info(
                            bearer_token=self._session(),
                        )
                        user = session.get("user")
                        self._account_email = user.get("email") if isinstance(user, dict) else None
                        result = await self._activation.renew(
                            bearer_token=await self._platform_bearer(),
                        )
                        self._assert_operation_active(generation)
                        await self.refresh_models()
                        self._assert_operation_active(generation)
                        await self.refresh_capabilities()
                        self._assert_operation_active(generation)
                        return result
                    except Exception:
                        self._session.clear()
                        self._account_email = None
                        raise

            self._session.clear()
            self._account_email = None
            oauth = await authorize_in_browser(
                self._api, web_base_url=self._web_base_url,
            )
            self._assert_operation_active(generation)
            self._session.activate(
                oauth.access_token, expires_at=time.time() + oauth.expires_in,
            )
            try:
                session = await self._activation.session_info(
                    bearer_token=self._session(),
                )
                self._assert_operation_active(generation)
                user = session.get("user")
                self._account_email = user.get("email") if isinstance(user, dict) else None
                result = await self._activation.activate(
                    bearer_token=self._session(),
                    device_name=self._device_name,
                    platform=current_platform_name(),
                    core_version=self._core_version,
                )
                self._assert_operation_active(generation)
                await self.refresh_models()
                self._assert_operation_active(generation)
                await self.refresh_capabilities()
                self._assert_operation_active(generation)
                service_auth = self._get_service_auth()
                service_access = await service_auth.bootstrap(
                    refresh_token=oauth.refresh_token,
                    installation_id=result.installation_id,
                )
                self._session.activate(
                    service_access.access_token,
                    expires_at=time.time() + service_access.expires_in,
                )
                self._assert_operation_active(generation)
                return result
            except Exception:
                self._session.clear()
                self._account_email = None
                raise
        finally:
            self._end_operation()

    async def refresh_models(self) -> tuple[PlatformModel, ...]:
        """Fetch authenticated catalog and expose selectable NanoGPT entries only."""
        generation = self._begin_operation()
        try:
            self._assert_operation_active(generation)
            payload = await self._api.get_json(
                "api/chat/models", bearer_token=await self._platform_bearer(),
            )
            self._assert_operation_active(generation)
            raw_models = payload.get("models")
            if payload.get("ok") is not True or payload.get("provider") != "nanogpt" or not isinstance(raw_models, list):
                raise PlatformAPIError("Axyron Platform returned an invalid NanoGPT model catalog")
            models: list[PlatformModel] = []
            for item in raw_models:
                if not isinstance(item, dict) or item.get("automatic") is True:
                    continue
                model_id = item.get("id")
                name = item.get("name")
                if not isinstance(model_id, str) or not model_id.strip() or model_id == "auto-model":
                    continue
                if not isinstance(name, str) or not name.strip():
                    continue
                context = item.get("contextLength", item.get("context_length"))
                output = item.get("maxOutputTokens", item.get("max_output_tokens"))
                models.append(PlatformModel(
                    id=model_id,
                    name=name,
                    context_length=context if isinstance(context, int) and not isinstance(context, bool) and context > 0 else None,
                    max_output_tokens=output if isinstance(output, int) and not isinstance(output, bool) and output > 0 else None,
                ))
            if not models:
                raise PlatformAPIError("Axyron Platform has no selectable NanoGPT models")
            self._assert_operation_active(generation)
            self._models = tuple(models)
            if self._selected_model_id not in {model.id for model in self._models}:
                self._selected_model_id = None
            return self._models
        finally:
            self._end_operation()

    def select_model(self, model_id: str) -> PlatformChatInferenceProvider:
        """Select a model shown by the authenticated catalog and create its provider."""
        if not isinstance(model_id, str) or model_id not in {model.id for model in self._models}:
            raise ValueError("select a model from the current authenticated NanoGPT catalog")
        self._state.verify_cached_lease(
            trusted_public_keys=self._keys, now=int(time.time()),
            platform_unreachable=self._platform_unreachable,
        )
        self._selected_model_id = model_id

        def license_guard() -> bool:
            try:
                self._state.verify_cached_lease(
                    trusted_public_keys=self._keys, now=int(time.time()),
                    platform_unreachable=self._platform_unreachable,
                )
                return True
            except Exception:
                return False

        return PlatformChatInferenceProvider(
            client=self._api,
            token_provider=self._platform_bearer,
            license_guard=license_guard,
            model_id=model_id,
        )

    async def resume_inference(
        self, *, conversation_id: str, job_id: str, request_id: str, task_id: str | None = None,
    ):
        """Resume polling an existing paid NanoGPT job without creating a new charge."""
        generation = self._begin_operation()
        try:
            self._assert_operation_active(generation)
            if not self._session.active:
                raise PlatformAPIError("connect to AXYRON ATOMIC before resuming inference")
            if not self._selected_model_id:
                raise PlatformAPIError("select a NanoGPT catalog model before resuming inference")
            provider = self.select_model(self._selected_model_id)
            result = await provider.poll_existing_job(
                conversation_id=conversation_id,
                job_id=job_id,
                request_id=request_id,
                task_id=task_id,
            )
            self._assert_operation_active(generation)
            return result
        finally:
            self._end_operation()

    @property
    def platform_unreachable(self) -> bool:
        """True only after a transport-level failure proves Platform is unreachable."""
        return self._platform_unreachable

    async def sync_license(self) -> "LicenseActivationResult":
        """Check subscription/device state and renew, or enter signed offline grace."""
        generation = self._begin_operation()
        try:
            self._assert_operation_active(generation)
            bearer = await self._platform_bearer()
            snapshot = self._state.snapshot()
            if not snapshot.installation_id:
                raise PlatformAPIError("this device has no active CORE installation")
            try:
                payload = await self._api.get_json("api/core/license", bearer_token=bearer)
            except PlatformAPIError as exc:
                self._assert_operation_active(generation)
                if exc.status_code is not None:
                    self._platform_unreachable = False
                    self._replace_capabilities(())
                    self._capability_installation_id = None
                    raise
                self._platform_unreachable = True
                # Capability grants are intentionally not accepted from offline cache.
                # The signed license can permit limited offline operation, but a revoked
                # or expired Platform capability must not remain usable during grace.
                self._replace_capabilities(())
                self._capability_installation_id = None
                verified = self._state.verify_cached_lease(
                    trusted_public_keys=self._keys, now=int(time.time()),
                    platform_unreachable=True,
                )
                self._assert_operation_active(generation)
                return _activation_module().LicenseActivationResult(snapshot.installation_id, snapshot.device_id, verified)

            self._assert_operation_active(generation)
            self._platform_unreachable = False
            if payload.get("ok") is not True or payload.get("product") != "axyron-core":
                self._replace_capabilities(())
                self._capability_installation_id = None
                raise PlatformAPIError("Platform returned an invalid CORE license status")
            if payload.get("status") != "active":
                self._state.clear_lease()
                self._selected_model_id = None
                self._replace_capabilities(())
                self._capability_installation_id = None
                raise PlatformAPIError("CORE subscription is inactive; the local license has been disabled")
            installations = payload.get("installations")
            if not isinstance(installations, list):
                self._replace_capabilities(())
                self._capability_installation_id = None
                raise PlatformAPIError("Platform returned an invalid installation list")
            current = next(
                (item for item in installations
                 if isinstance(item, dict) and item.get("id") == snapshot.installation_id),
                None,
            )
            if current is None or current.get("status") != "active":
                self._state.clear_lease()
                self._selected_model_id = None
                self._replace_capabilities(())
                self._capability_installation_id = None
                raise PlatformAPIError("This CORE device has been revoked or is no longer registered")
            try:
                result = await self._activation.renew(bearer_token=bearer)
                self._assert_operation_active(generation)
                await self.refresh_capabilities()
                self._assert_operation_active(generation)
                return result
            except _activation_module().CoreLicenseActivationError:
                self._replace_capabilities(())
                self._capability_installation_id = None
                self._assert_operation_active(generation)
                try:
                    latest = await self._api.get_json(
                        "api/core/license", bearer_token=bearer,
                    )
                    self._assert_operation_active(generation)
                    if latest.get("ok") is True and latest.get("product") == "axyron-core":
                        latest_installations = latest.get("installations")
                        latest_current = (
                            next((item for item in latest_installations
                                  if isinstance(item, dict)
                                  and item.get("id") == snapshot.installation_id), None)
                            if isinstance(latest_installations, list) else None
                        )
                        confirmed_inactive = (
                            latest.get("status") == "inactive"
                            or (
                                latest.get("status") == "active"
                                and isinstance(latest_installations, list)
                                and (
                                    latest_current is None
                                    or latest_current.get("status") == "revoked"
                                )
                            )
                        )
                        if confirmed_inactive:
                            self._state.clear_lease()
                            self._selected_model_id = None
                            self._replace_capabilities(())
                            self._capability_installation_id = None
                            raise PlatformAPIError(
                                "CORE subscription or this device became inactive during renewal; "
                                "the local license has been disabled"
                            )
                except PlatformAPIError:
                    raise
                except Exception:
                    pass
                raise
        finally:
            self._end_operation()

    async def renew_if_due(self) -> bool:
        """Poll server-side revocation on every checkpoint and renew near expiry."""
        generation = self._begin_operation()
        try:
            self._assert_operation_active(generation)
            if not self._session.active:
                return False
            try:
                lease = self._state.verify_cached_lease(
                    trusted_public_keys=self._keys, now=int(time.time()),
                    platform_unreachable=False,
                )
            except Exception:
                await self.sync_license()
                self._assert_operation_active(generation)
                return not self._platform_unreachable

            # A locally valid signature cannot reveal an administrator revocation.
            # Poll the exact registered JTI on every scheduled/protected checkpoint,
            # even when the lease still has hours remaining.
            try:
                remote = await self._activation.check_remote_status(bearer_token=await self._platform_bearer())
            except PlatformAPIError as exc:
                self._assert_operation_active(generation)
                if exc.status_code is not None:
                    self._platform_unreachable = False
                    self._replace_capabilities(())
                    self._capability_installation_id = None
                    raise
                # A failed status poll is not itself proof of revocation. Ask the
                # canonical license endpoint; it decides whether signed offline
                # grace is permitted and still clears online entitlement denials.
                await self.sync_license()
                self._assert_operation_active(generation)
                return not self._platform_unreachable
            self._assert_operation_active(generation)
            if remote.get("status") != "active":
                # The server has confirmed this lease expired. Re-enter the normal
                # entitlement/device validation and renewal path; revoked or inactive
                # records are rejected and clear local authority in check_remote_status.
                await self.sync_license()
                self._assert_operation_active(generation)
                return not self._platform_unreachable

            if lease.expires_at - int(time.time()) > self._lease_renewal_margin_seconds:
                return False
            await self.sync_license()
            self._assert_operation_active(generation)
            return not self._platform_unreachable
        finally:
            self._end_operation()

    async def renew_license(self) -> "LicenseActivationResult":
        """Renew the existing installation using the current authenticated session."""
        generation = self._begin_operation()
        try:
            self._assert_operation_active(generation)
            result = await self._activation.renew(bearer_token=await self._platform_bearer())
            self._assert_operation_active(generation)
            await self.refresh_capabilities()
            self._assert_operation_active(generation)
            return result
        finally:
            self._end_operation()

    async def logout(self) -> None:
        """Revoke this installation's remote OAuth family, then clear local credentials.

        Unlike disconnect(), logout contacts Platform and invalidates the complete
        refresh-token family. A transport failure leaves the saved credential
        intact so the caller can retry; an HTTP 401 means the remote bearer is
        already unusable and local credentials should be discarded.
        """
        generation = self._begin_operation()
        revoked = False
        installation_id: str | None = None
        try:
            self._assert_operation_active(generation)
            snapshot = self._state.snapshot()
            installation_id = snapshot.installation_id
            if not installation_id:
                raise PlatformAPIError("Core installation is not registered for remote logout")
            bearer = await self._platform_bearer()
            self._assert_operation_active(generation)
            try:
                response = await self._api.post_json(
                    "api/core/oauth/revoke",
                    {},
                    bearer_token=bearer,
                    request_id="core-revoke-" + uuid.uuid4().hex,
                )
            except PlatformAPIError as exc:
                if exc.status_code != 401:
                    raise
                # A previous revoke may have committed while its response was
                # lost. A 401 proves this bearer is no longer usable.
                revoked = True
            else:
                self._assert_operation_active(generation)
                if not isinstance(response, dict) or response.get("ok") is not True or response.get("revoked") is not True:
                    raise PlatformAPIError("Axyron Platform did not confirm Core session revocation")
                revoked = True

            try:
                self._get_service_auth().clear(installation_id=installation_id)
            except CoreServiceAuthError:
                raise PlatformAPIError(
                    "Remote Core session was revoked but its local credential could not be cleared"
                ) from None
        finally:
            if revoked:
                with self._lifecycle_lock:
                    self._lifecycle_generation += 1
                    self._session.clear()
                    self._platform_unreachable = False
                    self._account_email = None
                    self._selected_model_id = None
                    self._models = ()
                    self._replace_capabilities(())
                    self._replace_policy(())
                    self._capability_installation_id = None
            self._end_operation()

    def disconnect(self) -> None:
        """Invalidate the in-memory session and cancel lifecycle-owned operations.

        This is a local-only operation. Use the asynchronous logout() method when
        the remote Platform OAuth family must also be revoked.
        """
        with self._lifecycle_lock:
            if self._close_requested:
                return
            self._lifecycle_generation += 1
            self._session.clear()
            self._platform_unreachable = False
            self._account_email = None
            self._selected_model_id = None
            self._models = ()
            self._replace_capabilities(())
            self._capability_installation_id = None

    def close(self) -> None:
        """Close immediately when idle; otherwise defer durable-state close to the last worker."""
        should_close = False
        with self._lifecycle_lock:
            if self._close_requested:
                return
            self._close_requested = True
            self._lifecycle_generation += 1
            self._session.clear()
            self._replace_capabilities(())
            self._capability_installation_id = None
            self._platform_unreachable = False
            self._account_email = None
            self._selected_model_id = None
            self._models = ()
            should_close = self._active_operations == 0
        if should_close and self._owns_state:
            self._state.close()

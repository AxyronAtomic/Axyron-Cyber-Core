"""End-to-end local connection from AXYRON-CORE to the authenticated Platform.

This composition owns browser sign-in, ephemeral bearer-token lifetime, local
signed-license verification, and the user's explicit NanoGPT model selection.
It does not persist Platform session tokens or execute model output as tools.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from core.licensing.activation import CoreLicenseActivationClient, CoreLicenseActivationError, LicenseActivationResult, current_platform_name
from core.licensing.keyring import load_trusted_public_keys
from core.licensing.state import LocalLicenseStateStore
from core.platform.client import PlatformAPIClient, PlatformAPIError
from core.platform.inference import PlatformChatInferenceProvider
from core.platform.oauth import authorize_in_browser
from core.platform.session import EphemeralPlatformSession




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
        self._device_name = device_name
        self._core_version = core_version
        self._activation = CoreLicenseActivationClient(
            self._api, self._state, trusted_public_keys=self._keys,
        )
        self._account_email: str | None = None
        self._selected_model_id: str | None = None
        self._models: tuple[PlatformModel, ...] = ()
        self._platform_unreachable = False
        self._lease_renewal_margin_seconds = 6 * 60 * 60

    @property
    def token_provider(self) -> EphemeralPlatformSession:
        """Return the callable token provider; it never exposes token contents."""
        return self._session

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

    async def connect(self) -> LicenseActivationResult:
        """Open browser sign-in, activate this device, then load model catalog."""
        self._session.clear()
        self._platform_unreachable = False
        oauth = await authorize_in_browser(
            self._api, web_base_url=self._web_base_url,
        )
        self._session.activate(
            oauth.access_token, expires_at=time.time() + oauth.expires_in,
        )
        try:
            session = await self._activation.session_info(
                bearer_token=self._session(),
            )
            user = session.get("user")
            self._account_email = user.get("email") if isinstance(user, dict) else None
            result = await self._activation.activate(
                bearer_token=self._session(),
                device_name=self._device_name,
                platform=current_platform_name(),
                core_version=self._core_version,
            )
            await self.refresh_models()
            return result
        except Exception:
            self._session.clear()
            self._account_email = None
            raise

    async def refresh_models(self) -> tuple[PlatformModel, ...]:
        """Fetch authenticated catalog and expose selectable NanoGPT entries only."""
        payload = await self._api.get_json(
            "api/chat/models", bearer_token=self._session(),
        )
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
        self._models = tuple(models)
        if self._selected_model_id not in {model.id for model in self._models}:
            self._selected_model_id = None
        return self._models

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
            token_provider=self._session,
            license_guard=license_guard,
            model_id=model_id,
        )

    async def resume_inference(
        self, *, conversation_id: str, job_id: str, request_id: str, task_id: str | None = None,
    ):
        """Resume polling an existing paid NanoGPT job without creating a new charge.

        The caller must retain these opaque IDs from the original pending task.
        A currently connected session, selected catalog model, and valid local
        license are required. The provider's poll_existing_job path only syncs
        the existing job and retrieves its confirmed assistant response.
        """
        if not self._session.active:
            raise PlatformAPIError("connect to AXYRON ATOMIC before resuming inference")
        if not self._selected_model_id:
            raise PlatformAPIError("select a NanoGPT catalog model before resuming inference")
        provider = self.select_model(self._selected_model_id)
        return await provider.poll_existing_job(
            conversation_id=conversation_id,
            job_id=job_id,
            request_id=request_id,
            task_id=task_id,
        )

    @property
    def platform_unreachable(self) -> bool:
        """True only after a transport-level failure proves Platform is unreachable."""
        return self._platform_unreachable

    async def sync_license(self) -> LicenseActivationResult:
        """Check subscription/device state and renew, or enter signed offline grace.

        Only a transport failure with no HTTP status proves unreachability. HTTP
        denials and server errors never activate offline grace.
        """
        bearer = self._session()
        snapshot = self._state.snapshot()
        if not snapshot.installation_id:
            raise PlatformAPIError("this device has no active CORE installation")
        try:
            payload = await self._api.get_json("api/core/license", bearer_token=bearer)
        except PlatformAPIError as exc:
            if exc.status_code is not None:
                self._platform_unreachable = False
                raise
            self._platform_unreachable = True
            verified = self._state.verify_cached_lease(
                trusted_public_keys=self._keys, now=int(time.time()),
                platform_unreachable=True,
            )
            return LicenseActivationResult(snapshot.installation_id, snapshot.device_id, verified)

        self._platform_unreachable = False
        if payload.get("ok") is not True or payload.get("product") != "axyron-core":
            raise PlatformAPIError("Platform returned an invalid CORE license status")
        if payload.get("status") != "active":
            self._state.clear_lease()
            self._selected_model_id = None
            raise PlatformAPIError("CORE subscription is inactive; the local license has been disabled")
        installations = payload.get("installations")
        if not isinstance(installations, list):
            raise PlatformAPIError("Platform returned an invalid installation list")
        current = next(
            (item for item in installations
             if isinstance(item, dict) and item.get("id") == snapshot.installation_id),
            None,
        )
        if current is None or current.get("status") != "active":
            self._state.clear_lease()
            self._selected_model_id = None
            raise PlatformAPIError("This CORE device has been revoked or is no longer registered")
        try:
            return await self._activation.renew(bearer_token=bearer)
        except CoreLicenseActivationError:
            # The installation can be revoked after the status GET but before
            # the lease POST. Re-read authoritative status before deciding
            # whether to discard the cached lease; transient failures preserve it.
            try:
                latest = await self._api.get_json(
                    "api/core/license", bearer_token=bearer,
                )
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
                        raise PlatformAPIError(
                            "CORE subscription or this device became inactive during renewal; "
                            "the local license has been disabled"
                        )
            except PlatformAPIError:
                raise
            except Exception:
                # A failed or malformed second read is not proof of revocation.
                pass
            raise

    async def renew_if_due(self) -> bool:
        """Renew automatically when the signed lease has six hours or less left.

        Requires a still-active in-memory Platform session. If Platform cannot be
        reached, sync_license may accept only the lease's signed offline grace.
        """
        if not self._session.active:
            return False
        try:
            lease = self._state.verify_cached_lease(
                trusted_public_keys=self._keys, now=int(time.time()),
                platform_unreachable=False,
            )
        except Exception:
            await self.sync_license()
            return not self._platform_unreachable
        if lease.expires_at - int(time.time()) > self._lease_renewal_margin_seconds:
            return False
        await self.sync_license()
        return not self._platform_unreachable

    async def renew_license(self) -> LicenseActivationResult:
        """Renew the existing installation using the current authenticated session."""
        return await self._activation.renew(bearer_token=self._session())

    def disconnect(self) -> None:
        """Clear the in-memory Platform session; retain the signed local lease."""
        self._session.clear()
        self._platform_unreachable = False
        self._account_email = None
        self._selected_model_id = None
        self._models = ()

    def close(self) -> None:
        self.disconnect()
        if self._owns_state:
            self._state.close()

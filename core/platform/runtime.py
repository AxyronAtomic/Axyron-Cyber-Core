"""Fail-closed Platform inference runtime configuration from environment."""
from __future__ import annotations
import os
from dataclasses import dataclass
from core.platform.client import PlatformAPIClient
from core.platform.contract import CONTRACT_VERSION, decode_inference_response, encode_inference_request
from core.platform.inference import InferenceMessage, InferenceRequest, InferenceResult, MessageRole, PlatformInferenceProvider

@dataclass(frozen=True, slots=True)
class PlatformRuntimeConfig:
    base_url: str
    inference_endpoint: str
    token_env: str
    timeout_seconds: float = 20.0


def load_platform_runtime_config() -> PlatformRuntimeConfig | None:
    base=os.environ.get('AXYRON_PLATFORM_BASE_URL','').strip()
    endpoint=os.environ.get('AXYRON_PLATFORM_INFERENCE_ENDPOINT','').strip()
    token_env=os.environ.get('AXYRON_PLATFORM_TOKEN_ENV','AXYRON_PLATFORM_TOKEN').strip() or 'AXYRON_PLATFORM_TOKEN'
    if not base or not endpoint:
        return None
    timeout=float(os.environ.get('AXYRON_PLATFORM_TIMEOUT_SECONDS','20') or '20')
    return PlatformRuntimeConfig(base_url=base, inference_endpoint=endpoint, token_env=token_env, timeout_seconds=timeout)


def build_platform_inference_provider(cfg: PlatformRuntimeConfig | None = None) -> PlatformInferenceProvider | None:
    """Legacy environment-configured inference path is permanently disabled.

    Production inference must originate from CorePlatformConnection, which
    owns the authenticated Platform session, installation, license and model
    selection. Keeping this function as a fail-closed compatibility surface
    prevents old callers from silently reintroducing a credential/endpoint
    bypass.
    """
    return None


async def generate_text(prompt: str, *, task_id: str = 'catalog', correlation_id: str = 'catalog') -> dict[str, object]:
    provider=build_platform_inference_provider()
    if provider is None:
        return {"status":"unavailable","output":"","mode":"legacy-platform-runtime-disabled","reason":"use CorePlatformConnection.select_model() for authenticated Platform inference"}
    req=InferenceRequest(task_id=task_id, correlation_id=correlation_id, messages=(InferenceMessage(MessageRole.USER,prompt),))
    res=await provider.generate(req)
    return {"status":"ok","output":res.content,"mode":"platform","provider_request_id":res.provider_request_id,"untrusted":res.untrusted}

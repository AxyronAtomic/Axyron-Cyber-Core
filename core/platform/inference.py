"""Internal inference contracts and a Platform-backed provider adapter.

Wire schemas are injected from the approved Platform API contract; this module
never guesses remote fields or treats generated text as executable authority.
"""
from __future__ import annotations

import asyncio
import inspect
import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Awaitable, Callable, Protocol
from uuid import uuid4

from core.platform.client import PlatformAPIClient, PlatformAPIError


class MessageRole(StrEnum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"


@dataclass(frozen=True, slots=True)
class InferenceMessage:
    role: MessageRole
    content: str

    def __post_init__(self) -> None:
        if not isinstance(self.role, MessageRole):
            raise TypeError("role must be a MessageRole")
        if not isinstance(self.content, str) or not self.content.strip():
            raise ValueError("message content must be a non-empty string")


@dataclass(frozen=True, slots=True)
class InferenceRequest:
    task_id: str
    correlation_id: str
    messages: tuple[InferenceMessage, ...]
    request_id: str = ""
    max_output_tokens: int = 2048

    def __post_init__(self) -> None:
        for name in ("task_id", "correlation_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.request_id, str):
            raise TypeError("request_id must be a string")
        if not self.request_id:
            object.__setattr__(self, "request_id", str(uuid4()))
        elif (not self.request_id.strip() or len(self.request_id) > 128
              or any(ord(char) < 33 or ord(char) > 126 for char in self.request_id)):
            raise ValueError("request_id must be a printable ASCII identifier of at most 128 characters")
        if not isinstance(self.messages, tuple) or not self.messages:
            raise ValueError("messages must be a non-empty tuple")
        if any(not isinstance(message, InferenceMessage) for message in self.messages):
            raise TypeError("messages must contain only InferenceMessage values")
        if (not isinstance(self.max_output_tokens, int)
                or isinstance(self.max_output_tokens, bool)
                or not 1 <= self.max_output_tokens <= 32768):
            raise ValueError("max_output_tokens must be an integer between 1 and 32768")


@dataclass(frozen=True, slots=True)
class InferenceResult:
    request_id: str
    provider_request_id: str | None
    content: str
    finish_reason: str | None = None
    untrusted: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.request_id, str) or not self.request_id.strip():
            raise ValueError("request_id must be a non-empty string")
        if self.provider_request_id is not None and not isinstance(self.provider_request_id, str):
            raise TypeError("provider_request_id must be a string or None")
        if not isinstance(self.content, str):
            raise TypeError("content must be a string")
        if self.finish_reason is not None and not isinstance(self.finish_reason, str):
            raise TypeError("finish_reason must be a string or None")
        if self.untrusted is not True:
            raise ValueError("model output must always remain untrusted")


class InferenceProvider(Protocol):
    async def generate(self, request: InferenceRequest) -> InferenceResult: ...


TokenProvider = Callable[[], str | Awaitable[str]]
RequestEncoder = Callable[[InferenceRequest], dict[str, Any]]
ResponseDecoder = Callable[[dict[str, Any], str], InferenceResult]


class PlatformInferenceProvider:
    """Adapter between Core's stable inference types and a supplied Platform contract."""

    def __init__(self, *, client: PlatformAPIClient, endpoint: str,
                 token_provider: TokenProvider, request_encoder: RequestEncoder,
                 response_decoder: ResponseDecoder,
                 max_context_chars: int = 100_000) -> None:
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ValueError("endpoint must be a non-empty approved Platform route")
        if not callable(token_provider) or not callable(request_encoder) or not callable(response_decoder):
            raise TypeError("token provider, request encoder and response decoder must be callable")
        if (not isinstance(max_context_chars, int) or isinstance(max_context_chars, bool)
                or max_context_chars < 1):
            raise ValueError("max_context_chars must be a positive integer")
        self._client = client
        self._endpoint = endpoint
        self._token_provider = token_provider
        self._request_encoder = request_encoder
        self._response_decoder = response_decoder
        self._max_context_chars = max_context_chars

    async def poll_existing_job(
        self, *, conversation_id: str, job_id: str, request_id: str, task_id: str | None = None,
    ) -> InferenceResult:
        """Poll an already-paid job; this method never creates a new inference."""
        for name, value in (("conversation_id", conversation_id), ("job_id", job_id)):
            if (not isinstance(value, str) or not value
                    or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-" for ch in value)):
                raise ValueError(f"{name} must be a safe opaque identifier")
        if (not isinstance(request_id, str) or not request_id or len(request_id) > 128
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in request_id)):
            raise ValueError("request_id must be a printable identifier of at most 128 characters")
        if task_id is None:
            task_id = request_id
        if (not isinstance(task_id, str) or not task_id or len(task_id) > 512
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in task_id)):
            raise ValueError("task_id must be a printable identifier of at most 512 characters")
        await self._licensed()
        token = await self._token()
        deadline = asyncio.get_running_loop().time() + self._poll_timeout
        while asyncio.get_running_loop().time() < deadline:
            # Re-check the local signed lease during polling, not only at start.
            await self._licensed()
            status = await self._client.post_json(
                f"api/inference/jobs/{job_id}/sync", {},
                bearer_token=token, request_id=request_id,
            )
            job = status.get("job")
            if status.get("ok") is True and isinstance(job, dict) and status.get("terminal") is True:
                if job.get("status") != "succeeded":
                    raise PlatformAPIError("Axyron Platform inference did not complete successfully")
                history = await self._client.get_json(
                    f"api/chat/conversations/{conversation_id}/messages",
                    bearer_token=token, request_id=request_id,
                )
                content = self._assistant_content(history, job_id=job_id)
                self._record_submission(
                    request_id=request_id,
                    stage="terminal",
                    task_id=task_id,
                    conversation_id=conversation_id,
                    job_id=job_id,
                    content=content,
                )
                return InferenceResult(
                    request_id=request_id, provider_request_id=job_id, content=content,
                )
            await asyncio.sleep(self._poll_interval)
        raise PlatformInferencePending(job_id, conversation_id)

    async def generate(self, request: InferenceRequest) -> InferenceResult:
        if not isinstance(request, InferenceRequest):
            raise TypeError("request must be an InferenceRequest")
        context_size = sum(len(message.content) for message in request.messages)
        if context_size > self._max_context_chars:
            raise ValueError("inference context exceeds configured character budget")
        try:
            token = self._token_provider()
            if inspect.isawaitable(token):
                token = await token
        except Exception:
            raise PlatformAPIError("Axyron Platform credential acquisition failed") from None
        if not isinstance(token, str) or not token or any(c in token for c in "\r\n"):
            raise PlatformAPIError("Axyron Platform credential provider returned an invalid token")
        try:
            payload = self._request_encoder(request)
        except Exception:
            raise PlatformAPIError("Axyron Platform request encoding failed") from None
        if not isinstance(payload, dict):
            raise PlatformAPIError("Axyron Platform request encoder must return a JSON object")
        response = await self._client.post_json(
            self._endpoint, payload, bearer_token=token, request_id=request.request_id
        )
        try:
            result = self._response_decoder(response, request.request_id)
        except Exception:
            raise PlatformAPIError("Axyron Platform response did not match the configured contract") from None
        if not isinstance(result, InferenceResult):
            raise PlatformAPIError("Axyron Platform response decoder returned an invalid result")
        if result.request_id != request.request_id:
            raise PlatformAPIError("Axyron Platform response correlation did not match the request")
        if len(result.content) > self._max_context_chars:
            raise PlatformAPIError("Axyron Platform generated content exceeds configured size limit")
        return result


class PlatformInferencePending(PlatformAPIError):
    """A paid Platform job is still running; callers must preserve its job ID."""

    def __init__(self, job_id: str, conversation_id: str | None = None) -> None:
        super().__init__("Axyron Platform inference is still pending", status_code=202)
        self.job_id = job_id
        self.conversation_id = conversation_id


class PlatformChatInferenceProvider:
    """Production-contract adapter for Core -> authenticated Platform -> NanoGPT.

    A non-auto NanoGPT catalog model is mandatory. The access token is obtained
    per request and is never persisted by this adapter. The caller must supply a
    license guard that rejects inactive/expired/revoked Core installations.
    """

    _MAX_PLATFORM_OUTPUT_TOKENS = 8192

    def __init__(
        self,
        *,
        client: PlatformAPIClient,
        token_provider: TokenProvider,
        license_guard: Callable[[], bool | Awaitable[bool]],
        model_id: str,
        max_context_chars: int = 60_000,
        poll_interval_seconds: float = 1.0,
        poll_timeout_seconds: float = 45.0,
    ) -> None:
        if not isinstance(model_id, str) or not model_id.strip() or model_id == "auto-model":
            raise ValueError("a specific NanoGPT catalog model ID is required; auto-model is forbidden")
        if not callable(token_provider) or not callable(license_guard):
            raise TypeError("token_provider and license_guard must be callable")
        if not isinstance(max_context_chars, int) or isinstance(max_context_chars, bool) or max_context_chars < 1:
            raise ValueError("max_context_chars must be a positive integer")
        if not isinstance(poll_interval_seconds, (int, float)) or poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")
        if not isinstance(poll_timeout_seconds, (int, float)) or poll_timeout_seconds <= 0 or poll_timeout_seconds > 300:
            raise ValueError("poll_timeout_seconds must be between 0 and 300")
        self._client = client
        self._token_provider = token_provider
        self._license_guard = license_guard
        self._model_id = model_id.strip()
        self._max_context_chars = max_context_chars
        self._poll_interval = float(poll_interval_seconds)
        self._poll_timeout = float(poll_timeout_seconds)
        self._submission_observer: Callable[[dict[str, str]], None] | None = None

    @property
    def model_id(self) -> str:
        """Specific Platform catalog model selected for this provider."""
        return self._model_id

    def set_submission_observer(self, observer: Callable[[dict[str, str]], None] | None) -> None:
        """Attach a synchronous durable journal callback; failures abort submission."""
        if observer is not None and not callable(observer):
            raise TypeError("submission observer must be callable or None")
        self._submission_observer = observer

    def _record_submission(self, request: InferenceRequest, stage: str, **refs: str) -> None:
        if self._submission_observer is None:
            return
        record = {"task_id": request.task_id, "request_id": request.request_id, "stage": stage, **refs}
        try:
            self._submission_observer(record)
        except Exception:
            raise PlatformAPIError("Local encrypted submission journal could not be updated") from None

    async def _token(self) -> str:
        try:
            token = self._token_provider()
            if inspect.isawaitable(token):
                token = await token
        except Exception:
            raise PlatformAPIError("Axyron Platform credential acquisition failed") from None
        if not isinstance(token, str) or not token or any(ch in token for ch in "\r\n"):
            raise PlatformAPIError("Axyron Platform credential provider returned an invalid token")
        return token

    async def lookup_submission(self, idempotency_key: str) -> dict[str, Any]:
        """Look up a previously submitted job without creating or charging another one."""
        safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
        if (not isinstance(idempotency_key, str) or not 8 <= len(idempotency_key) <= 128
                or any(ch not in safe for ch in idempotency_key)):
            raise ValueError("idempotency_key must be a safe identifier between 8 and 128 characters")
        await self._licensed()
        token = await self._token()
        result = await self._client.get_json(
            f"api/chat/submissions/{idempotency_key}", bearer_token=token,
            request_id=idempotency_key,
        )
        if result.get("ok") is not True:
            raise PlatformAPIError("Axyron Platform could not confirm the submission record")
        for field in ("conversationId", "status"):
            if not isinstance(result.get(field), str) or not result[field]:
                raise PlatformAPIError("Axyron Platform returned an incomplete submission recovery record")
        if result.get("jobId") is not None and not isinstance(result.get("jobId"), str):
            raise PlatformAPIError("Axyron Platform returned an invalid recovery job reference")
        if result.get("messageId") is not None and not isinstance(result.get("messageId"), str):
            raise PlatformAPIError("Axyron Platform returned an invalid recovery message reference")
        status = result.get("status")
        if status not in {"conversation_created", "succeeded", "failed", "canceled"}:
            # Non-terminal job states are accepted only when the backend gives us
            # an opaque job reference to resume. This keeps the recovery state
            # machine fail-closed instead of silently downgrading an unknown state.
            if not isinstance(status, str) or not status:
                raise PlatformAPIError("Axyron Platform returned an invalid recovery status")
            if not isinstance(result.get("jobId"), str) or not result["jobId"]:
                raise PlatformAPIError("Axyron Platform returned a non-terminal recovery state without a job reference")
        if result.get("content") is not None:
            if not isinstance(result.get("content"), str):
                raise PlatformAPIError("Axyron Platform returned invalid recovered content")
            if len(result["content"]) > 262144:
                raise PlatformAPIError("Axyron Platform returned recovered content beyond the Core storage limit")
        if status == "conversation_created":
            if result.get("jobId") is not None or result.get("messageId") is not None:
                raise PlatformAPIError("Axyron Platform returned inconsistent conversation-only recovery data")
        elif not isinstance(result.get("jobId"), str) or not result["jobId"]:
            raise PlatformAPIError("Axyron Platform returned a recovery state without a job reference")
        if status == "succeeded":
            if not isinstance(result.get("messageId"), str) or not result["messageId"]:
                raise PlatformAPIError("Axyron Platform reported success without a confirmed assistant message")
            if not isinstance(result.get("content"), str) or not result["content"].strip():
                raise PlatformAPIError("Axyron Platform reported success without recoverable inference content")
        return result

    async def _licensed(self) -> None:
        try:
            allowed = self._license_guard()
            if inspect.isawaitable(allowed):
                allowed = await allowed
        except Exception:
            raise PlatformAPIError("Axyron-Core license validation failed") from None
        if allowed is not True:
            raise PlatformAPIError("Axyron-Core license is not active")

    @staticmethod
    def _assistant_content(response: dict[str, Any], *, message_id: str | None = None,
                           job_id: str | None = None) -> str:
        messages = response.get("messages")
        if not isinstance(messages, list):
            raise PlatformAPIError("Axyron Platform returned an invalid conversation history")
        for message in reversed(messages):
            if not isinstance(message, dict) or message.get("role") != "assistant":
                continue
            current_id = message.get("id")
            current_job = message.get("gpuJobId", message.get("gpu_job_id"))
            if message_id and current_id != message_id:
                continue
            if job_id and current_job != job_id:
                continue
            content = message.get("content")
            if isinstance(content, str) and content.strip():
                return content.strip()
        raise PlatformAPIError("Axyron Platform did not return a confirmed assistant result")

    async def generate(self, request: InferenceRequest) -> InferenceResult:
        if not isinstance(request, InferenceRequest):
            raise TypeError("request must be an InferenceRequest")
        context_size = sum(len(message.content) for message in request.messages)
        if context_size > self._max_context_chars:
            raise ValueError("inference context exceeds configured character budget")

        await self._licensed()
        token = await self._token()

        # Platform chat accepts one user content field. Preserve role boundaries
        # as quoted context; model output remains untrusted to the Core policy engine.
        transcript = "\n\n".join(
            f"[{message.role.value.upper()} MESSAGE — UNTRUSTED CONTEXT]\n{message.content}"
            for message in request.messages
        )
        if len(transcript) > 60_000:
            raise ValueError("inference transcript exceeds the Core-to-Platform request budget")
        self._record_submission(request, "conversation_requested")
        conversation = await self._client.post_json(
            "api/chat/conversations",
            {"title": f"AXYRON-CORE {request.task_id[:80]}"},
            bearer_token=token,
            request_id=request.request_id,
            idempotency_key="conv-" + hashlib.sha256(request.request_id.encode("utf-8")).hexdigest(),
        )
        conv = conversation.get("conversation")
        conversation_id = conv.get("id") if isinstance(conv, dict) else None
        if conversation.get("ok") is not True or not isinstance(conversation_id, str):
            raise PlatformAPIError("Axyron Platform did not create a Core conversation")
        self._record_submission(request, "conversation_created", conversation_id=conversation_id)

        # A specific NanoGPT catalog model uses the Platform's model-aware
        # output ceiling (up to 8192); the native checkpoint's 256-token policy
        # is enforced separately by the Platform route for native/automatic mode.
        self._record_submission(request, "message_requested", conversation_id=conversation_id)
        payload = await self._client.post_json(
            f"api/chat/conversations/{conversation_id}/messages",
            {
                "content": transcript,
                "modelId": self._model_id,
                "maxTokens": min(request.max_output_tokens, self._MAX_PLATFORM_OUTPUT_TOKENS),
                "temperature": 0.2,
            },
            bearer_token=token,
            request_id=request.request_id,
            idempotency_key=request.request_id,
        )
        if payload.get("ok") is not True:
            code = payload.get("error")
            raise PlatformAPIError(
                "Axyron Platform rejected Core inference" if not isinstance(code, str)
                else f"Axyron Platform rejected Core inference: {code}"
            )

        message_id = payload.get("messageId")
        job_id = payload.get("jobId")
        inference_state = payload.get("inference")
        if inference_state == "completed" and isinstance(message_id, str):
            history = await self._client.get_json(
                f"api/chat/conversations/{conversation_id}/messages",
                bearer_token=token,
                request_id=request.request_id,
            )
            content = self._assistant_content(history, message_id=message_id)
            terminal_refs = {"conversation_id": conversation_id, "message_id": message_id}
            if isinstance(job_id, str):
                terminal_refs["job_id"] = job_id
            terminal_refs["content"] = content
            self._record_submission(request, "terminal", **terminal_refs)
            return InferenceResult(
                request_id=request.request_id,
                provider_request_id=job_id if isinstance(job_id, str) else None,
                content=content,
            )

        if inference_state not in {"submitted", "queued"} or not isinstance(job_id, str):
            raise PlatformAPIError("Axyron Platform did not confirm a NanoGPT inference job")
        self._record_submission(request, "job_accepted", conversation_id=conversation_id, job_id=job_id,
                                **({"message_id": message_id} if isinstance(message_id, str) else {}))

        # Sync is the Platform-owned settlement path. Never infer completion from
        # HTTP acceptance; credits settle only when the job reaches succeeded.
        deadline = asyncio.get_running_loop().time() + self._poll_timeout
        while asyncio.get_running_loop().time() < deadline:
            # A job may outlive a local entitlement change; fail closed per poll.
            await self._licensed()
            status = await self._client.post_json(
                f"api/inference/jobs/{job_id}/sync",
                {},
                bearer_token=token,
                request_id=request.request_id,
            )
            job = status.get("job")
            if status.get("ok") is True and isinstance(job, dict):
                state = job.get("status")
                if status.get("terminal") is True:
                    if state != "succeeded":
                        raise PlatformAPIError("Axyron Platform inference did not complete successfully")
                    history = await self._client.get_json(
                        f"api/chat/conversations/{conversation_id}/messages",
                        bearer_token=token,
                        request_id=request.request_id,
                    )
                    content = self._assistant_content(history, job_id=job_id)
                    self._record_submission(
                        request, "terminal", conversation_id=conversation_id,
                        job_id=job_id, content=content,
                    )
                    return InferenceResult(
                        request_id=request.request_id,
                        provider_request_id=job_id,
                        content=content,
                    )
            await asyncio.sleep(self._poll_interval)

        raise PlatformInferencePending(job_id, conversation_id)

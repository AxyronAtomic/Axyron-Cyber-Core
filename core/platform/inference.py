"""Internal inference contracts and a Platform-backed provider adapter.

Wire schemas are injected from the approved Platform API contract; this module
never guesses remote fields or treats generated text as executable authority.
"""
from __future__ import annotations

import inspect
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

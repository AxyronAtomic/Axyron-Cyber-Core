"""Authenticated tool adapter for billable Axyron Platform inference."""
from __future__ import annotations

import asyncio
import threading
from typing import Any

from core.audit.trail import AuditEvent
from core.platform.inference import InferenceMessage, InferenceRequest, MessageRole


class AuthorizedPlatformInferenceTool:
    """Bind inference identity and correlation to the authenticated tool invocation."""

    def __init__(self, provider, audit_trail):
        if not callable(getattr(provider, "generate", None)):
            raise TypeError("Platform inference provider must implement generate()")
        if audit_trail is None or not callable(getattr(audit_trail, "append", None)):
            raise ValueError("an audit trail is required for billable Platform inference")
        self.provider = provider
        self.audit_trail = audit_trail

    def __axyron_identity_material__(self) -> str:
        provider_type = type(self.provider)
        audit_type = type(self.audit_trail)
        return (
            f"authorized-platform-inference-v1:"
            f"{provider_type.__module__}.{provider_type.__qualname__}:"
            f"{audit_type.__module__}.{audit_type.__qualname__}"
        )

    def __call__(self, *args, **kwargs):
        raise PermissionError("Platform inference requires AuthorizedToolExecutor context")

    @staticmethod
    def _run(coro_factory):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro_factory())

        result = []
        error = []

        def worker():
            try:
                result.append(asyncio.run(coro_factory()))
            except BaseException as exc:
                error.append(exc)

        thread = threading.Thread(
            target=worker,
            name="axyron-core-platform-inference",
            daemon=True,
        )
        thread.start()
        thread.join()
        if error:
            raise error[0]
        return result[0]

    def execute_authorized(self, invocation, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict) or set(arguments) - {"prompt", "max_output_tokens"}:
            raise ValueError("unsupported Platform inference arguments")
        if getattr(invocation, "tool_id", None) != "llm_inference":
            raise PermissionError("platform-inference-tool-id-mismatch")
        if getattr(invocation, "action", None) != "execute":
            raise PermissionError("platform-inference-execute-action-required")

        auth_context = getattr(invocation, "auth_context", None)
        principal = getattr(auth_context, "principal", None)
        principal_id = getattr(principal, "principal_id", None)
        if (
            not isinstance(principal_id, str)
            or not principal_id.strip()
            or principal_id != getattr(invocation, "principal_id", None)
        ):
            raise PermissionError("authenticated-principal-required")

        task_id = getattr(invocation, "task_id", None)
        if not isinstance(task_id, str) or not task_id.strip() or len(task_id) > 512:
            raise PermissionError("authenticated-task-required")
        prompt = arguments.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("prompt must be a non-empty string")
        max_tokens = arguments.get("max_output_tokens", 2048)
        if (
            not isinstance(max_tokens, int)
            or isinstance(max_tokens, bool)
            or not 1 <= max_tokens <= 32768
        ):
            raise ValueError("max_output_tokens must be between 1 and 32768")

        self.audit_trail.append(AuditEvent.create(
            event_type="platform.inference.requested",
            principal_id=principal_id,
            action="inference.generate",
            resource="model:nanogpt:*",
            allowed=True,
            reason=f"authorized task:{task_id}",
        ))

        request = InferenceRequest(
            task_id=task_id,
            correlation_id=task_id,
            request_id=task_id,
            messages=(InferenceMessage(MessageRole.USER, prompt),),
            max_output_tokens=max_tokens,
        )
        result = self._run(lambda: self.provider.generate(request))
        return {
            "tool_id": "llm_inference",
            "status": "ok",
            "prompt_chars": len(prompt),
            "output": result.content,
            "mode": "platform",
            "provider_request_id": result.provider_request_id,
            "untrusted": True,
        }

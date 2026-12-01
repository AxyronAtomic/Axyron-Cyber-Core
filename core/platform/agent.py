"""Kernel-dispatched agent for authenticated Platform-backed NanoGPT inference."""
from __future__ import annotations

from typing import Any

from core.contracts import AgentManifest, TaskRequest
from core.agent_runtime.base import TaskExecutionPending
from core.platform.capabilities import PlatformCapabilitySet
from core.platform.inference import (
    InferenceMessage,
    InferenceRequest,
    InferenceResult,
    MessageRole,
    PlatformInferencePending,
)


class PlatformInferenceAgent:
    """Expose the Platform inference adapter through the local Orchestrator.

    Authorization remains the Orchestrator/Security Kernel's responsibility;
    the provider independently checks the Core license and Platform session.
    Model output is returned as untrusted data and is never executed as a tool.
    """

    TASK_TYPE = "platform.inference.generate"
    RESUME_TASK_TYPE = "platform.inference.resume"
    AGENT_ID = "platform.nanogpt.inference"

    def __init__(self, provider, *, platform_capabilities: PlatformCapabilitySet | None = None) -> None:
        if not callable(getattr(provider, "generate", None)):
            raise TypeError("provider must implement async generate(InferenceRequest)")
        if platform_capabilities is None:
            raise TypeError("Platform capability snapshot is required for inference")
        self._platform_capabilities = platform_capabilities
        self._provider = provider
        self._manifest = AgentManifest(
            agent_id=self.AGENT_ID,
            name="AXYRON Platform NanoGPT Inference",
            supported_task_types=frozenset({self.TASK_TYPE, self.RESUME_TASK_TYPE}),
        )

    @property
    def manifest(self) -> AgentManifest:
        return self._manifest

    async def execute(self, task: TaskRequest) -> dict[str, Any]:
        if task.task_type == self.RESUME_TASK_TYPE:
            conversation_id = task.parameters.get("conversation_id")
            job_id = task.parameters.get("job_id")
            if not isinstance(conversation_id, str) or not isinstance(job_id, str):
                raise ValueError("resume requires the existing conversation_id and job_id")
            try:
                result = await self._provider.poll_existing_job(
                    conversation_id=conversation_id,
                    job_id=job_id,
                    request_id=task.parameters.get("request_id", task.task_id),
                    task_id=task.parameters.get("task_id", task.task_id),
                )
            except PlatformInferencePending as exc:
                raise TaskExecutionPending({
                    "status": "pending",
                    "provider": "nanogpt",
                    "job_id": exc.job_id,
                    "conversation_id": exc.conversation_id,
                    "task_id": task.parameters.get("task_id", task.task_id),
                    "request_id": task.parameters.get("request_id", task.task_id),
                    "retry_policy": "poll_existing_job_only",
                }) from None
            return {
                "status": "ok",
                "provider": "nanogpt",
                "request_id": result.request_id,
                "provider_request_id": result.provider_request_id,
                "content": result.content,
                "untrusted": True,
                "finish_reason": result.finish_reason,
            }
        if task.task_type != self.TASK_TYPE:
            raise ValueError("unsupported task type for Platform inference agent")
        skill_id = task.parameters.get("skill_id")
        if not isinstance(skill_id, str) or not skill_id.strip():
            raise PermissionError("platform-capability-denied:skill-id-required")
        self._platform_capabilities.require(
            agent_id=self.AGENT_ID,
            skill_id=skill_id,
            tool_id="llm_inference",
            action="tool.execute",
            resource="model:nanogpt:*",
            # The Platform snapshot is bound to one authenticated principal;
            # the orchestrator has already validated requested_by against the
            # live AuthContext, so this call consumes quota under that identity.
            principal_id=task.requested_by,
        )
        raw_messages = task.parameters.get("messages")
        if raw_messages is None:
            prompt = task.parameters.get("prompt", task.target)
            if not isinstance(prompt, str) or not prompt.strip():
                raise ValueError("prompt must be a non-empty string")
            raw_messages = [{"role": "user", "content": prompt}]
        if not isinstance(raw_messages, list) or not raw_messages or len(raw_messages) > 64:
            raise ValueError("messages must be a non-empty list with at most 64 entries")

        messages: list[InferenceMessage] = []
        for item in raw_messages:
            if not isinstance(item, dict) or set(item) - {"role", "content"}:
                raise ValueError("each message must contain only role and content")
            role_value = item.get("role", "user")
            content = item.get("content")
            if not isinstance(role_value, str) or not isinstance(content, str):
                raise ValueError("message role and content must be strings")
            try:
                role = MessageRole(role_value)
            except ValueError:
                raise ValueError("message role must be system, user, or assistant") from None
            messages.append(InferenceMessage(role=role, content=content))

        max_tokens = task.parameters.get("max_output_tokens", 2048)
        request = InferenceRequest(
            task_id=task.task_id,
            correlation_id=task.task_id,
            request_id=task.task_id,
            messages=tuple(messages),
            max_output_tokens=max_tokens,
        )
        try:
            result = await self._provider.generate(request)
        except PlatformInferencePending as exc:
            raise TaskExecutionPending({
                "status": "pending",
                "provider": "nanogpt",
                "job_id": exc.job_id,
                "conversation_id": exc.conversation_id,
                "task_id": task.task_id,
                "request_id": task.task_id,
                "retry_policy": "poll_existing_job_only",
            }) from None
        if not isinstance(result, InferenceResult):
            raise TypeError("inference provider returned an invalid result")
        return {
            "status": "ok",
            "provider": "nanogpt",
            "request_id": result.request_id,
            "provider_request_id": result.provider_request_id,
            "content": result.content,
            "untrusted": True,
            "finish_reason": result.finish_reason,
        }

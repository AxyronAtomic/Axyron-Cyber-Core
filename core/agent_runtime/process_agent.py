"""Fixed-command agent adapter for the Linux restricted process runner."""
from __future__ import annotations

from types import MappingProxyType
from typing import Mapping, Sequence

from core.agent_runtime.base import AgentExecutionContext
from core.agent_runtime.process_sandbox import RestrictedProcessRunner
from core.contracts import AgentManifest, TaskRequest


class ProcessCommandFailed(RuntimeError):
    """An allowlisted command completed with a non-zero exit status."""


class RestrictedProcessAgent:
    """Expose preconfigured exact commands as orchestrator-managed agent tasks.

    Task targets and parameters never become executable paths or arguments.
    Every command is fixed in trusted local configuration and is checked again
    against the runner's exact allowlist immediately before process creation.
    """

    def __init__(
        self,
        *,
        runner: RestrictedProcessRunner,
        commands_by_task_type: Mapping[str, Sequence[str]],
        agent_id: str = "restricted-process-agent",
        name: str = "Restricted process agent",
    ) -> None:
        if not commands_by_task_type:
            raise ValueError("at least one fixed task command is required")
        commands: dict[str, tuple[str, ...]] = {}
        for task_type, argv in commands_by_task_type.items():
            if not isinstance(task_type, str) or not task_type.strip():
                raise ValueError("task types must be non-empty strings")
            if (not isinstance(argv, (tuple, list)) or not argv
                    or any(not isinstance(arg, str) or not arg or "\x00" in arg for arg in argv)):
                raise ValueError("each configured command must be a non-empty NUL-free argument list")
            commands[task_type] = tuple(argv)
        self._runner = runner
        self._commands = MappingProxyType(commands)
        self._manifest = AgentManifest(
            agent_id=agent_id,
            name=name,
            supported_task_types=frozenset(commands),
            retry_safe=False,
        )

    @property
    def manifest(self) -> AgentManifest:
        return self._manifest

    async def execute(self, task: TaskRequest) -> dict[str, object]:
        raise RuntimeError("restricted process agent requires an orchestrator execution context")

    async def execute_with_context(
        self, task: TaskRequest, context: AgentExecutionContext
    ) -> dict[str, object]:
        argv = self._commands.get(task.task_type)
        if argv is None:
            raise PermissionError("no locally configured command for this task type")
        result = await self._runner.run(
            argv,
            cancellation_check=context.cancellation_requested,
        )
        if result.returncode != 0:
            raise ProcessCommandFailed(
                f"allowlisted command exited with status {result.returncode}"
            )
        return {
            "returncode": result.returncode,
            "stdout": result.stdout.decode("utf-8", errors="replace"),
            "stderr": result.stderr.decode("utf-8", errors="replace"),
            "duration_seconds": result.duration_seconds,
        }

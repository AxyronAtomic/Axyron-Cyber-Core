"""Approval-backed, isolated validation for high-risk catalog tools.

This harness exercises the real SecurityKernelAuthorizer -> AuthorizedToolExecutor
path with ephemeral CI identities, short-lived in-memory approvals and a temporary
workspace. It never uses production credentials, external targets or persistent state.
"""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from core.audit import InMemoryAuditTrail
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.bootstrap import register_catalog_tools
from core.contracts import AgentManifest
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.permissions import ToolPermissionSet
from core.permissions.capability import Capability, CapabilitySet
from core.permissions.tool import ToolPermission
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolRegistry
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store_impl import InMemoryApprovalStore
from core.policy_engine.kernel import SecurityKernelAuthorizer


_VALIDATION_CASES = (
    {
        "domain": "ai_agents",
        "agent_id": "agent.ai_architect_agent",
        "skill_id": "skill.ai_architect.ai_resource_optimization",
        "tool_id": "cloud_manager",
        "arguments": {"project_id": "ci-validation-project", "provider": "ci-simulator", "action": "status"},
        "expected_tool_status": {"ok", "unavailable"},
    },
    {
        "domain": "cybersecurity",
        "agent_id": "agent.api_security_agent",
        "skill_id": "skill.api_security.api_authentication_testing",
        "tool_id": "http_security_tester",
        "arguments": {"target": "validation.invalid", "authorized": True},
        "expected_tool_status": {"ok", "unavailable"},
    },
    {
        "domain": "software_engineering",
        "agent_id": "agent.api_engineering_agent",
        "skill_id": "skill.api_engineering.api_documentation",
        "tool_id": "code_writer",
        "arguments": None,
        "expected_tool_status": {"ok"},
    },
)


def run_catalog_approval_validation() -> dict[str, Any]:
    """Run one scoped test invocation for each previously blocked domain.

    The test principal requests each exact tool invocation. A distinct CI
    approver approves that one request, which the Security Kernel consumes
    exactly once. Active external handlers receive only inert test inputs;
    code_writer is confined to a temporary directory removed after the test.
    """
    identities = InMemoryIdentityStore()
    identities.register(SecurityPrincipal("ci-validation-requester", PrincipalType.LOCAL_USER))
    identities.register(SecurityPrincipal("ci-validation-approver", PrincipalType.LOCAL_USER))
    credential = identities.issue_credential("ci-validation-requester")
    auth_context = identities.authenticate(credential)
    if auth_context is None:
        raise RuntimeError("could-not-authenticate-ci-validation-principal")

    capabilities = CapabilitySet()
    tool_permissions = ToolPermissionSet()
    audit = InMemoryAuditTrail()
    approvals = ApprovalGate(InMemoryApprovalStore(), default_ttl_seconds=60, audit=audit)
    kernel = SecurityKernelAuthorizer(
        identities=identities,
        capabilities=capabilities,
        audit=audit,
        approvals=approvals,
        tool_permissions=tool_permissions,
    )

    agents = AgentRegistry()
    catalog = ToolCatalogRegistry()
    registry = ToolRegistry()
    register_catalog_tools(registry, catalog)

    manifests: dict[str, AgentManifest] = {}
    for case in _VALIDATION_CASES:
        agent = agents.get_agent(case["agent_id"])
        skill = agents.get_skill(case["skill_id"])
        tool = catalog.get(case["tool_id"])
        if agent is None or skill is None or tool is None:
            raise RuntimeError(f"catalog-validation-mapping-missing:{case['domain']}")
        if skill.agent_id != agent.agent_id or case["tool_id"] not in skill.allowed_tools:
            raise RuntimeError(f"catalog-validation-skill-tool-mismatch:{case['domain']}")
        if case["tool_id"] not in agent.allowed_tools:
            raise RuntimeError(f"catalog-validation-agent-tool-mismatch:{case['domain']}")
        if tool.handler is None or registry.get(case["tool_id"]) is None:
            raise RuntimeError(f"catalog-validation-handler-missing:{case['tool_id']}")

        manifest = AgentManifest(
            agent_id=agent.agent_id,
            name=agent.name,
            supported_task_types=frozenset(agent.supported_tasks),
        )
        manifests[agent.agent_id] = manifest
        kernel.register_agent(manifest, provenance="ci:isolated-approval-validation")

        registered = registry.get(case["tool_id"])
        tool_permissions.grant(
            ToolPermission(
                permission_id=f"ci-validation:{case['tool_id']}",
                agent_id=agent.agent_id,
                tool_id=case["tool_id"],
                action="execute",
                resource="approved:*",
                enabled=True,
                tool_version=registered.manifest.version,
                tool_digest=registered.manifest.handler_digest,
            )
        )

    executor = AuthorizedToolExecutor(authorizer=kernel, registry=registry)
    results: list[dict[str, Any]] = []

    for case in _VALIDATION_CASES:
        tool_id = case["tool_id"]
        resource = "approved:ci-validation"
        task_id = f"ci-validation:{case['domain']}:{tool_id}"
        arguments = dict(case["arguments"] or {})
        temporary_workspace = None

        if tool_id == "code_writer":
            temporary_workspace = tempfile.TemporaryDirectory(
                prefix=".axyron-ci-validation-", dir=str(Path.cwd())
            )
            arguments = {
                "path": str(Path(temporary_workspace.name) / "probe.txt"),
                "content": "AXYRON_CI_VALIDATION_OK\n",
            }

        invocation = ToolInvocation(
            agent_id=case["agent_id"],
            agent_manifest=manifests[case["agent_id"]],
            tool_id=tool_id,
            action="execute",
            resource=resource,
            task_id=task_id,
            principal_id="ci-validation-requester",
            skill_id=case["skill_id"],
            auth_context=auth_context,
            arguments=arguments,
        )

        try:
            # Exercise the actual dispatch path: execute() derives approval
            # requirements from the tool's risk class and asks the Security
            # Kernel for a one-shot approval before invoking the handler.
            from core.catalog.tool_policy import tool_risk
            risk = tool_risk(tool_id)
            approval_id = None
            if risk in {"mutating", "active_external"}:
                prefix = "Tool invocation denied: Human approval required: "
                try:
                    executor.execute(invocation)
                except PermissionError as exc:
                    denial = str(exc)
                    if not denial.startswith(prefix):
                        raise PermissionError(f"expected-scoped-approval-request:{denial}") from exc
                    approval_id = denial[len(prefix):]
                else:
                    raise PermissionError("expected-scoped-approval-request:tool-executed-without-approval")
                approval_resource = f"tool:{tool_id}:{resource}"
                capabilities.grant(Capability(
                    capability_id=f"ci-approval:{tool_id}",
                    principal_id="ci-validation-approver",
                    action="task.approve",
                    resource=approval_resource,
                ))
                approvals.decide(
                    approval_id,
                    decided_by="ci-validation-approver",
                    approved=True,
                    reason="one-shot isolated CI validation approval",
                )
            elif risk != "read_only":
                raise ValueError(f"unclassified-tool-risk:{tool_id}")

            output = executor.execute(ToolInvocation(
                agent_id=invocation.agent_id,
                agent_manifest=invocation.agent_manifest,
                tool_id=invocation.tool_id,
                action=invocation.action,
                resource=invocation.resource,
                task_id=invocation.task_id,
                principal_id=invocation.principal_id,
                skill_id=invocation.skill_id,
                approval_id=approval_id,
                auth_context=invocation.auth_context,
                arguments=invocation.arguments,
            ))
            if not isinstance(output, dict) or output.get("tool_id") != tool_id:
                raise ValueError("tool-returned-invalid-output-envelope")
            tool_status = output.get("status")
            if tool_status not in case["expected_tool_status"]:
                raise ValueError(f"unexpected-tool-status:{tool_status!r}")

            replay_sentinel = None
            if tool_id == "code_writer":
                workspace = Path(temporary_workspace.name).resolve()
                written = Path(arguments["path"])
                if written.is_symlink() or not written.is_file():
                    raise ValueError("code-writer-temporary-workspace-file-missing-or-symlinked")
                try:
                    written.resolve().relative_to(workspace)
                except ValueError as exc:
                    raise ValueError("code-writer-wrote-outside-temporary-workspace") from exc
                if written.read_text(encoding="utf-8") != arguments["content"]:
                    raise ValueError("code-writer-temporary-workspace-verification-failed")
                # If replay reached the handler, it would overwrite this marker.
                replay_sentinel = "REPLAY_MUST_NOT_OVERWRITE_THIS_MARKER\\n"
                written.write_text(replay_sentinel, encoding="utf-8")

            # Only mutating/active-external tools require one-shot approval.
            if approval_id is not None:
                try:
                    executor.execute(ToolInvocation(
                        agent_id=invocation.agent_id,
                        agent_manifest=invocation.agent_manifest,
                        tool_id=invocation.tool_id,
                        action=invocation.action,
                        resource=invocation.resource,
                        task_id=invocation.task_id,
                        principal_id=invocation.principal_id,
                        skill_id=invocation.skill_id,
                        approval_id=approval_id,
                        auth_context=invocation.auth_context,
                        arguments=invocation.arguments,
                    ))
                except PermissionError:
                    replay_rejected = True
                else:
                    replay_rejected = False
                if not replay_rejected:
                    raise PermissionError("single-use-approval-replay-was-not-rejected")
                if tool_id == "code_writer" and written.read_text(encoding="utf-8") != replay_sentinel:
                    raise ValueError("code-writer-replay-mutated-temporary-workspace")
            else:
                replay_rejected = None

            status = "PASS" if tool_status == "ok" else "PARTIAL"
            reason = output.get("reason")
            if tool_status == "unavailable" and not reason:
                raise ValueError("unavailable-tool-result-missing-reason")
            results.append({
                "domain": case["domain"],
                "agent_id": case["agent_id"],
                "skill_id": case["skill_id"],
                "tool_id": tool_id,
                "status": status,
                "tool_status": tool_status,
                "reason": reason,
                "approval": "approved-and-consumed-once" if approval_id is not None else "not-required-read-only",
                "approval_replay_rejected": replay_rejected,
                "output_schema_checked": True,
            })
        except Exception as exc:
            results.append({
                "domain": case["domain"],
                "agent_id": case["agent_id"],
                "skill_id": case["skill_id"],
                "tool_id": tool_id,
                "status": "FAIL",
                "error": f"{type(exc).__name__}:{str(exc)[:240]}",
            })
        finally:
            if temporary_workspace is not None:
                temporary_workspace.cleanup()

    summary = {
        status: sum(1 for item in results if item["status"] == status)
        for status in ("PASS", "PARTIAL", "FAIL")
    }
    return {
        "ok": summary["FAIL"] == 0,
        "mode": "isolated-ci-one-shot-approval",
        "isolation": "ephemeral-runner+temporary-workspace+in-memory-identity-and-approval-stores",
        "production_credentials_used": False,
        "external_targets_contacted": False,
        "approval_replay_allowed": False,
        "summary": summary,
        "results": results,
        "audit_chain_valid": audit.verify(),
    }

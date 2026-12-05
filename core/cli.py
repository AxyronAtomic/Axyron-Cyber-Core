"""Command-line entry point for local Axyron-Core control."""
from __future__ import annotations
import argparse
import json
import os
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen
from core.contracts import AgentManifest, TaskRequest
from core.service.bootstrap import bootstrap_local_admin
from core.service.config import load_local_service_config
from core.service.local_api import serve
from core.service.local_client import LocalAuthorizationClient

def default_release_public_key_path() -> Path:
    """Installed trust-anchor path used by the platform-specific installers."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return base / "Axyron-Core" / "trust" / "axyron-release-ed25519.pub"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Axyron-Core" / "trust" / "axyron-release-ed25519.pub"
    base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "axyron-core" / "trust" / "axyron-release-ed25519.pub"


def main() -> int:
    parser = argparse.ArgumentParser(prog="axyron-core", description="Local cybersecurity engine control")
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("serve", help="start the loopback-only local control service")
    diag = commands.add_parser("diagnostics", help="print local diagnostics (no secrets)")
    manifest = commands.add_parser("verify-release", help="verify publisher signature and artifact sha256")
    manifest.add_argument("--manifest", required=True)
    manifest.add_argument("--artifact", required=True)
    manifest.add_argument("--public-key", default=str(default_release_public_key_path()), help="optional override for the installed Ed25519 publisher public key")
    rollback = commands.add_parser("rollback-release", help="switch the managed installation to its previous release")
    rollback.add_argument("--root", required=True, help="managed release root containing current/previous pointers")
    rt = commands.add_parser("runtime-check", help="validate local runtime for installation")
    init = commands.add_parser("init", help="initialize local config and state directories")
    init.add_argument("--port", type=int, default=8765)
    init.add_argument("--force", action="store_true")
    backup = commands.add_parser("backup", help="backup local sqlite state (no secrets)")
    backup.add_argument("--out", required=True)
    restore = commands.add_parser("restore", help="restore local sqlite state backup")
    restore.add_argument("--archive", required=True)
    restore.add_argument("--force", action="store_true")
    curate = commands.add_parser("curate-export", help="create curated export manifest from JSON records")
    curate.add_argument("--input", required=True)
    curate.add_argument("--out", required=True)
    wf = commands.add_parser("workflow-smoke", help="run a local simulated plan/validate/execute/observe/revise workflow")
    wf.add_argument("--task-id", default="smoke-task")
    integ = commands.add_parser("integrations-health", help="show baseline integration adapter health")
    mcp = commands.add_parser("mcp-register", help="register/persist a local MCP server manifest")
    mcp.add_argument("--registry", required=True)
    mcp.add_argument("--server-id", required=True)
    mcp.add_argument("--name", required=True)
    mcp.add_argument("--version", required=True)
    mcp.add_argument("--transport", choices=["stdio","streamable-http"], required=True)
    mcp.add_argument("--provenance", required=True)
    mcp.add_argument("--disabled", action="store_true")
    mcpl = commands.add_parser("mcp-list", help="list persisted MCP registry")
    mcpl.add_argument("--registry", required=True)
    spec = commands.add_parser("specialist-run", help="run a baseline specialist agent locally (no external execution)")
    spec.add_argument("--agent", required=True, choices=["threat_hunting","vulnerability_assessment","incident_response","malware_analysis","red_team","blue_team","devsecops","mcp_ai_security","reporting"])
    spec.add_argument("--context", default="{}", help="JSON object context")
    catalog = commands.add_parser("catalog-list", help="list catalog agents/skills/tools")
    catalog.add_argument("--kind", required=True, choices=["agents","skills","tools"])
    prov = commands.add_parser("catalog-provision", help="grant least-privilege catalog capabilities/tool permissions for a principal")
    prov.add_argument("--principal-id", required=True)
    prov.add_argument("--agent-id", action="append", default=None, help="specific agent id (repeatable)")
    prov.add_argument("--domain", action="append", default=None, help="domain filter (repeatable)")
    prov.add_argument("--audit-db", default=None)
    prov.add_argument("--capability-db", default=None)
    prov.add_argument("--tool-permission-db", default=None)
    smoke = commands.add_parser("catalog-smoke", help="run deterministic in-process catalog smoke")
    smoke.add_argument("--agent-id", default=None)
    dsm = commands.add_parser("catalog-domain-smoke", help="run deterministic smoke by domain")
    dsm.add_argument("--domain", action="append", default=None)
    dsm.add_argument("--limit-per-domain", type=int, default=1)
    cav = commands.add_parser("catalog-approval-validation", help="validate selected high-risk catalog tools with isolated one-shot CI approvals")
    mx = commands.add_parser("catalog-matrix-report", help="write 80x400x68 matrix report")
    mx.add_argument("--output", required=True)
    mx.add_argument("--smoke", default=None)

    start.add_argument("--config", default=None, help="optional JSON service config; CLI flags override config values")
    start.add_argument("--require-license", action="store_true", help="refuse service startup and protected tasks without a valid signed CORE license")
    start.add_argument("--license-public-keys", default=None, help="path to the locally provisioned pinned Ed25519 public-key JSON file")
    start.add_argument("--port", type=int, default=8765)
    start.add_argument("--state-db", default=None, help="override the per-user SQLite state database path")
    start.add_argument("--identity-db", default=None, help="override the per-user SQLite identity database path")
    start.add_argument("--audit-db", default=None, help="override the per-user SQLite security audit database path")
    start.add_argument("--capability-db", default=None, help="override the per-user SQLite capability database path")
    start.add_argument("--tool-permission-db", default=None, help="override the per-user SQLite tool-permission database path")
    start.add_argument("--arps-db", default=None, help="enable persistent ARPS protection state at this SQLite database path")
    start.add_argument("--catalog", action="store_true", help="preload catalog agents/tools in-process (no HTTP execution endpoint)")
    start.add_argument(
        "--assessment-outbox-alert-path",
        default=None,
        help="optional JSONL sink for payload-free assessment outbox alerts; requires an externally composed assessment outbox service",
    )
    status = commands.add_parser("status", help="query the local service health endpoint")
    status.add_argument("--port", type=int, default=8765)
    systemd_check = commands.add_parser(
        "systemd-restart-check",
        help="restart the Linux systemd user service and verify its local health endpoint",
    )
    systemd_check.add_argument("--unit", default="axyron-core.service")
    systemd_check.add_argument("--port", type=int, default=8765)
    systemd_check.add_argument("--timeout", type=float, default=30.0)
    systemd_check.add_argument("--expected-version", default=None)
    bootstrap = commands.add_parser("bootstrap-admin", help="explicitly create a local principal and issue one credential")
    bootstrap.add_argument("--principal-id", required=True)
    bootstrap.add_argument("--identity-db", default=None)
    bootstrap.add_argument("--audit-db", default=None)
    bootstrap.add_argument("--capability-db", default=None)
    bootstrap.add_argument("--agent-id", default=None, help="optional agent id for bootstrap task.execute grants")
    bootstrap.add_argument("--agent-name", default="Bootstrap Agent")
    bootstrap.add_argument("--supported-task-types", default="", help="comma-separated task types to grant as task:<type>:*")
    desktop = commands.add_parser("desktop", help="open the local desktop control panel and AXYRON ATOMIC connection")
    desktop.add_argument("--license-public-keys", required=True, help="path to the pinned Ed25519 CORE license public-key JSON file")
    desktop.add_argument("--requested-by", required=True, help="local principal ID used for authorization requests")
    desktop.add_argument("--agent-id", required=True)
    desktop.add_argument("--agent-name", default="Axyron-Core Desktop")
    desktop.add_argument("--supported-task-types", required=True, help="comma-separated task types")
    desktop.add_argument("--agent-version", default="0.1.0")
    core_activate = commands.add_parser("core-activate", help="authenticate in the browser and activate this CORE installation")
    core_activate.add_argument("--platform-url", default=os.environ.get("AXYRON_PLATFORM_URL", "https://api.axyronatomic.com"))
    core_activate.add_argument("--web-url", default=os.environ.get("AXYRON_WEB_URL", "https://axyronatomic.com"))
    core_activate.add_argument("--device-name", default=os.environ.get("AXYRON_CORE_DEVICE_NAME", "Axyron-Core"))
    core_activate.add_argument("--core-version", default=os.environ.get("AXYRON_CORE_VERSION", "0.1.0"))
    core_activate.add_argument("--license-public-keys", required=True, help="path to the locally provisioned pinned Ed25519 public-key JSON file")
    authorize = commands.add_parser("authorize", help="request local authorization; never executes a task")
    authorize.add_argument("--port", type=int, default=8765)
    authorize.add_argument("--token", default=None, help="bearer token; prefer AXYRON_LOCAL_TOKEN")
    authorize.add_argument("--task-type", required=True)
    authorize.add_argument("--target", required=True)
    authorize.add_argument("--requested-by", required=True)
    authorize.add_argument("--parameters", default="{}", help="JSON object for task parameters")
    authorize.add_argument("--agent-id", required=True)
    authorize.add_argument("--agent-name", required=True)
    authorize.add_argument("--supported-task-types", required=True, help="comma-separated task types")
    authorize.add_argument("--agent-version", default="0.1.0")
    authorize.add_argument("--retry-safe", action="store_true")
    args = parser.parse_args()
    if args.command == "diagnostics":
        from core.service.diagnostics import render_diagnostics_json
        print(render_diagnostics_json())
        return 0
    if args.command == "verify-release":
        from core.service.update import read_manifest
        try:
            key = Path(args.public_key).read_bytes()
            m = read_manifest(args.manifest)
            signature_ok = m.verify_signature(key)
            hash_ok = m.verify_sha256(args.artifact)
            ok = signature_ok and hash_ok
        except (OSError, ValueError, TypeError):
            signature_ok = hash_ok = ok = False
            m = None
        print(json.dumps({"ok": ok, "signature_valid": signature_ok, "artifact_hash_valid": hash_ok,
                          "version": m.version if m else None, "artifact": args.artifact}, indent=2))
        return 0 if ok else 4
    if args.command == "rollback-release":
        from core.service.lifecycle import rollback_release
        try:
            restored = rollback_release(root=args.root)
            print(json.dumps({"ok": True, "current_release": str(restored)}, indent=2))
            return 0
        except (OSError, RuntimeError, ValueError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 6
    if args.command == "systemd-restart-check":
        from core.service.systemd import restart_and_check_user_service
        try:
            result = restart_and_check_user_service(
                unit_name=args.unit,
                port=args.port,
                timeout_seconds=args.timeout,
                expected_version=args.expected_version,
            )
            print(json.dumps(result, indent=2))
            return 0
        except (OSError, RuntimeError, ValueError, TimeoutError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 7
    if args.command == "runtime-check":
        from core.service.runtime_bundle import check_runtime
        r = check_runtime()
        print(json.dumps({"ok": r.ok, "python_version": r.python_version, "platform": r.platform, "issues": list(r.issues)}, indent=2))
        return 0 if r.ok else 5
    if args.command == "init":
        from core.service.first_run import init_local_service
        p = init_local_service(port=args.port, force=args.force)
        print(json.dumps({"ok": True, "config": str(p)}, indent=2))
        return 0
    if args.command == "backup":
        from core.service.backup import backup_state
        out = backup_state(args.out)
        print(json.dumps({"ok": True, "backup": str(out)}, indent=2))
        return 0
    if args.command == "restore":
        from core.service.backup import restore_state
        root = restore_state(args.archive, force=args.force)
        print(json.dumps({"ok": True, "state_root": str(root)}, indent=2))
        return 0
    if args.command == "curate-export":
        from core.data_curation.models import DataCategory
        from core.data_curation.pipeline import build_curated_record, approve_for_export
        from core.data_curation.manifest import export_manifest
        obj = json.loads(open(args.input, encoding='utf-8').read())
        recs = []
        for i, r in enumerate(obj.get('records', [])):
            rec = build_curated_record(
                record_id=r.get('record_id', f'r{i}'), category=DataCategory(r['category']), content=r['content'],
                source=r.get('source','unknown'), provenance=r.get('provenance','unknown'), license=r.get('license','unknown'),
                classification=r.get('classification','sanitized'), tenant=r.get('tenant'), labels=tuple(r.get('labels',[])), confidence=float(r.get('confidence',0.0)))
            rec = approve_for_export(rec, approved=bool(r.get('approved', False)), reviewer=r.get('reviewer','reviewer'))
            recs.append(rec)
        out = export_manifest(recs, args.out)
        print(json.dumps({"ok": True, "manifest": str(out), "approved": sum(1 for r in recs if r.approval.value=='approved')}, indent=2))
        return 0
    if args.command == "workflow-smoke":
        from core.orchestrator.workflow import WorkflowState, WorkflowPhase
        ws = WorkflowState(task_id=args.task_id)
        for phase, detail in [(WorkflowPhase.VALIDATE,'validated'),(WorkflowPhase.EXECUTE,'executed'),(WorkflowPhase.OBSERVE,'observed'),(WorkflowPhase.REVISE,'revised'),(WorkflowPhase.COMPLETE,'complete')]:
            ws.advance(phase, detail)
        print(json.dumps({"ok": True, "task_id": ws.task_id, "phase": ws.phase.value, "steps": len(ws.steps)}, indent=2))
        return 0
    if args.command == "integrations-health":
        from integrations.github.adapter import GithubAdapter
        from integrations.docker.adapter import DockerAdapter
        from integrations.kubernetes.adapter import KubernetesAdapter
        from integrations.linux.adapter import LinuxAdapter
        from integrations.cloud.adapter import CloudAdapter
        from integrations.security_tools.adapter import SecurityToolsAdapter
        from integrations.siem.adapter import SiemAdapter
        from integrations.threat_intel.adapter import ThreatIntelAdapter
        adapters=[GithubAdapter(),DockerAdapter(),KubernetesAdapter(),LinuxAdapter(),CloudAdapter(),SecurityToolsAdapter(),SiemAdapter(),ThreatIntelAdapter()]
        print(json.dumps({"ok": True, "integrations":[{"name":a.name, **a.health().__dict__} for a in adapters]}, indent=2))
        return 0
    if args.command == "mcp-register":
        from core.mcp.registry import MCPServerManifest, mcp_identity_digest
        from core.mcp.persistence import save_registry, load_registry
        path = args.registry
        reg = load_registry(path) if os.path.exists(path) else __import__('core.mcp.registry', fromlist=['MCPServerRegistry']).MCPServerRegistry()
        digest = mcp_identity_digest(server_id=args.server_id, name=args.name, version=args.version, transport=args.transport, provenance=args.provenance)
        m = MCPServerManifest(server_id=args.server_id, name=args.name, version=args.version, transport=args.transport, identity_digest=digest, provenance=args.provenance, enabled=not args.disabled)
        if m.enabled:
            reg.register(m)
        else:
            reg.restore(m)
        save_registry(reg, path)
        print(json.dumps({"ok": True, "server_id": m.server_id, "enabled": m.enabled, "registry": path}, indent=2))
        return 0
    if args.command == "mcp-list":
        from core.mcp.persistence import load_registry
        reg = load_registry(args.registry)
        items=[{"server_id":i.manifest.server_id,"enabled":i.manifest.enabled,"transport":i.manifest.transport,"version":i.manifest.version} for i in reg.items()]
        print(json.dumps({"ok": True, "items": items}, indent=2))
        return 0
    if args.command == "specialist-run":
        from security.specialist_agents.threat_hunting import ThreatHuntingAgent
        from security.specialist_agents.vulnerability_assessment import VulnerabilityAssessmentAgent
        from security.specialist_agents.incident_response import IncidentResponseAgent
        from security.specialist_agents.malware_analysis import MalwareAnalysisAgent
        from security.specialist_agents.red_team import RedTeamAgent
        from security.specialist_agents.blue_team import BlueTeamAgent
        from security.specialist_agents.devsecops import DevSecOpsAgent
        from security.specialist_agents.mcp_ai_security import McpAiSecurityAgent
        from security.specialist_agents.reporting import ReportingAgent
        mapping = {
            "threat_hunting":ThreatHuntingAgent(),"vulnerability_assessment":VulnerabilityAssessmentAgent(),"incident_response":IncidentResponseAgent(),"malware_analysis":MalwareAnalysisAgent(),"red_team":RedTeamAgent(),"blue_team":BlueTeamAgent(),"devsecops":DevSecOpsAgent(),"mcp_ai_security":McpAiSecurityAgent(),"reporting":ReportingAgent(),
        }
        ctx = json.loads(args.context)
        if not isinstance(ctx, dict):
            raise ValueError("context must be object")
        f = mapping[args.agent].run(ctx)
        print(json.dumps({"ok": True, "agent": f.agent, "summary": f.summary, "confidence": f.confidence, "evidence": list(f.evidence), "uncertainty": f.uncertainty}, indent=2))
        return 0
    if args.command == "catalog-list":
        from core.catalog.cli import cmd_catalog_list
        return cmd_catalog_list(args.kind)
    if args.command == "catalog-provision":
        from core.catalog.provision import provision_catalog_access
        try:
            result = provision_catalog_access(principal_id=args.principal_id, agent_ids=args.agent_id, domains=args.domain, audit_db=args.audit_db, capability_db=args.capability_db, tool_permission_db=args.tool_permission_db)
        except Exception as exc:
            print(f"Axyron-Core catalog-provision failed: {exc}")
            return 2
        print(json.dumps({"principal_id":result.principal_id,"agents":len(result.agent_ids),"capabilities":len(result.capability_ids),"tool_permissions":len(result.tool_permission_ids)}, indent=2))
        return 0
    if args.command == "catalog-smoke":
        import asyncio
        from core.catalog.smoke import run_catalog_smoke
        try:
            r=asyncio.run(run_catalog_smoke(args.agent_id))
        except Exception as exc:
            print(f"Axyron-Core catalog-smoke failed: {exc}")
            return 2
        print(json.dumps(r, indent=2, default=str))
        return 0 if r.get('status')=='succeeded' else 1
    if args.command == "catalog-domain-smoke":
        import asyncio
        from core.catalog.domain_smoke import run_domain_smoke
        try:
            r=asyncio.run(run_domain_smoke(domains=args.domain, limit_per_domain=args.limit_per_domain))
        except Exception as exc:
            print(f"Axyron-Core catalog-domain-smoke failed: {exc}")
            return 2
        print(json.dumps(r, indent=2, default=str))
        return 0 if r.get('summary',{}).get('FAIL',1)==0 else 1
    if args.command == "catalog-approval-validation":
        from core.catalog.approval_validation import run_catalog_approval_validation
        try:
            r=run_catalog_approval_validation()
        except Exception as exc:
            print(f"Axyron-Core catalog-approval-validation failed: {type(exc).__name__}: {exc}")
            return 2
        print(json.dumps(r, indent=2, default=str))
        return 0 if r.get("ok") and r.get("audit_chain_valid") else 1
    if args.command == "catalog-matrix-report":
        from core.catalog.matrix_report import write_matrix_report
        try:
            p=write_matrix_report(args.output, smoke_path=args.smoke)
        except Exception as exc:
            print(f"Axyron-Core catalog-matrix-report failed: {exc}")
            return 2
        print(json.dumps({"ok":True,"path":str(p)}, indent=2))
        return 0

    if args.command == "bootstrap-admin":
        try:
            manifest = None
            task_types = tuple(t.strip() for t in args.supported_task_types.split(",") if t.strip())
            if args.agent_id or task_types:
                if not args.agent_id or not task_types:
                    raise ValueError("--agent-id and --supported-task-types must be provided together")
                manifest = AgentManifest(
                    agent_id=args.agent_id,
                    name=args.agent_name,
                    supported_task_types=frozenset(task_types),
                )
            result = bootstrap_local_admin(
                principal_id=args.principal_id,
                identity_db=args.identity_db,
                audit_db=args.audit_db,
                capability_db=args.capability_db,
                agent_manifest=manifest,
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            print(f"Axyron-Core bootstrap failed: {exc}")
            return 2
        print(json.dumps({
            "principal_id": result.principal_id,
            "credential": result.credential,
            "capability_ids": list(result.capability_ids),
            "warning": "Credential displayed once; store it in an OS-protected secret manager.",
        }, indent=2))
        return 0
    if args.command == "desktop":
        token = os.environ.get("AXYRON_LOCAL_TOKEN")
        if not token:
            print("Axyron-Core desktop requires AXYRON_LOCAL_TOKEN for the local control service")
            return 2
        try:
            from core.platform.connection import CorePlatformConnection
            from core.gui.app import launch
            manifest = AgentManifest(
                agent_id=args.agent_id,
                name=args.agent_name,
                supported_task_types=frozenset(
                    item.strip() for item in args.supported_task_types.split(",") if item.strip()
                ),
                version=args.agent_version,
            )
            if not manifest.supported_task_types:
                raise ValueError("at least one supported task type is required")
            connection = CorePlatformConnection(
                api_base_url=os.environ.get("AXYRON_PLATFORM_URL", "https://api.axyronatomic.com"),
                web_base_url=os.environ.get("AXYRON_WEB_URL", "https://axyronatomic.com"),
                license_public_keys_path=args.license_public_keys,
            )
            # The GUI must show the real principal-scoped task/evidence view; an
            # unbound EmptyGuiDataProvider would silently present an empty panel.
            from core.evidence.sqlite_store import SQLiteEvidenceStore
            from core.gui.data import SQLiteGuiDataProvider
            from core.state.paths import (
                default_evidence_db_path, default_state_db_path,
                prepare_state_directory,
            )
            from core.state.sqlite_store import SQLiteStateStore
            evidence_store = SQLiteEvidenceStore(
                prepare_state_directory(default_evidence_db_path())
            )
            state_store = SQLiteStateStore(
                prepare_state_directory(default_state_db_path())
            )
            provider = SQLiteGuiDataProvider(
                state_store=state_store, evidence_store=evidence_store,
                principal_id=args.requested_by,
                service_host="127.0.0.1", service_port=8765,
            )
            launch(
                token_provider=lambda: token,
                requested_by=args.requested_by,
                agent_manifest=manifest,
                data_provider=provider,
                platform_connection=connection,
            )
            return 0
        except (OSError, ValueError, RuntimeError, TypeError) as exc:
            print(f"Axyron-Core desktop could not start: {exc}")
            return 1

    if args.command == "core-activate":
        import asyncio
        # Never send authorization material to an operator-supplied lookalike host.
        if args.platform_url != "https://api.axyronatomic.com":
            print("Axyron-Core activation requires the trusted Platform API origin https://api.axyronatomic.com.")
            return 2
        if args.web_url != "https://axyronatomic.com":
            print("Axyron-Core activation requires the trusted web origin https://axyronatomic.com.")
            return 2
        state = None
        try:
            from core.licensing.activation import CoreLicenseActivationClient
            from core.licensing.keyring import load_trusted_public_keys
            from core.licensing.state import LocalLicenseStateStore
            from core.platform.client import PlatformAPIClient
            keys = load_trusted_public_keys(args.license_public_keys)
            state = LocalLicenseStateStore()
            client = CoreLicenseActivationClient(
                PlatformAPIClient(args.platform_url),
                state,
                trusted_public_keys=keys,
            )
            result = asyncio.run(client.activate_via_browser(
                device_name=args.device_name,
                platform={"win32":"windows","darwin":"macos"}.get(sys.platform, "linux"),
                core_version=args.core_version,
                web_base_url=args.web_url,
            ))
            print(json.dumps({
                "ok": True,
                "installation_id": result.installation_id,
                "device_id": result.device_id,
                "lease_expires_at": result.lease.expires_at,
            }, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, TypeError) as exc:
            print(f"Axyron-Core activation failed: {exc}")
            return 1
        finally:
            if state is not None:
                state.close()
    if args.command == "authorize":
        token = args.token or os.environ.get("AXYRON_LOCAL_TOKEN")
        if not token:
            print("Axyron-Core authorization requires --token or AXYRON_LOCAL_TOKEN")
            return 2
        try:
            parameters = json.loads(args.parameters)
            if not isinstance(parameters, dict):
                raise ValueError("parameters must decode to a JSON object")
            task = TaskRequest(
                task_type=args.task_type,
                target=args.target,
                requested_by=args.requested_by,
                parameters=parameters,
            )
            manifest = AgentManifest(
                agent_id=args.agent_id,
                name=args.agent_name,
                supported_task_types=frozenset(
                    item.strip() for item in args.supported_task_types.split(",") if item.strip()
                ),
                version=args.agent_version,
                retry_safe=args.retry_safe,
            )
            result = LocalAuthorizationClient(port=args.port).authorize(
                bearer_token=token, task=task, agent_manifest=manifest
            )
        except (TypeError, ValueError, PermissionError) as exc:
            print(f"Axyron-Core invalid authorization request: {exc}")
            return 2
        except RuntimeError as exc:
            print(f"Axyron-Core authorization unavailable: {exc}")
            return 1
        print(json.dumps({"allowed": result.allowed, "reason": result.reason}, indent=2))
        return 0 if result.allowed else 3
    if args.command == "serve":
        try:
            cfg = load_local_service_config(args.config) if args.config else None
        except ValueError as exc:
            print(f"Axyron-Core invalid service config: {exc}")
            return 2
        alert_path = getattr(args, "assessment_outbox_alert_path", None) or (cfg.assessment_outbox_alert_path if cfg else None)
        if alert_path is not None:
            print(
                "Axyron-Core assessment outbox alert sink requires an explicitly composed "
                "assessment outbox service; pass it through programmatic serve(...) composition."
            )
            return 2
        port = args.port if args.port != 8765 or cfg is None else cfg.port
        license_required = bool(args.require_license or (cfg.license_required if cfg else False))
        public_keys_path = args.license_public_keys or (cfg.license_public_keys_path if cfg else None)
        license_state = None
        license_guard = None
        integrity_guard = None
        if cfg and cfg.integrity_manifest_path:
            try:
                from core.integrity.guardian import IntegrityGuardian, read_trusted_public_key
                integrity_guard = IntegrityGuardian(
                    manifest_path=cfg.integrity_manifest_path,
                    installation_root=cfg.integrity_installation_root,
                    trusted_public_key=read_trusted_public_key(cfg.integrity_public_key_path),
                )
            except (OSError, ValueError, RuntimeError, TypeError):
                print("Axyron-Core could not initialize its integrity trust configuration.")
                return 2
        if license_required:
            if not public_keys_path:
                print("Axyron-Core license enforcement requires --license-public-keys or license_public_keys_path.")
                return 2
            try:
                from core.licensing.keyring import load_trusted_public_keys
                from core.licensing.runtime_gate import LocalLicenseRuntimeGate
                from core.licensing.state import LocalLicenseStateStore
                trusted_keys = load_trusted_public_keys(public_keys_path)
                license_state = LocalLicenseStateStore()
                license_guard = LocalLicenseRuntimeGate(
                    license_state, trusted_public_keys=trusted_keys,
                )
            except (OSError, ValueError, RuntimeError, TypeError):
                if license_state is not None:
                    license_state.close()
                print("Axyron-Core could not initialize its trusted license configuration.")
                return 2
        try:
            serve(
                port=port,
                state_db=args.state_db or (cfg.state_db if cfg else None),
                identity_db=args.identity_db or (cfg.identity_db if cfg else None),
                audit_db=args.audit_db or (cfg.audit_db if cfg else None),
                capability_db=args.capability_db or (cfg.capability_db if cfg else None),
                tool_permission_db=args.tool_permission_db or (getattr(cfg,'tool_permission_db',None) if cfg else None),
                arps_db=args.arps_db or (getattr(cfg,'arps_db',None) if cfg else None),
                catalog=bool(getattr(args,'catalog',False) or (getattr(cfg,'catalog',False) if cfg else False)),
                license_guard=license_guard,
                integrity_guard=integrity_guard,
                require_license=license_required,
            )
            return 0
        finally:
            if license_state is not None:
                license_state.close()
    try:
        with urlopen(f"http://127.0.0.1:{args.port}/health", timeout=2) as response:
            print(json.dumps(json.loads(response.read()), indent=2))
        return 0
    except (URLError, TimeoutError, ValueError) as exc:
        print(f"Axyron-Core local service unavailable: {exc}")
        return 1

if __name__ == "__main__":
    raise SystemExit(main())

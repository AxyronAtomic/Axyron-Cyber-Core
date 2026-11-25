from __future__ import annotations

from pathlib import Path

from core.audit.sqlite_trail import SQLiteAuditTrail
from core.policy_engine.approval import ApprovalGate
from core.state.sqlite_store import SQLiteStateStore


def test_approval_lifecycle_uses_unique_durable_audit_event_ids(tmp_path: Path):
    state = SQLiteStateStore(tmp_path / "state.db")
    audit = SQLiteAuditTrail(tmp_path / "audit.db")
    try:
        gate = ApprovalGate(state.approval_store(), audit=audit)
        request = gate.request(
            "task-approval-audit", "alice", "task.execute", "task:status:local", "high",
        )
        gate.decide(request.approval_id, "bob", True, "reviewed")
        gate.consume(
            request.approval_id,
            task_id="task-approval-audit",
            principal_id="alice",
            action="task.execute",
            resource="task:status:local",
            approver_id="bob",
        )

        events = audit.events()
        assert [event.event_type for event in events] == [
            "approval.requested",
            "approval.approved",
            "approval.consumed",
        ]
        assert len({event.event_id for event in events}) == 3
        assert all(event.event_id.startswith(f"{request.approval_id}:") for event in events)
        assert audit.verify() is True
    finally:
        audit.close()
        state.close()

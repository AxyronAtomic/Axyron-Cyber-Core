from datetime import datetime, timezone

from core.gui.data import GuiApproval, GuiEvidence, GuiSettings, SQLiteGuiDataProvider


class FakeState:
    class Approvals:
        def recover(self):
            now = datetime.now(timezone.utc)
            return (
                type("Approval", (), {
                    "approval_id": "a1", "task_id": "t1", "principal_id": "alice",
                    "action": "tool.execute", "resource": "host-1",
                    "risk_level": "high", "expires_at": now,
                })(),
                type("Approval", (), {
                    "approval_id": "a2", "task_id": "t2", "principal_id": "bob",
                    "action": "tool.execute", "resource": "host-2",
                    "risk_level": "high", "expires_at": now,
                })(),
            )

    def approval_store(self):
        return self.Approvals()


class FakeEvidence:
    def list_for_task(self, task_id, *, principal_id):
        now = datetime.now(timezone.utc)
        return (
            type("Evidence", (), {
                "evidence_id": "e1", "task_id": task_id, "kind": "finding",
                "classification": type("Class", (), {"value": "internal"})(),
                "digest": "abc", "created_at": now,
            })(),
        )


def test_sqlite_gui_provider_filters_approvals_by_principal():
    provider = SQLiteGuiDataProvider(
        state_store=FakeState(),
        evidence_store=FakeEvidence(),
        principal_id="alice",
    )

    approvals = provider.pending_approvals()

    assert approvals == (
        GuiApproval(
            "a1", "t1", "tool.execute", "host-1", "high",
            approvals[0].expires_at,
        ),
    )


def test_sqlite_gui_provider_filters_evidence_by_principal():
    provider = SQLiteGuiDataProvider(
        state_store=FakeState(),
        evidence_store=FakeEvidence(),
        principal_id="alice",
    )

    evidence = provider.evidence_for_task("t1")

    assert evidence[0].evidence_id == "e1"
    assert evidence[0].classification == "internal"


def test_sqlite_gui_provider_fails_closed_for_unscoped_tasks():
    provider = SQLiteGuiDataProvider(
        state_store=FakeState(),
        evidence_store=FakeEvidence(),
        principal_id="alice",
    )

    assert provider.tasks() == ()

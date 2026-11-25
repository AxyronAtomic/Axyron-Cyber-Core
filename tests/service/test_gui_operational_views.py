from datetime import datetime, timezone

from core.gui.controller import AuthorizationViewModel
from core.gui.data import GuiApproval, GuiEvidence, GuiSettings, GuiTask


class FakeClient:
    def health(self):
        return type("Health", (), {"status": "ok", "api": "v1"})()

    def authorize(self, **kwargs):
        return type("Result", (), {"allowed": True, "reason": "authorized"})()


class FakeProvider:
    def __init__(self):
        now = datetime.now(timezone.utc)
        self.task = GuiTask("task-1", "scan", "host-1", "scheduled", "alice", now)
        self.approval = GuiApproval("approval-1", "task-1", "tool.execute", "host-1", "high", now)
        self.evidence = GuiEvidence("evidence-1", "task-1", "finding", "internal", "abc123", now)

    def tasks(self):
        return (self.task,)

    def pending_approvals(self):
        return (self.approval,)

    def evidence_for_task(self, task_id):
        assert task_id == "task-1"
        return (self.evidence,)

    def settings(self):
        return GuiSettings("127.0.0.1", 8765, 2.0)


def test_view_model_routes_read_only_gui_views():
    provider = FakeProvider()
    view_model = AuthorizationViewModel(
        client=FakeClient(),
        bearer_token_provider=lambda: "secret",
        data_provider=provider,
    )

    assert view_model.tasks() == (provider.task,)
    assert view_model.pending_approvals() == (provider.approval,)
    assert view_model.evidence_for_task("task-1") == (provider.evidence,)
    assert view_model.settings() == GuiSettings("127.0.0.1", 8765, 2.0)


def test_view_model_does_not_expose_bearer_in_read_only_views():
    provider = FakeProvider()
    view_model = AuthorizationViewModel(
        client=FakeClient(),
        bearer_token_provider=lambda: "secret",
        data_provider=provider,
    )

    assert "secret" not in repr(view_model.tasks())
    assert "secret" not in repr(view_model.pending_approvals())
    assert "secret" not in repr(view_model.settings())

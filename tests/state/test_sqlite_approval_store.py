from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from core.policy_engine.approval import ApprovalGate
from core.state.sqlite_store import SQLiteStateStore


def test_sqlite_approval_consume_is_single_use_across_connections(tmp_path: Path):
    db = tmp_path / "state.db"
    first = SQLiteStateStore(db)
    second = SQLiteStateStore(db)
    try:
        gate1 = ApprovalGate(first.approval_store())
        gate2 = ApprovalGate(second.approval_store())
        request = gate1.request(
            "task-1", "alice", "task.execute", "task:status:local", "high",
        )
        gate1.decide(request.approval_id, "bob", True, "reviewed")

        def consume(gate: ApprovalGate):
            try:
                return ("ok", gate.consume(
                    request.approval_id,
                    task_id="task-1",
                    principal_id="alice",
                    action="task.execute",
                    resource="task:status:local",
                    approver_id="bob",
                ).approval_id)
            except ValueError as exc:
                return ("denied", str(exc))

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(consume, (gate1, gate2)))

        assert sorted(kind for kind, _ in results) == ["denied", "ok"]
        assert sum(kind == "ok" for kind, _ in results) == 1
        assert gate1.decision(request.approval_id) is not None
        with pytest.raises(ValueError, match="approval denied"):
            gate2.consume(
                request.approval_id,
                task_id="task-1",
                principal_id="alice",
                action="task.execute",
                resource="task:status:local",
                approver_id="bob",
            )
    finally:
        second.close()
        first.close()


def test_sqlite_approval_decision_is_durable_after_restart(tmp_path: Path):
    db = tmp_path / "state.db"
    store = SQLiteStateStore(db)
    gate = ApprovalGate(store.approval_store())
    request = gate.request(
        "task-2", "alice", "task.execute", "task:status:local", "medium",
    )
    decision = gate.decide(request.approval_id, "bob", True, "reviewed")
    store.close()

    reopened = SQLiteStateStore(db)
    try:
        recovered = ApprovalGate(reopened.approval_store()).decision(request.approval_id)
        assert recovered is not None
        assert recovered.approved is True
        assert recovered.decided_by == "bob"
        assert recovered.reason == "reviewed"
        assert recovered.approval_id == decision.approval_id
    finally:
        reopened.close()


def test_sqlite_approval_consume_rejects_wrong_scope(tmp_path: Path):
    db = tmp_path / "state.db"
    store = SQLiteStateStore(db)
    try:
        gate = ApprovalGate(store.approval_store())
        request = gate.request(
            "task-3", "alice", "task.execute", "task:status:local", "high",
        )
        gate.decide(request.approval_id, "bob", True, "reviewed")

        with pytest.raises(ValueError, match="approval denied"):
            gate.consume(
                request.approval_id,
                task_id="task-3",
                principal_id="alice",
                action="task.execute",
                resource="task:other",
                approver_id="bob",
            )

        assert gate.decision(request.approval_id) is not None
    finally:
        store.close()


def test_sqlite_approval_decision_is_single_writer_across_connections(tmp_path: Path):
    db = tmp_path / "state.db"
    first = SQLiteStateStore(db)
    second = SQLiteStateStore(db)
    try:
        gate1 = ApprovalGate(first.approval_store())
        gate2 = ApprovalGate(second.approval_store())
        request = gate1.request(
            "task-4", "alice", "task.execute", "task:status:local", "high",
        )

        def decide(gate: ApprovalGate, actor: str):
            try:
                decision = gate.decide(request.approval_id, actor, True, f"reviewed by {actor}")
                return ("ok", decision.decided_by)
            except ValueError as exc:
                return ("denied", str(exc))

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda item: decide(*item),
                ((gate1, "bob"), (gate2, "carol")),
            ))

        assert sorted(kind for kind, _ in results) == ["denied", "ok"]
        assert sum(kind == "ok" for kind, _ in results) == 1
        winner = next(value for kind, value in results if kind == "ok")
        assert winner in {"bob", "carol"}

        recovered = gate1.decision(request.approval_id)
        assert recovered is not None
        assert recovered.decided_by == winner
        assert recovered.approved is True
    finally:
        second.close()
        first.close()


def test_sqlite_approval_consume_rejects_expired_approved_decision(tmp_path: Path):
    db = tmp_path / "state.db"
    store = SQLiteStateStore(db)
    try:
        gate = ApprovalGate(store.approval_store())
        request = gate.request(
            "task-5", "alice", "task.execute", "task:status:local", "critical",
            ttl_seconds=0.01,
        )
        gate.decide(request.approval_id, "bob", True, "reviewed")

        import time
        time.sleep(0.03)

        with pytest.raises(ValueError, match="approval denied"):
            gate.consume(
                request.approval_id,
                task_id="task-5",
                principal_id="alice",
                action="task.execute",
                resource="task:status:local",
                approver_id="bob",
            )

        assert gate.decision(request.approval_id) is not None
        assert gate.decision(request.approval_id).approved is True
    finally:
        store.close()


def test_sqlite_approval_audit_lifecycle_uses_unique_event_ids(tmp_path: Path):
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"
    store = SQLiteStateStore(db)
    audit = SQLiteAuditTrail(audit_db)
    try:
        gate = ApprovalGate(store.approval_store(), audit=audit)
        request = gate.request(
            "task-6", "alice", "task.execute", "task:status:local", "high",
        )
        gate.decide(request.approval_id, "bob", True, "reviewed")
        consumed = gate.consume(
            request.approval_id,
            task_id="task-6",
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
        assert [event.event_id for event in events] == [
            f"{request.approval_id}:requested",
            f"{request.approval_id}:approved",
            f"{request.approval_id}:consumed",
        ]
        assert len({event.event_id for event in events}) == 3
        assert consumed.approval_id == request.approval_id
        assert audit.verify() is True
    finally:
        audit.close()
        store.close()


class _FailingAudit:
    def __init__(self, *, fail_after=0):
        self.calls = 0
        self.fail_after = fail_after

    def append(self, event):
        if self.calls >= self.fail_after:
            raise RuntimeError("audit unavailable")
        self.calls += 1
        return event


def test_sqlite_approval_audit_outbox_survives_audit_failure_and_replays(tmp_path: Path):
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"
    store = SQLiteStateStore(db)
    try:
        failing_audit = _FailingAudit(fail_after=1)
        gate = ApprovalGate(store.approval_store(), audit=failing_audit)
        request = gate.request(
            "task-7", "alice", "task.execute", "task:status:local", "high",
        )
        with pytest.raises(RuntimeError, match="audit unavailable"):
            gate.decide(request.approval_id, "bob", True, "reviewed")
        pending = store.approval_store().pending_audit_events()
        assert [event.event_type for event in pending] == [
            "approval.requested", "approval.approved",
        ]

        audit = SQLiteAuditTrail(audit_db)
        try:
            drained = store.approval_store().drain_audit_outbox(audit)
            assert drained == 2
            assert audit.verify() is True
            assert [event.event_type for event in audit.events()] == [
                "approval.requested", "approval.approved",
            ]
            assert store.approval_store().pending_audit_events() == ()
        finally:
            audit.close()
    finally:
        store.close()


def test_sqlite_approval_decision_audit_is_atomic_with_state(tmp_path: Path):
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"
    store = SQLiteStateStore(db)
    try:
        gate = ApprovalGate(store.approval_store(), audit=_FailingAudit(fail_after=1))
        request = gate.request(
            "task-8", "alice", "task.execute", "task:status:local", "high",
        )
        with pytest.raises(RuntimeError, match="audit unavailable"):
            gate.decide(request.approval_id, "bob", True, "reviewed")

        recovered = gate.decision(request.approval_id)
        assert recovered is not None
        assert recovered.approved is True
        pending = store.approval_store().pending_audit_events()
        assert [event.event_type for event in pending] == [
            "approval.requested", "approval.approved",
        ]

        audit = SQLiteAuditTrail(audit_db)
        try:
            assert store.approval_store().drain_audit_outbox(audit) == 2
            assert [event.event_type for event in audit.events()] == [
                "approval.requested", "approval.approved",
            ]
            assert audit.verify() is True
        finally:
            audit.close()
    finally:
        store.close()


def test_sqlite_approval_audit_outbox_replays_after_state_restart(tmp_path: Path):
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"

    first = SQLiteStateStore(db)
    try:
        gate = ApprovalGate(first.approval_store(), audit=_FailingAudit())
        request = gate.request(
            "task-9", "alice", "task.execute", "task:status:local", "high",
        )
        with pytest.raises(RuntimeError, match="audit unavailable"):
            gate.decide(request.approval_id, "bob", True, "reviewed")
        assert [event.event_type for event in first.approval_store().pending_audit_events()] == [
            "approval.requested", "approval.approved",
        ]
    finally:
        first.close()

    reopened = SQLiteStateStore(db)
    audit = SQLiteAuditTrail(audit_db)
    try:
        recovered = ApprovalGate(reopened.approval_store()).decision(request.approval_id)
        assert recovered is not None
        assert recovered.approved is True

        assert reopened.approval_store().drain_audit_outbox(audit) == 2
        assert [event.event_type for event in audit.events()] == [
            "approval.requested", "approval.approved",
        ]
        assert audit.verify() is True
        assert reopened.approval_store().pending_audit_events() == ()
    finally:
        audit.close()
        reopened.close()


class _CrashAfterAppendAudit:
    def __init__(self, audit, *, crash_after: int):
        self._audit = audit
        self._crash_after = crash_after
        self._accepted = 0

    def append(self, event):
        stored = self._audit.append(event)
        self._accepted += 1
        if self._accepted >= self._crash_after:
            raise RuntimeError("simulated crash after audit commit")
        return stored


def test_sqlite_approval_audit_outbox_is_idempotent_after_audit_accepts_before_crash(tmp_path: Path):
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"

    first = SQLiteStateStore(db)
    audit = SQLiteAuditTrail(audit_db)
    try:
        crashing_audit = _CrashAfterAppendAudit(audit, crash_after=2)
        gate = ApprovalGate(first.approval_store(), audit=crashing_audit)
        request = gate.request(
            "task-10", "alice", "task.execute", "task:status:local", "high",
        )
        with pytest.raises(RuntimeError, match="simulated crash after audit commit"):
            gate.decide(request.approval_id, "bob", True, "reviewed")
        assert [event.event_type for event in audit.events()] == [
            "approval.requested", "approval.approved",
        ]
        assert [event.event_id for event in audit.events()] == [
            f"{request.approval_id}:requested", f"{request.approval_id}:approved",
        ]
        assert len(first.approval_store().pending_audit_events()) == 2
    finally:
        audit.close()
        first.close()

    reopened = SQLiteStateStore(db)
    reopened_audit = SQLiteAuditTrail(audit_db)
    try:
        recovered = ApprovalGate(reopened.approval_store()).decision(request.approval_id)
        assert recovered is not None
        assert recovered.approved is True

        assert reopened.approval_store().drain_audit_outbox(reopened_audit) == 2
        events = reopened_audit.events()
        assert [event.event_type for event in events] == [
            "approval.requested", "approval.approved",
        ]
        assert [event.event_id for event in events] == [
            f"{request.approval_id}:requested", f"{request.approval_id}:approved",
        ]
        assert len({event.event_id for event in events}) == 2
        assert reopened_audit.verify() is True
        assert reopened.approval_store().pending_audit_events() == ()
    finally:
        reopened_audit.close()
        reopened.close()



def test_sqlite_approval_audit_outbox_is_idempotent_after_consume_audit_accepts_before_crash(tmp_path: Path):
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"

    first = SQLiteStateStore(db)
    audit = SQLiteAuditTrail(audit_db)
    try:
        request = ApprovalGate(first.approval_store(), audit=audit).request(
            "task-11", "alice", "task.execute", "task:status:local", "high",
        )
        ApprovalGate(first.approval_store(), audit=audit).decide(
            request.approval_id, "bob", True, "reviewed",
        )

        crashing_audit = _CrashAfterAppendAudit(audit, crash_after=3)
        gate = ApprovalGate(first.approval_store(), audit=crashing_audit)
        with pytest.raises(RuntimeError, match="simulated crash after audit commit"):
            gate.consume(
                request.approval_id,
                task_id=request.task_id,
                principal_id=request.principal_id,
                action=request.action,
                resource=request.resource,
                approver_id="bob",
            )
        assert first.approval_store().get_decision(request.approval_id) is None
        assert [event.event_type for event in audit.events()] == [
            "approval.requested", "approval.approved", "approval.consumed",
        ]
        assert len(first.approval_store().pending_audit_events()) == 3
    finally:
        audit.close()
        first.close()

    reopened = SQLiteStateStore(db)
    reopened_audit = SQLiteAuditTrail(audit_db)
    try:
        assert reopened.approval_store().drain_audit_outbox(reopened_audit) == 3
        events = reopened_audit.events()
        assert [event.event_type for event in events] == [
            "approval.requested", "approval.approved", "approval.consumed",
        ]
        assert [event.event_id for event in events] == [
            f"{request.approval_id}:requested",
            f"{request.approval_id}:approved",
            f"{request.approval_id}:consumed",
        ]
        assert len({event.event_id for event in events}) == 3
        assert reopened_audit.verify() is True
        assert reopened.approval_store().pending_audit_events() == ()
    finally:
        reopened_audit.close()
        reopened.close()


def test_sqlite_approval_audit_outbox_fails_closed_on_conflicting_event_payload(tmp_path: Path):
    from datetime import datetime, timezone
    from core.audit.sqlite_trail import SQLiteAuditTrail
    from core.audit.trail import AuditEvent

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"
    store = SQLiteStateStore(db)
    audit = SQLiteAuditTrail(audit_db)
    try:
        request = ApprovalGate(store.approval_store()).request(
            "task-13", "alice", "task.execute", "task:status:local", "high",
        )
        pending = store.approval_store().pending_audit_events()
        assert len(pending) == 1
        original = pending[0]

        conflicting = AuditEvent(
            event_id=original.event_id,
            event_type=original.event_type,
            principal_id=original.principal_id,
            action=original.action,
            resource="task:other",
            allowed=original.allowed,
            reason=original.reason,
            occurred_at=datetime.now(timezone.utc),
        )
        audit.append(conflicting)

        with pytest.raises(ValueError, match="different payload"):
            store.approval_store().drain_audit_outbox(audit)

        assert store.approval_store().pending_audit_events() == (original,)
        assert len(audit.events()) == 1
        assert audit.events()[0].event_id == original.event_id
        assert audit.events()[0].resource == "task:other"
        assert audit.verify() is True
        assert request.approval_id == original.event_id.removesuffix(":requested")
    finally:
        audit.close()
        store.close()


def test_sqlite_audit_append_is_idempotent_for_same_event_id(tmp_path: Path):
    from datetime import datetime, timezone
    from core.audit.sqlite_trail import SQLiteAuditTrail
    from core.audit.trail import AuditEvent

    audit = SQLiteAuditTrail(tmp_path / "audit.db")
    try:
        event = AuditEvent(
            event_id="approval-1:approved",
            event_type="approval.approved",
            principal_id="alice",
            action="task.execute",
            resource="task:status:local",
            allowed=True,
            reason="reviewed",
            occurred_at=datetime.now(timezone.utc),
        )
        first = audit.append(event)
        second = audit.append(event)
        assert second == first
        assert len(audit.events()) == 1
        assert audit.verify() is True

        conflicting = AuditEvent(
            event_id=event.event_id,
            event_type=event.event_type,
            principal_id=event.principal_id,
            action=event.action,
            resource="task:other",
            allowed=event.allowed,
            reason=event.reason,
            occurred_at=event.occurred_at,
        )
        with pytest.raises(ValueError, match="different payload"):
            audit.append(conflicting)
        assert len(audit.events()) == 1
        assert audit.verify() is True
    finally:
        audit.close()


def test_sqlite_approval_audit_outbox_retries_after_partial_multi_event_dispatch(tmp_path: Path):
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"
    store = SQLiteStateStore(db)
    audit = SQLiteAuditTrail(audit_db)
    try:
        gate = ApprovalGate(store.approval_store(), audit=audit)
        request = gate.request(
            "task-14", "alice", "task.execute", "task:status:local", "high",
        )
        gate.decide(request.approval_id, "bob", True, "reviewed")
        gate.consume(
            request.approval_id,
            task_id=request.task_id,
            principal_id=request.principal_id,
            action=request.action,
            resource=request.resource,
            approver_id="bob",
        )
        assert store.approval_store().pending_audit_events()
    finally:
        audit.close()
        store.close()

    class _CrashAfterFirstAppend:
        def __init__(self, audit):
            self.audit = audit
            self.calls = 0

        def append(self, event):
            result = self.audit.append(event)
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("simulated dispatcher crash")
            return result

    first_state = SQLiteStateStore(db)
    first_audit = SQLiteAuditTrail(audit_db)
    try:
        crashing = _CrashAfterFirstAppend(first_audit)
        with pytest.raises(RuntimeError, match="simulated dispatcher crash"):
            first_state.approval_store().drain_audit_outbox(crashing)
        assert [event.event_type for event in first_audit.events()] == [
            "approval.requested",
        ]
        assert [event.event_type for event in first_state.approval_store().pending_audit_events()] == [
            "approval.requested", "approval.approved", "approval.consumed",
        ]
    finally:
        first_audit.close()
        first_state.close()

    recovered_state = SQLiteStateStore(db)
    recovered_audit = SQLiteAuditTrail(audit_db)
    try:
        assert recovered_state.approval_store().drain_audit_outbox(recovered_audit) == 3
        events = recovered_audit.events()
        assert [event.event_type for event in events] == [
            "approval.requested", "approval.approved", "approval.consumed",
        ]
        assert len({event.event_id for event in events}) == 3
        assert recovered_audit.verify() is True
        assert recovered_state.approval_store().pending_audit_events() == ()
    finally:
        recovered_audit.close()
        recovered_state.close()



def test_sqlite_approval_audit_outbox_recovers_concurrent_drain_after_partial_crash(tmp_path: Path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"

    first = SQLiteStateStore(db)
    try:
        gate = ApprovalGate(first.approval_store())
        request = gate.request("task-15", "alice", "task.execute", "task:status:local", "high")
        gate.decide(request.approval_id, "bob", True, "reviewed")
        gate.consume(
            request.approval_id,
            task_id=request.task_id,
            principal_id=request.principal_id,
            action=request.action,
            resource=request.resource,
            approver_id="bob",
        )
    finally:
        first.close()

    first_appended = Event()
    second_started = Event()

    class _CrashAndCoordinateAudit:
        def __init__(self, audit):
            self.audit = audit
            self.calls = 0

        def append(self, event):
            result = self.audit.append(event)
            self.calls += 1
            if self.calls == 1:
                first_appended.set()
                assert second_started.wait(timeout=5)
                raise RuntimeError("simulated concurrent dispatcher crash")
            return result

    class _StartBeforeAppendAudit:
        def __init__(self, audit):
            self.audit = audit
            self.calls = 0

        def append(self, event):
            self.calls += 1
            if self.calls == 1:
                second_started.set()
                assert first_appended.wait(timeout=5)
            return self.audit.append(event)

    def crash_drain():
        state = SQLiteStateStore(db)
        audit = SQLiteAuditTrail(audit_db)
        try:
            with pytest.raises(RuntimeError, match="simulated concurrent dispatcher crash"):
                state.approval_store().drain_audit_outbox(_CrashAndCoordinateAudit(audit))
            return "crashed"
        finally:
            audit.close()
            state.close()

    def concurrent_drain():
        state = SQLiteStateStore(db)
        audit = SQLiteAuditTrail(audit_db)
        try:
            return state.approval_store().drain_audit_outbox(_StartBeforeAppendAudit(audit))
        finally:
            audit.close()
            state.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first_result = pool.submit(crash_drain)
        assert first_appended.wait(timeout=5)
        second_result = pool.submit(concurrent_drain)
        assert second_started.wait(timeout=5)
        assert first_result.result(timeout=5) == "crashed"
        assert second_result.result(timeout=5) == 3

    audit = SQLiteAuditTrail(audit_db)
    state = SQLiteStateStore(db)
    try:
        events = audit.events()
        assert [event.event_type for event in events] == [
            "approval.requested", "approval.approved", "approval.consumed",
        ]
        assert len({event.event_id for event in events}) == 3
        assert audit.verify() is True
        assert state.approval_store().pending_audit_events() == ()
    finally:
        audit.close()
        state.close()

def test_sqlite_approval_audit_outbox_supports_concurrent_drainers(tmp_path: Path):
    from concurrent.futures import ThreadPoolExecutor
    from core.audit.sqlite_trail import SQLiteAuditTrail

    db = tmp_path / "state.db"
    audit_db = tmp_path / "audit.db"

    first = SQLiteStateStore(db)
    try:
        gate = ApprovalGate(first.approval_store())
        request = gate.request("task-12", "alice", "task.execute", "task:status:local", "high")
        gate.decide(request.approval_id, "bob", True, "reviewed")
        gate.consume(
            request.approval_id,
            task_id=request.task_id,
            principal_id=request.principal_id,
            action=request.action,
            resource=request.resource,
            approver_id="bob",
        )
    finally:
        first.close()

    def drain():
        state = SQLiteStateStore(db)
        audit = SQLiteAuditTrail(audit_db)
        try:
            return state.approval_store().drain_audit_outbox(audit)
        finally:
            audit.close()
            state.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: drain(), (0, 1)))

    audit = SQLiteAuditTrail(audit_db)
    try:
        events = audit.events()
        assert sorted(results) == [3, 3]
        assert len(events) == 3
        assert [event.event_type for event in events] == [
            "approval.requested", "approval.approved", "approval.consumed",
        ]
        assert len({event.event_id for event in events}) == 3
        assert audit.verify() is True

        state = SQLiteStateStore(db)
        try:
            assert state.approval_store().pending_audit_events() == ()
        finally:
            state.close()
    finally:
        audit.close()


def test_sqlite_approval_audit_outbox_insert_failure_rolls_back_lifecycle_mutation(tmp_path: Path):
    db = tmp_path / "state.db"
    store = SQLiteStateStore(db)
    try:
        gate = ApprovalGate(store.approval_store())
        request = gate.request(
            "task-16", "alice", "task.execute", "task:status:local", "high",
        )
        connection = store._connection
        connection.execute(
            """CREATE TRIGGER reject_approval_audit_insert
               BEFORE INSERT ON approval_audit_outbox
               WHEN NEW.event_type IN ('approval.approved', 'approval.consumed')
               BEGIN SELECT RAISE(ABORT, 'injected outbox write failure'); END"""
        )

        with pytest.raises(Exception, match="injected outbox write failure"):
            gate.decide(request.approval_id, "bob", True, "reviewed")
        assert gate.decision(request.approval_id) is None
        assert [event.event_type for event in gate._store.pending_audit_events()] == [
            "approval.requested",
        ]

        connection.execute("DROP TRIGGER reject_approval_audit_insert")
        gate.decide(request.approval_id, "bob", True, "reviewed")
        connection.execute(
            """CREATE TRIGGER reject_approval_audit_insert
               BEFORE INSERT ON approval_audit_outbox
               WHEN NEW.event_type = 'approval.consumed'
               BEGIN SELECT RAISE(ABORT, 'injected outbox write failure'); END"""
        )

        with pytest.raises(Exception, match="injected outbox write failure"):
            gate.consume(
                request.approval_id,
                task_id=request.task_id,
                principal_id=request.principal_id,
                action=request.action,
                resource=request.resource,
                approver_id="bob",
            )
        recovered = gate.decision(request.approval_id)
        assert recovered is not None and recovered.approved is True
        assert [event.event_type for event in gate._store.pending_audit_events()] == [
            "approval.requested", "approval.approved",
        ]

        connection.execute("DROP TRIGGER reject_approval_audit_insert")
        consumed = gate.consume(
            request.approval_id,
            task_id=request.task_id,
            principal_id=request.principal_id,
            action=request.action,
            resource=request.resource,
            approver_id="bob",
        )
        assert consumed.approval_id == request.approval_id
        assert [event.event_type for event in gate._store.pending_audit_events()] == [
            "approval.requested", "approval.approved", "approval.consumed",
        ]
    finally:
        store.close()



def test_sqlite_approval_request_and_requested_audit_event_are_atomic(tmp_path: Path):
    db = tmp_path / "state.db"
    store = SQLiteStateStore(db)
    try:
        approval_store = store.approval_store()
        gate = ApprovalGate(approval_store)
        store._connection.execute(
            """CREATE TRIGGER fail_requested_audit_insert
               BEFORE INSERT ON approval_audit_outbox
               WHEN NEW.event_type = 'approval.requested'
               BEGIN SELECT RAISE(ABORT, 'injected requested outbox failure'); END"""
        )

        with pytest.raises(ValueError):
            gate.request(
                "task-request-rollback", "alice", "task.execute",
                "task:status:local", "high",
            )

        assert approval_store.approval_ids(task_id="task-request-rollback") == ()
        assert approval_store.pending_audit_events() == ()

        store._connection.execute("DROP TRIGGER fail_requested_audit_insert")
        request = gate.request(
            "task-request-rollback", "alice", "task.execute",
            "task:status:local", "high",
        )
        assert approval_store.get_request(request.approval_id) == request
        pending = approval_store.pending_audit_events()
        assert [event.event_type for event in pending] == ["approval.requested"]
        assert pending[0].event_id == f"{request.approval_id}:requested"
    finally:
        store.close()

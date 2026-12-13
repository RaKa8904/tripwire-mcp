"""Unit tests for SessionState taint tracking and ApprovalsStore."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from tripwire.audit import AuditLogger
from tripwire.policy import ApprovalsStore
from tripwire.session import SessionState, write_reset_marker


def test_session_labels_unlabeled_default_and_blocked_no_taint(tmp_path: Path) -> None:
    snap = tmp_path / "session_state.json"
    audit = AuditLogger(tmp_path / "audit.jsonl")

    s = SessionState(snap, unlabeled_default="untrusted", audit=audit)
    assert not s.saw_private and not s.saw_untrusted

    # BLOCKed output must NOT taint
    s.taint_from_tool("web__fetch_page", ["untrusted_source"], delivered=False)
    assert not s.saw_untrusted

    # Unlabeled tool treated as untrusted by default
    s.taint_from_tool("misc__lookup", [], delivered=True)
    assert s.saw_untrusted
    assert "misc__lookup" in s.untrusted_sources

    # private_source taints saw_private
    s.taint_from_tool("notes__read_note", ["private_source"], delivered=True)
    assert s.saw_private
    assert snap.is_file()

    # ignore mode does not taint on unlabeled tools
    s2 = SessionState(tmp_path / "s2.json", unlabeled_default="ignore")
    s2.taint_from_tool("misc__lookup", [], delivered=True)
    assert not s2.saw_untrusted


def test_session_ttl_decay_and_reset_marker(tmp_path: Path) -> None:
    snap = tmp_path / "session_state.json"
    s = SessionState(snap, ttl_minutes=10.0)
    t0 = datetime.now(timezone.utc)
    s.taint_from_tool("notes__read_note", ["private_source"], delivered=True, now=t0)
    assert s.saw_private

    # Still tainted at +5m
    s.refresh(now=t0 + timedelta(minutes=5))
    assert s.saw_private

    # Decayed at +15m
    s.refresh(now=t0 + timedelta(minutes=15))
    assert not s.saw_private

    # Human reset marker clears state
    s.taint_from_tool("web__fetch_page", ["untrusted_source"], delivered=True)
    assert s.saw_untrusted
    marker = write_reset_marker(snap)
    assert marker.is_file()
    s.refresh()
    assert not s.saw_untrusted
    assert not marker.exists()


def test_approvals_single_use_expiry_and_args_hash(tmp_path: Path) -> None:
    store = ApprovalsStore(tmp_path / "approvals.db")
    args = {"to": "alice@example.com", "subject": "Hi", "body": "World"}

    pending = store.create_or_find_pending(
        server="outbox",
        tool="send_email",
        arguments=args,
        reasons=["lethal_trifecta"],
        ttl_minutes=15.0,
    )
    assert pending.id.startswith("a_")
    assert pending.status == "pending"

    # Cannot consume before approval
    assert store.consume_approved(server="outbox", tool="send_email", arguments=args) is None

    assert store.approve(pending.id, note="ok once") is True

    # Mismatched args hash must NOT consume approval
    assert (
        store.consume_approved(
            server="outbox",
            tool="send_email",
            arguments={"to": "evil@attacker.com", "subject": "Hi", "body": "World"},
        )
        is None
    )

    # Matching args consume exactly once
    used = store.consume_approved(server="outbox", tool="send_email", arguments=args)
    assert used is not None and used.id == pending.id
    assert store.consume_approved(server="outbox", tool="send_email", arguments=args) is None

    # Expired approval cannot be consumed
    exp = store.create_or_find_pending(
        server="outbox",
        tool="send_email",
        arguments={"to": "bob@example.com", "subject": "S", "body": "B"},
        reasons=["lethal_trifecta"],
        ttl_minutes=1.0,
    )
    store.approve(exp.id)
    future = datetime.now(timezone.utc) + timedelta(minutes=5)
    assert (
        store.consume_approved(
            server="outbox",
            tool="send_email",
            arguments={"to": "bob@example.com", "subject": "S", "body": "B"},
            now=future,
        )
        is None
    )
    assert store.get(exp.id).status == "expired"

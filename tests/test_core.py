from dataclasses import replace

import pytest

from session_audit.core import (
    GENESIS_HASH, SessionRecorder, redact, run_demo, run_evaluation,
)


def make():
    rec = SessionRecorder()
    rec.start_session("sess-1", "priya", now=1000)
    rec.record("sess-1", "command", "ls /srv/app", now=1010)
    rec.record("sess-1", "command", "systemctl status app", now=1020)
    rec.close_session("sess-1", now=1030)
    return rec


def test_recorded_chain_verifies():
    rec = make()
    ok, reason = rec.verify()
    assert ok and reason == "chain_valid" and len(rec.entries) == 4


def test_first_entry_links_to_genesis():
    rec = make()
    assert rec.entries[0].prev_hash == GENESIS_HASH
    assert rec.entries[1].prev_hash == rec.entries[0].entry_hash


def test_tampered_detail_detected_bypass():
    rec = make()
    entries = rec.entries
    entries[1] = replace(entries[1], detail="rm -rf /srv/app")
    ok, reason = rec.verify(entries)
    assert not ok and reason == "tampered_entry_at_2"


def test_tampered_actor_detected():
    rec = make()
    entries = rec.entries
    entries[1] = replace(entries[1], actor="mallory")
    assert not rec.verify(entries)[0]


def test_deleted_middle_entry_detected():
    rec = make()
    entries = [e for i, e in enumerate(rec.entries) if i != 1]
    assert not rec.verify(entries)[0]


def test_reordered_entries_detected():
    rec = make()
    entries = rec.entries
    entries[1], entries[2] = entries[2], entries[1]
    assert not rec.verify(entries)[0]


def test_forged_hash_detected():
    rec = make()
    entries = rec.entries
    entries[1] = replace(entries[1], entry_hash="f" * 64)
    assert not rec.verify(entries)[0]


def test_record_without_session_refused_absent():
    rec = SessionRecorder()
    with pytest.raises(PermissionError):
        rec.record("sess-1", "command", "whoami", now=1000)


def test_record_after_close_refused():
    rec = make()
    with pytest.raises(PermissionError):
        rec.record("sess-1", "command", "whoami", now=2000)


def test_close_absent_session_refused():
    rec = SessionRecorder()
    with pytest.raises(PermissionError):
        rec.close_session("sess-1", now=1000)


def test_absent_actor_and_session_id_rejected():
    rec = SessionRecorder()
    with pytest.raises(ValueError):
        rec.start_session("sess-1", "", now=1000)
    with pytest.raises(ValueError):
        rec.start_session("", "priya", now=1000)
    with pytest.raises(ValueError):
        rec.start_session(None, None, now=1000)


def test_duplicate_open_session_refused():
    rec = SessionRecorder()
    rec.start_session("sess-1", "priya", now=1000)
    with pytest.raises(ValueError):
        rec.start_session("sess-1", "mallory", now=1010)


def test_secret_redacted_on_write():
    rec = SessionRecorder()
    rec.start_session("sess-1", "priya", now=1000)
    entry = rec.record("sess-1", "command", "deploy --token=abc123secret", now=1010)
    assert "abc123secret" not in entry.detail
    assert "[REDACTED]" in entry.detail


def test_redact_covers_password_and_api_key():
    out = redact("login password=hunter2 api_key=xyz789 done")
    assert "hunter2" not in out and "xyz789" not in out
    assert out.count("[REDACTED]") == 2


def test_empty_chain_verifies_as_empty():
    rec = SessionRecorder()
    assert rec.verify() == (True, "chain_empty")


def test_sequence_numbers_increase():
    rec = make()
    assert [e.seq for e in rec.entries] == [1, 2, 3, 4]


def test_transcript_export_in_order():
    rec = make()
    lines = rec.export_transcript()
    assert len(lines) == 4
    assert "session_started" in lines[0] and "session_closed" in lines[-1]


def test_two_sessions_share_one_chain():
    rec = SessionRecorder()
    rec.start_session("sess-1", "priya", now=1000)
    rec.start_session("sess-2", "sam", now=1005)
    rec.record("sess-2", "command", "whoami", now=1010)
    rec.close_session("sess-1", now=1020)
    rec.close_session("sess-2", now=1025)
    assert rec.verify()[0]
    actors = {e.session_id: e.actor for e in rec.entries}
    assert actors["sess-2"] == "sam"


def test_blank_event_type_rejected():
    rec = SessionRecorder()
    rec.start_session("sess-1", "priya", now=1000)
    with pytest.raises(ValueError):
        rec.record("sess-1", "  ", "whoami", now=1010)


def test_demo_and_evaluation_gate_pass():
    demo = run_demo()
    assert demo["chain_valid"] is True and demo["secret_redacted"] is True
    assert all(ok for _, ok in run_evaluation())

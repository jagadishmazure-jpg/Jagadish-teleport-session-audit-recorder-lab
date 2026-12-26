"""Session audit recorder simulation. By Aventure Cloud.

Fictional, offline, stdlib only. Entries form a hash chain so edits,
deletions, and reordering are detectable. Not a real session recorder.
"""
import hashlib
import json
import re
from dataclasses import dataclass

GENESIS_HASH = "0" * 64
_SECRET_RE = re.compile(r"\b(password|passwd|token|secret|api_key)=\S+", re.IGNORECASE)


def redact(text: str) -> str:
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", str(text))


@dataclass(frozen=True)
class Entry:
    seq: int
    session_id: str
    actor: str
    event_type: str
    detail: str
    at: int
    prev_hash: str
    entry_hash: str


def _hash_entry(seq, session_id, actor, event_type, detail, at, prev_hash) -> str:
    canonical = json.dumps(
        {"seq": seq, "session_id": session_id, "actor": actor,
         "event_type": event_type, "detail": detail, "at": at,
         "prev_hash": prev_hash},
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SessionRecorder:
    def __init__(self):
        self._entries = []
        self._open = {}

    def start_session(self, session_id, actor, now) -> Entry:
        if not session_id or not str(session_id).strip():
            raise ValueError("session_id is required")
        if not actor or not str(actor).strip():
            raise ValueError("actor is required")
        if session_id in self._open:
            raise ValueError("session already open")
        self._open[session_id] = str(actor).strip()
        return self._append(session_id, actor, "session_started",
                            f"session opened by {actor}", now)

    def record(self, session_id, event_type, detail, now) -> Entry:
        if session_id not in self._open:
            raise PermissionError("no open session to record to")
        if not event_type or not str(event_type).strip():
            raise ValueError("event_type is required")
        actor = self._open[session_id]
        return self._append(session_id, actor, str(event_type).strip(),
                            redact(detail or ""), now)

    def close_session(self, session_id, now) -> Entry:
        if session_id not in self._open:
            raise PermissionError("no open session to close")
        actor = self._open.pop(session_id)
        return self._append(session_id, actor, "session_closed",
                            "session closed", now)

    def _append(self, session_id, actor, event_type, detail, now) -> Entry:
        seq = len(self._entries) + 1
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        entry_hash = _hash_entry(seq, session_id, actor, event_type,
                                 detail, now, prev_hash)
        entry = Entry(seq, session_id, actor, event_type, detail, now,
                      prev_hash, entry_hash)
        self._entries.append(entry)
        return entry

    @property
    def entries(self) -> list:
        return list(self._entries)

    def verify(self, entries=None) -> tuple:
        chain = self._entries if entries is None else list(entries)
        prev_hash = GENESIS_HASH
        for index, entry in enumerate(chain, start=1):
            if entry.seq != index:
                return (False, f"sequence_gap_at_{index}")
            if entry.prev_hash != prev_hash:
                return (False, f"broken_link_at_{index}")
            expected = _hash_entry(entry.seq, entry.session_id, entry.actor,
                                   entry.event_type, entry.detail, entry.at,
                                   entry.prev_hash)
            if expected != entry.entry_hash:
                return (False, f"tampered_entry_at_{index}")
            prev_hash = entry.entry_hash
        return (True, "chain_valid" if chain else "chain_empty")

    def export_transcript(self) -> list:
        return [f"{e.seq}. [{e.session_id}] {e.actor} {e.event_type}: {e.detail}"
                for e in self._entries]


def _sample():
    rec = SessionRecorder()
    rec.start_session("sess-1", "priya", now=1000)
    rec.record("sess-1", "command", "ls /srv/app", now=1010)
    rec.record("sess-1", "command", "deploy --token=abc123secret", now=1020)
    rec.close_session("sess-1", now=1030)
    return rec


def run_demo() -> dict:
    rec = _sample()
    ok, reason = rec.verify()
    return {
        "entries_recorded": len(rec.entries),
        "chain_valid": ok,
        "verify_reason": reason,
        "secret_redacted": all("abc123secret" not in e.detail for e in rec.entries),
        "transcript_lines": len(rec.export_transcript()),
    }


def run_evaluation() -> list:
    from dataclasses import replace

    rec = _sample()
    entries = rec.entries
    tampered = list(entries)
    tampered[1] = replace(entries[1], detail="rm -rf /srv/app")
    deleted = [e for i, e in enumerate(entries) if i != 1]
    checks = [
        ("untouched chain verifies", rec.verify()[0]),
        ("tampered entry detected", not rec.verify(tampered)[0]),
        ("deleted middle entry detected", not rec.verify(deleted)[0]),
        ("secret redacted on write",
         all("abc123secret" not in e.detail for e in entries)),
    ]
    try:
        rec.record("sess-1", "command", "whoami", now=2000)
        checks.append(("closed session refuses recording", False))
    except PermissionError:
        checks.append(("closed session refuses recording", True))
    try:
        rec.record("no-such-session", "command", "whoami", now=2000)
        checks.append(("absent session refuses recording", False))
    except PermissionError:
        checks.append(("absent session refuses recording", True))
    return checks

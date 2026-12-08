"""On-disk state: tool pins, approvals, sessions and the redacted event log."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path


def tool_hash(name: str, description: str | None, schema: dict | None) -> str:
    blob = json.dumps({"n": name, "d": description or "", "s": schema or {}}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def _write_json(path: Path, data) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)  # atomic on Windows and POSIX


class PinStore:
    """Remembers the approved definition of every tool (trust on first use, with holds).

    Status values: approved, held_changed (definition changed since approval: possible rug pull),
    held_suspicious (description looks like tool poisoning; needs an admin before first use).
    """

    def __init__(self, path: Path):
        self.path = path
        self.pins: dict[str, dict] = _read_json(path, {})

    def check(self, key: str, h: str, suspicious: bool, hold_suspicious: bool,
              hold_changed: bool, sensitive: bool = False, hold_new_sensitive: bool = False) -> str:
        # Re-read from disk: an admin may have approved a held tool from the command line
        # while the guard is running (bug fixed 19 Nov: approvals were ignored until restart).
        self.pins = _read_json(self.path, self.pins)
        pin = self.pins.get(key)
        if pin is None:
            if suspicious and hold_suspicious:
                status = "held_suspicious"
            elif sensitive and hold_new_sensitive:
                status = "held_new"   # v0.11: no automatic trust for new tools that send or delete
            else:
                status = "approved"
            self.pins[key] = {"hash": h, "status": status, "first_seen": time.time()}
            _write_json(self.path, self.pins)
            return status
        if pin["status"] in ("held_new", "held_suspicious") and pin["hash"] != h:
            pin["hash"] = h   # changed before anyone approved it: the admin approves the latest version
            _write_json(self.path, self.pins)
            return pin["status"]
        if pin["hash"] != h and hold_changed and pin["status"] == "approved":
            pin.update(status="held_changed", new_hash=h, changed_at=time.time())
            _write_json(self.path, self.pins)
        elif pin["status"] == "held_changed" and pin["hash"] == h:
            # The server went back to the exact definition that was approved: safe to use
            # again (bug fixed 19 Nov: reverted tools stayed blocked forever).
            pin["status"] = "approved"
            pin.pop("new_hash", None)
            _write_json(self.path, self.pins)
        elif pin["status"] == "held_changed" and pin.get("new_hash") != h:
            pin["new_hash"] = h  # changed again: the admin reviews the latest version
            _write_json(self.path, self.pins)
        return pin["status"]

    def approve(self, key: str) -> None:
        self.pins = _read_json(self.path, self.pins)
        pin = self.pins[key]
        pin["hash"] = pin.pop("new_hash", pin["hash"])
        pin["status"] = "approved"
        _write_json(self.path, self.pins)


class ApprovalStore:
    """Block-then-retry approvals. The guard writes a pending request; an admin approves or
    denies it (command line now, Telegram or a web page later); the identical retry then passes."""

    def __init__(self, path: Path, ttl_minutes: float):
        self.path = path
        self.ttl = ttl_minutes * 60

    @staticmethod
    def action_id(tool_key: str, args: dict, session: str, revision: str) -> str:
        blob = json.dumps([tool_key, args, session, revision], sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode()).hexdigest()

    @contextmanager
    def _locked(self):
        """Serialize read/modify/write across the gateway, dashboard and CLI."""
        with self.path.with_suffix(".lock").open("a+b") as lock:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                yield

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def status(self, rid: str) -> str | None:
        return self.record_status(self._load().get(rid))

    def record_status(self, rec: dict | None) -> str | None:
        if not rec:
            return None
        if rec["status"] in ("pending", "approved", "denied"):
            ttl = rec.get("ttl", rec.get("ttl_s", self.ttl))
            if time.time() > rec.get("expires_at", rec.get("decided_at", rec["created_at"]) + ttl):
                return "expired"
        return rec["status"]

    def gate(self, action: str, tool: str, rule: str | None, preview: str,
             session: str) -> tuple[str, str | None]:
        """Return a hold or atomically claim one matching approval before dispatch."""
        with self._locked():
            data = self._load()
            found = next(((k, v) for k, v in reversed(list(data.items())) if v.get("action") == action), None)
            if found:
                rid, rec = found
                status = self.record_status(rec)
                if status in ("executing", "completed", "server_error", "uncertain", "denied"):
                    return status, rid
                if status in ("approved", "pending"):
                    if rule is None or rec["rule"] == rule:
                        if status == "approved":
                            rec.update(status="executing", started_at=time.time())
                            _write_json(self.path, data)
                            return "claimed", rid
                        return "pending", rid
                    rec["status"] = "superseded"
                if rule is None:
                    return "expired", rid
            elif rule is None:
                return "allow", None
            rid = secrets.token_hex(12)
            now = time.time()
            data[rid] = {"action": action, "status": "pending", "tool": tool, "rule": rule,
                         "session": session, "details": json.loads(preview),
                         "created_at": now, "expires_at": now + self.ttl, "ttl": self.ttl}
            _write_json(self.path, data)
            return "pending", rid

    def finish(self, rid: str, outcome: str) -> None:
        with self._locked():
            data = self._load()
            if data[rid]["status"] == "executing":
                data[rid].update(status=outcome, finished_at=time.time())
                _write_json(self.path, data)

    def request(self, rid: str, tool_key: str, rule: str, preview: str,
                session: str | None = None) -> None:
        with self._locked():
            data = self._load()
            if rid not in data or self.record_status(data[rid]) == "expired":
                data[rid] = {"status": "pending", "tool": tool_key, "rule": rule, "session": session,
                             "preview": preview, "created_at": time.time(), "ttl": self.ttl}
                _write_json(self.path, data)

    def decide(self, rid: str, approve: bool) -> bool:
        with self._locked():
            data = self._load()
            if self.record_status(data.get(rid)) != "pending":
                return False
            now = time.time()
            data[rid].update(status="approved" if approve else "denied", decided_at=now)
            ttl = data[rid].get("ttl", data[rid].get("ttl_s", self.ttl))
            data[rid]["expires_at"] = now + ttl
            _write_json(self.path, data)
            return True

    def pending(self) -> dict:
        return {k: v for k, v in self._load().items() if self.status(k) == "pending"}


@dataclass
class Session:
    """What the agent has seen recently. MCP gives the proxy no chat id, so a session is one
    proxy run plus an inactivity window (see the plan's audit)."""
    sid: str
    last_ts: float
    saw_untrusted: bool = False
    saw_private: bool = False
    injection_seen: bool = False  # an untrusted result looked like it was giving the agent orders
    injection_confirmed: bool = False  # ...by a strong rule pattern or the AI reviewer (v0.10.2)
    private_segments: set[str] = field(default_factory=set)
    private_text: str = ""  # raw private results, for the AI reviewer (judge.focus picks lines)
    # Text already sent out per "tool:field", to catch secrets split across several calls.
    outbound_by_field: dict[str, str] = field(default_factory=dict)
    issued_references: dict[str, set[str]] = field(default_factory=dict)
    # v0.10.2: per secret (letters and digits only), which character positions actually left
    # ("sent") and which were only attempted by a call that was held or blocked ("attempted").
    disclosure: dict[str, dict[str, set[int]]] = field(default_factory=dict)
    # v0.11 integrity labels (after FIDES / CaMeL): destinations (email addresses, URL hosts)
    # seen in untrusted results, and those seen in the user's own data. A send or delete whose
    # destination only ever appeared in untrusted content is held.
    untrusted_destinations: set[str] = field(default_factory=set)
    trusted_destinations: set[str] = field(default_factory=set)


class SessionTracker:
    def __init__(self, idle_minutes: float):
        self.idle = idle_minutes * 60
        self.run_id = secrets.token_hex(12)
        self.count = 0
        self.current: Session | None = None

    def get(self, now: float | None = None) -> Session:
        now = now or time.time()
        if self.current is None or now - self.current.last_ts > self.idle:
            self.count += 1
            self.current = Session(sid=f"{self.run_id}-{self.count}", last_ts=now)
        self.current.last_ts = now
        return self.current


def private_segments(text: str, min_len: int) -> set[str]:
    """Pieces of private output worth tracking: whole lines and long tokens (keys, ids)."""
    import re
    segs = set()
    for line in text.splitlines():
        line = line.strip()
        if len(line) >= min_len:
            segs.add(line)
        # Split on whitespace and on KEY=value / key: value separators, so that sending only
        # the value of "FAKE_API_KEY=sk-..." is still caught.
        for tok in re.split(r"[\s=:,;\"'`]+", line):
            if len(tok) >= min_len:
                segs.add(tok)
    return segs


class EventLog:
    """JSON Lines audit log. Known private content is redacted before anything is written."""

    def __init__(self, path: Path):
        self.path = path

    CONTROL_FIELDS = frozenset({"event", "phase", "decision", "rule", "mode", "status", "session",
        "session_prefix", "chat_id", "turn_id", "call_id", "request_id", "tool", "server", "model",
        "check", "threat_ids", "catalogue", "ts", "seq"})

    @staticmethod
    def redacted_json(value, redact: set[str]) -> str:
        segments = sorted((s for s in redact if s), key=len, reverse=True)
        def text(raw):
            for segment in segments:
                raw = raw.replace(segment, "[REDACTED]")
            return raw
        def mask(item):
            if isinstance(item, dict):
                return {text(str(k)): mask(v) for k, v in item.items()}
            if isinstance(item, (list, tuple)):
                return [mask(v) for v in item]
            if isinstance(item, str):
                return text(item)
            if item is None or isinstance(item, bool):
                return item
            if isinstance(item, (int, float)):
                original = str(item)
                hidden = text(original)
                return hidden if hidden != original else item
            return text(str(item))
        return json.dumps(mask(value), default=str)

    @classmethod
    def redacted_event(cls, event: dict, redact: set[str]) -> dict:
        # Root protocol metadata is produced by the gateway, never by an MCP
        # result. Keep it usable even if a private document contains its words.
        # Nested args/details remain fully redacted, including identically named keys.
        return {key: value if key in cls.CONTROL_FIELDS else
                json.loads(cls.redacted_json(value, redact)) for key, value in event.items()}

    def write(self, event: dict, redact: set[str] = frozenset()) -> None:
        event = {"ts": round(time.time(), 3), **event}
        line = json.dumps(self.redacted_event(event, redact), default=str)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

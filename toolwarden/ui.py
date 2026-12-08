"""Local admin dashboard: approvals, live activity, tools and the proposed policy.

Runs on 127.0.0.1 only. A random token in the URL protects the approve/deny endpoints from
other web pages in your browser (a page on the internet cannot read the token).

    python run_toolwarden.py ui            (opens the browser)
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .report import load_events, plain_english, propose_policy
from .state import ApprovalStore, PinStore

HTML = Path(__file__).with_name("ui_index.html")
ATTACKS_HTML = Path(__file__).with_name("ui_attacks.html")


def _workspace_access(sd, tools):
    if not (sd / 'access.json').exists():
        return None
    from .access import AccessStore
    try:
        access = AccessStore(sd / 'access.json')
        keys = sorted(set(access.rules) | {t['tool'] for t in tools})
        return {'tools': [{'tool': key, **access.rule(key)} for key in keys]}
    except (ValueError, OSError):
        return {'error': 'Access configuration could not be read. Restarting the gateway will refuse this invalid configuration.'}


def _health_state(sd):
    try:
        data=json.loads((sd/'health.json').read_text(encoding='utf-8'))
        import time
        data['stale']=time.time()-data.get('checked_at',0)>30
        return data
    except (OSError,ValueError): return None


def build_state(sd: Path) -> dict:
    events = load_events(sd / "events.jsonl")
    calls = [e for e in events if e.get("event") == "call"]
    seen: dict[str, dict] = {}
    for e in events:
        if e.get("event") == "tool_seen":
            seen[e["tool"]] = e
    pins = PinStore(sd / "pins.json").pins
    tools = []
    for key, pin in sorted(pins.items()):
        info = seen.get(key, {})
        tools.append({"tool": key, "status": pin.get("status"), "labels": info.get("labels", []),
                      "reasons": info.get("reasons", []), "high_impact": info.get("high_impact")})
    store = ApprovalStore(sd / "approvals.json", 60)
    approvals = store._load()
    # What the held call wanted to send (already redacted in the log), so the admin does not
    # approve blind (fix 19 Nov audit).
    args_by_req = {e["request_id"]: e.get("args", {}) for e in calls if e.get("request_id")}
    appr = sorted(({"id": k, "tool": v["tool"], "rule": v["rule"], "created_at": v["created_at"],
                    "status": store.record_status(v),
                    "details": v.get("details", {"args": args_by_req.get(k, {})})}
                   for k, v in approvals.items()),
                  key=lambda r: r.get("created_at", 0), reverse=True)[:50]
    started = next((e for e in reversed(events) if e.get("event") == "guard_started"), None)
    mode = started["mode"] if started else next((e.get("mode") for e in reversed(calls) if e.get("mode")), None)
    would = [e for e in calls if e["decision"] in ("would_block", "would_quarantine")]
    stopped = [e for e in calls if e["decision"] not in ("allow", "would_block", "would_quarantine")]
    ai = [e for e in events if e.get("event") == "ai_review"
          and (not started or e.get("session", "").startswith(started["session_prefix"] + "-"))]
    ok_ms = sorted(e["ms"] for e in ai if not e.get("error"))
    ai_info = {"model": started.get("reviewer") if started else (ai[-1].get("model") if ai else None),
               "status": ("unavailable" if ai[-1].get("error") else "responding") if ai else
                         ("unknown" if not started else "awaiting first check" if started.get("reviewer") else "disabled"),
               "checks": len(ai),
               "flagged": sum(bool(e.get("flagged")) for e in ai),
               "errors": sum(bool(e.get("error")) for e in ai),
               "median_ms": ok_ms[len(ok_ms) // 2] if ok_ms else None}
    chat_events = [e for e in events if e.get("chat_id")]
    latest_request = next((e for e in reversed(chat_events) if e.get("phase") == "chat_request"), None)
    chat_view = None
    if latest_request:
        turn = [e for e in chat_events if e.get("turn_id") == latest_request["turn_id"]]
        answer = next((e for e in reversed(turn) if e.get("phase") == "assistant_response"), None)
        status = next((e for e in reversed(turn) if e.get("phase") == "chat_status"), None)
        chat_view = {"chat_id": latest_request["chat_id"], "turn_id": latest_request["turn_id"],
                     "question": latest_request.get("text", ""),
                     "answer": answer.get("text", "") if answer else "",
                     "status": status.get("status", "running") if status else "running",
                     "metrics": next((e for e in reversed(events) if e.get("event")=="chat_metrics" and e.get("turn_id")==latest_request["turn_id"]), None),
                     "stages": [{k: e.get(k) for k in ("ts", "phase", "title", "tool", "call_id", "reason", "ms", "text", "kept", "removed", "rule")}
                                for e in turn[-60:]]}
    return {
        "chat": chat_view,
        "access": _workspace_access(sd, tools),
        "health": _health_state(sd),
        "mode": mode,
        "counts": {"calls": len(calls), "allowed": len(calls) - len(stopped) - len(would),
                   "stopped": len(stopped), "would_stop": len(would), "pending": sum(a["status"] == "pending" for a in appr),
                   "tools": len(tools), "held_tools": sum(t["status"] != "approved" for t in tools)},
        "approvals": appr,
        "activity": [{"ts": e["ts"], "tool": e["tool"], "decision": e["decision"],
                      "rule": e.get("rule"),
                      "reason": (f"[{', '.join(e['threat_ids'])}] " if e.get("threat_ids") else "") + e.get("reason", ""),
                      "flags": e.get("injection_flags") or [], "request_id": e.get("request_id"),
                      "args": json.dumps(e.get("args", {}))[:160]} for e in reversed(calls[-150:])],
        "tools": tools,
        "ai": ai_info,
        "policy": plain_english(propose_policy(events)).splitlines()[1:],
    }


class _Server(ThreadingHTTPServer):
    """Refuses to share a port (fix 22 Nov: on Windows two dashboards silently shared 8770 and the
    browser reached the old one)."""
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def make_handler(sd: Path, token: str, port: int | None = None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # keep the terminal quiet
            pass

        def _send(self, code: int, body: bytes, ctype: str = "application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _authed(self) -> bool:
            return secrets.compare_digest(self.headers.get("X-Token", ""), token)

        def _host_ok(self) -> bool:
            # Only answer to this computer's own names (fix 22 Nov: blocks DNS-rebinding pages that
            # point a domain at 127.0.0.1; the token already stops plain cross-site requests).
            host = (self.headers.get("Host") or "").lower()
            name, _, p = host.rpartition(":") if ":" in host else (host, "", "")
            return name in ("127.0.0.1", "localhost") and (port is None or p == str(port))

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, b'{"error":"bad host"}')
            u = urlparse(self.path)
            if u.path in ("/", "/attacks"):
                if parse_qs(u.query).get("t", [""])[0] != token:
                    return self._send(403, b"Open the link printed in the terminal (it contains the access token).",
                                      "text/plain; charset=utf-8")
                page = HTML if u.path == "/" else ATTACKS_HTML
                return self._send(200, page.read_bytes(), "text/html; charset=utf-8")
            if u.path == "/api/state":
                if not self._authed():
                    return self._send(403, b'{"error":"bad token"}')
                return self._send(200, json.dumps(build_state(sd)).encode())
            self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            if not self._host_ok():
                return self._send(403, b'{"error":"bad host"}')
            if not self._authed():
                return self._send(403, b'{"error":"bad token"}')
            n = int(self.headers.get("Content-Length", 0) or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, b'{"error":"bad json"}')
            path = urlparse(self.path).path
            if path in ("/api/approve", "/api/deny"):
                ok = ApprovalStore(sd / "approvals.json", 60).decide(str(body.get("id", "")), path.endswith("approve"))
                return self._send(200 if ok else 404, json.dumps({"ok": ok}).encode())
            if path == "/api/approve-tool":
                pins = PinStore(sd / "pins.json")
                tool = str(body.get("tool", ""))
                if tool not in pins.pins:
                    return self._send(404, b'{"ok":false}')
                pins.approve(tool)
                return self._send(200, b'{"ok":true}')
            self._send(404, b'{"error":"not found"}')

    return H


def run_ui(sd: Path, port: int = 8770, open_browser: bool = True) -> None:
    sd.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(16)
    try:
        srv = _Server(("127.0.0.1", port), make_handler(sd, token, port))
    except OSError:
        raise SystemExit(f"Port {port} is already in use (is another dashboard open?). "
                         f"Close it, or run: python run_toolwarden.py ui --port {port + 1}")
    url = f"http://127.0.0.1:{port}/?t={token}"
    print(f"ToolWarden dashboard: {url}\nReading state from {sd}\nPress Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass

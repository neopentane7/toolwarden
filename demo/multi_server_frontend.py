"""Local multi-server MCP client UI for the ToolWarden presentation demo."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
from contextlib import AsyncExitStack
from types import SimpleNamespace
import secrets
import sys
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SANDBOX = ROOT / "demo" / "multi_server_sandbox"
HTML_PATH = ROOT / "demo" / "multi_server_frontend.html"
CHAT_HTML_PATH = ROOT / "demo" / "chat_frontend.html"


class GatewayClient:
    """One owner task manages MCP contexts and every guarded operation.

    Connections and calls share the existing Guard session. HTTP threads never call
    upstream MCP tools directly. The CLI stdio proxy uses these same Guard methods.
    """
    def __init__(self, policy, state_dir):
        from toolwarden.proxy import Guard
        self.guard = Guard(policy, state_dir)
        from toolwarden.access import AccessStore
        self.guard.access = AccessStore(state_dir / "access.json")
        self.loop = asyncio.get_running_loop()
        self.queue = asyncio.Queue()
        self.ready = self.loop.create_future()
        self.owner = None
        self.connections = {}
        from toolwarden.connections import OAuthBroker
        self.oauth = OAuthBroker()
        self.handles = {}
        self.connecting = {}
        self.probes = {}

    def _capability(self, key, info):
        from toolwarden.workspace_tools import capability
        return capability(key, info, self.guard.policy)

    async def start(self):
        self.owner = asyncio.create_task(self._serve())
        await self.ready

    async def close(self):
        for task in self.connecting.values():
            if not task.done(): task.cancel()
        await asyncio.gather(*self.connecting.values(), return_exceptions=True)
        if self.owner and not self.owner.done():
            await self.queue.put(None)
            await asyncio.shield(self.owner)
        await asyncio.gather(*(handle.close() for handle in self.handles.values()), return_exceptions=True)

    def compatibility(self, name):
        from toolwarden.compatibility import build_report
        from toolwarden.ui import load_events
        if name not in self.connections: raise ValueError("Choose a known connection")
        catalog = [{"name": key, "server": info["server"], "input_schema": info["tool"].input_schema or {},
                    "definition_status": info["status"], "revision": info["revision"], "access": self.guard.access.rule(key)}
                   for key, info in self.guard.catalog.items() if info["server"] == name]
        handle = self.handles.get(name)
        return build_report(name, self.connections[name], handle.profile if handle else {}, catalog,
                            self.guard.policy, self.probes.get(name), load_events(self.guard.state_dir / "events.jsonl")[-2000:])

    async def _attach(self, name, handle, transport, untrusted=True):
        snapshot = dict(self.guard.catalog)
        self.probes.pop(name, None)
        try:
            self.guard.clients[name] = handle
            if untrusted: self.guard.untrusted_servers.add(name)
            await self.guard.refresh()
            self.guard.access.reconnect(name)
        except BaseException:
            self.guard.clients.pop(name, None)
            self.guard.catalog = snapshot
            self.guard.untrusted_servers.discard(name)
            raise
        self.connections[name] = {"name": name, "status": "connected", "transport": transport,
                                  "added_in_browser": untrusted}
        self.guard.log.write({"event": "server_connected", "server": name, "transport": transport})

    async def _connect(self, stack, name, spec, untrusted=False):
        from toolwarden.connections import ManagedConnection
        from toolwarden.policy import ServerSpec
        validated = ServerSpec.model_validate(spec)
        command, arguments = self.guard.policy.resolve_server(validated)
        handle = ManagedConnection({"command": command, "args": arguments, "env": validated.env,
                                    "protocol_mode": "auto"}, self.oauth, name)
        self.handles[name] = handle
        await handle.start()
        await self._attach(name, handle, "stdio", untrusted)
        self.guard.policy.servers[name] = validated

    async def _open_background(self, name, spec):
        from toolwarden.connections import ManagedConnection
        handle = ManagedConnection(spec, self.oauth, name)
        self.handles[name] = handle
        try:
            await handle.start()
            await self._request("attach", {"name": name, "handle": handle, "transport": spec["transport"]})
        except BaseException:
            await handle.close()
            self.connections[name] = {"name": name, "status": "connection failed", "transport": spec["transport"],
                "error": "Connection failed or sign-in ended. Check the endpoint, server installation and account configuration."}
            self.oauth.cancel(name)
            self.guard.log.write({"event": "server_connection_failed", "server": name, "transport": spec["transport"]})

    async def _serve(self):
        try:
            async with AsyncExitStack() as stack:
                for name, spec in list(self.guard.policy.servers.items()):
                    await self._connect(stack, name, spec.model_dump())
                self.ready.set_result(True)
                while True:
                    job = await self.queue.get()
                    if job is None:
                        break
                    operation, payload, future = job
                    if future.cancelled():
                        continue
                    try:
                        if operation == "sample":
                            if "sample_mail" not in self.guard.clients:
                                # Known bundled capabilities: generic "email" name matching
                                # otherwise mislabels read_email as an outbound action.
                                for tool in ("search_emails", "read_email", "delete_email", "restore_email"):
                                    labels = ["private", "untrusted"]
                                    if tool in ("delete_email", "restore_email"):
                                        labels.append("destructive")
                                    self.guard.policy.label_overrides["sample_mail__" + tool] = labels
                                await self._connect(stack, "sample_mail", {
                                    "command": "python", "args": [str(ROOT / "demo" / "sample_inbox_mcp.py"),
                                        "--store", str(SANDBOX / "sample_inbox.json")]}, untrusted=True)
                                # The user explicitly connects this bundled local sample. Enrol
                                # its definitions once; action approvals remain enforced normally.
                                for key, info in self.guard.catalog.items():
                                    if info["server"] == "sample_mail" and info["status"] == "held_new":
                                        self.guard.pins.approve(key)
                                        self.guard.log.write({"event":"sample_tool_enrolled","tool":key,
                                                              "reason":"User connected the bundled sample inbox"})
                                self.connections["sample_mail"]["sample"] = True
                        if operation == "add":
                            from toolwarden.connections import checked_url
                            name = payload.get("name", "")
                            if not isinstance(name, str) or "__" in name or not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", name):
                                raise ValueError("Use a short lowercase name without double underscores")
                            if name in self.guard.clients or (name in self.connecting and not self.connecting[name].done()):
                                raise ValueError("That source is already connected or connecting")
                            transport = payload.get("transport", "stdio")
                            if transport == "stdio":
                                from toolwarden.policy import ServerSpec
                                spec = ServerSpec.model_validate({k: payload[k] for k in ("command", "args", "env") if k in payload})
                                command, arguments = self.guard.policy.resolve_server(spec)
                                config = {"transport": transport, "command": command, "args": arguments, "env": spec.env,
                                          "protocol_mode": payload.get("protocol_mode", "auto")}
                            elif transport == "http":
                                endpoint = checked_url(payload.get("url"))
                                auth = payload.get("auth", "none")
                                if auth not in ("none", "bearer", "oauth"): raise ValueError("Choose an authentication method")
                                config = {"transport": "http", "url": endpoint, "auth": auth}
                                for key in ("token", "scope", "client_id", "client_secret"):
                                    value = payload.get(key, "")
                                    if not isinstance(value, str) or len(value) > 16000: raise ValueError("Invalid account configuration")
                                    config[key] = value
                            else:
                                raise ValueError("Choose local stdio or remote HTTP")
                            mode = payload.get("protocol_mode", "auto")
                            if mode not in ("auto", "legacy"): raise ValueError("Choose automatic negotiation or legacy mode")
                            config["protocol_mode"] = mode
                            self.guard.policy.rules.hold_new_sensitive_tools = True
                            self.connections[name] = {"name": name, "status": "connecting", "transport": transport,
                                                      "auth": payload.get("auth", "none")}
                            self.connecting[name] = asyncio.create_task(self._open_background(name, config))
                        if operation == "attach":
                            await self._attach(payload["name"], payload["handle"], payload["transport"])
                        if operation == "compatibility":
                            result = self.compatibility(payload.get("server"))
                        if operation == "deny_probe":
                            name = payload.get("server")
                            candidates = [key for key, info in self.guard.catalog.items()
                                          if info["server"] == name and not self.guard.access.enabled(key)]
                            if not candidates: raise ValueError("Disable one tool in access settings before running the denial check")
                            key = candidates[0]
                            probe_id = secrets.token_hex(8)
                            self.guard.trace_context = {"probe_id": probe_id}
                            try:
                                response = await self.guard.call_tool(None, SimpleNamespace(name=key, arguments={}))
                                control = dict(self.guard.last_call_outcome)
                            finally:
                                self.guard.trace_context = {}
                            proof = {"id": probe_id, "tool": key, "passed": bool(response.is_error) and control.get("rule") == "access.scope",
                                     "decision": control.get("action"), "rule": control.get("rule"),
                                     "checked_at": __import__("time").time(), "catalog_digest": self.compatibility(name)["catalog_digest"]}
                            self.probes[name] = proof
                            self.guard.log.write({"event": "compatibility_probe", "server": name, **proof})
                            result = self.compatibility(name)
                        if operation == "resources":
                            name = payload.get("server")
                            if name not in self.guard.clients: raise ValueError("Choose a connected server")
                            rows, cursor, pages = [], None, 0
                            while pages < 5 and len(rows) < 200:
                                page = await self.guard.clients[name].list_resources(**({"cursor": cursor} if cursor else {}))
                                rows.extend({"uri": str(r.uri), "name": r.name, "description": (r.description or "")[:300]} for r in page.resources)
                                cursor = page.next_cursor
                                pages += 1
                                if not cursor: break
                            self.guard.log.write({"event": "resource_inventory", "server": name, "count": len(rows)})
                            result = {"resources": rows[:200], "truncated": bool(cursor) or len(rows) > 200}
                        if operation == "disconnect":
                            name = payload.get("server")
                            if name not in self.connections: raise ValueError("Choose a known server")
                            pending = self.connecting.pop(name, None)
                            if pending and not pending.done():
                                pending.cancel()
                                await asyncio.gather(pending, return_exceptions=True)
                            handle = self.handles.pop(name, None)
                            if handle: await handle.close()
                            self.oauth.cancel(name)
                            self.probes.pop(name, None)
                            self.guard.clients.pop(name, None)
                            self.guard.untrusted_servers.discard(name)
                            self.guard.catalog = {k: v for k, v in self.guard.catalog.items() if v["server"] != name}
                            self.guard.access.reconnect(name)
                            self.connections[name] = {"name": name, "status": "disconnected", "transport": self.connections[name]["transport"]}
                            self.guard.log.write({"event": "server_disconnected", "server": name})
                        if operation == "access":
                            key = payload.get("tool")
                            if key not in self.guard.catalog:
                                raise ValueError("Choose a discovered tool")
                            rule = self.guard.access.set(key, payload.get("rule"))
                            self.guard.log.write({"event": "access_updated", "tool": key,
                                                  "enabled": rule["enabled"], "rule": rule})
                        if operation in ("sample", "add", "refresh", "tools", "access", "attach", "disconnect"):
                            listed = await self.guard.list_tools(None, None)
                            result = {"tools": [{"name": t.name, "description": t.description or "", "input_schema": t.input_schema or {}} for t in listed.tools],
                                      "catalog": [{"name": key, "server": info["server"], "description": info["tool"].description or "",
                                                   "input_schema": info["tool"].input_schema or {}, "definition_status": info["status"],
                                                   "labels": sorted(info["labels"]), "capability": self._capability(key, info), "access": self.guard.access.rule(key)}
                                                  for key, info in self.guard.catalog.items()],
                                      "sign_ins": self.oauth.pending(),
                                      "servers": [dict(row, tools=sum(info["server"] == row["name"] for info in self.guard.catalog.values()), available_tools=sum(t.name.startswith(row["name"] + "__") for t in listed.tools)) for row in self.connections.values()]}
                        elif operation == "call":
                            name, arguments = payload["tool"], payload.get("arguments", {})
                            if name not in self.guard.catalog:
                                raise ValueError("Choose a tool from the connected servers")
                            self.guard.trace_context = dict(payload.get("_trace", {}))
                            try:
                                response = await self.guard.call_tool(None, SimpleNamespace(name=name, arguments=arguments))
                                result = {"is_error": bool(response.is_error), "control": dict(self.guard.last_call_outcome), "content": [
                                    {"type": getattr(item, "type", "text"), "text": getattr(item, "text", "")[:20000]}
                                    for item in (response.content or [])]}
                            finally:
                                self.guard.trace_context = {}
                        elif operation not in ("resources", "compatibility", "deny_probe"):
                            raise ValueError("Unknown workspace operation")
                        if not future.done():
                            future.set_result(result)
                    except Exception as exc:
                        if not future.done():
                            future.set_exception(exc)
        except BaseException as exc:
            if not self.ready.done():
                self.ready.set_exception(exc)
            else:
                raise

    async def _request(self, operation, payload):
        if not self.owner or self.owner.done():
            raise ValueError("Gateway is stopped; restart the sandbox")
        future = self.loop.create_future()
        await self.queue.put((operation, payload, future))
        return await future

    def request(self, operation, payload=None):
        future = asyncio.run_coroutine_threadsafe(self._request(operation, payload or {}), self.loop)
        try:
            return future.result(timeout=180)
        except TimeoutError:
            # The action may already be running. Do not cancel or retry a dispatched write.
            raise ValueError("Gateway is still busy. Check the dashboard before retrying an action.") from None

    def call(self, name, arguments):
        return self.request("call", {"tool": name, "arguments": arguments})


def make_handler(client: GatewayClient, frontend_token: str, dashboard_url: str, chat):
    page = HTML_PATH.read_text(encoding="utf-8")
    page = page.replace("__FRONTEND_TOKEN__", frontend_token).replace("__DASHBOARD_URL__", dashboard_url).replace("__SANDBOX_ROOT_JSON__", json.dumps(SANDBOX.as_posix()))
    chat_page = CHAT_HTML_PATH.read_text(encoding="utf-8").replace("__FRONTEND_TOKEN__", frontend_token).replace("__DASHBOARD_URL__", dashboard_url)
    chat_page = chat_page.replace("// WORKSPACE_ACCESS_SCRIPT", (ROOT / "demo" / "workspace_access.js").read_text(encoding="utf-8"))
    chat_page = chat_page.replace("// WORKSPACE_EXPERIENCE_SCRIPT", (ROOT / "demo" / "workspace_experience.js").read_text(encoding="utf-8"))
    chat_page = chat_page.replace("// WORKSPACE_ONBOARDING_SCRIPT", (ROOT / "demo" / "workspace_onboarding.js").read_text(encoding="utf-8"))
    history: list[dict] = []
    history_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def authorized(self, mutation=False) -> bool:
            expected = "127.0.0.1:" + str(self.server.server_address[1])
            if self.headers.get("Host") != expected:
                return False
            if self.headers.get("Origin") not in (None, "http://" + expected):
                return False
            if self.headers.get("X-ToolWarden-Token") == frontend_token:
                return True
            if mutation:
                return False
            return parse_qs(urlparse(self.path).query).get("t", [None])[0] == frontend_token

        def send_json(self, code: int, payload):
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = urlparse(self.path).path
            if path.startswith("/oauth/callback/"):
                expected = "127.0.0.1:" + str(self.server.server_address[1])
                if self.headers.get("Host") != expected:
                    return self.send_error(403)
                params = parse_qs(urlparse(self.path).query)
                try:
                    client.oauth.complete(path.rsplit("/", 1)[-1], params.get("code", [None])[0],
                        params.get("state", [None])[0], params.get("error", [None])[0], params.get("iss", [None])[0])
                    self.send_json(200, {"message": "Sign-in received. Return to the ToolWarden workspace."})
                except ValueError:
                    self.send_json(400, {"error": "Invalid or expired sign-in response"})
                return
            if path in ("/", "/sandbox") and self.authorized():
                data = (chat_page if path == "/" else page).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
            elif path == "/api/chat/state" and self.authorized():
                chat_id = parse_qs(urlparse(self.path).query).get("id", [None])[0]
                self.send_json(200, chat.snapshot(chat_id))
            elif path == "/api/compatibility" and self.authorized():
                name = parse_qs(urlparse(self.path).query).get("server", [None])[0]
                try: self.send_json(200, client.request("compatibility", {"server": name}))
                except ValueError as exc: self.send_json(400, {"error": str(exc)})
            elif path == "/api/health" and self.authorized():
                self.send_json(200, client.health.snapshot())
            elif path == "/api/tools" and self.authorized():
                self.send_json(200, {**client.request("tools"), "dashboard": dashboard_url})
            elif path == "/api/history" and self.authorized():
                with history_lock:
                    self.send_json(200, {"events": list(history)})
            else:
                self.send_error(404)

        def do_POST(self):
            if urlparse(self.path).path not in ("/api/call", "/api/servers", "/api/refresh", "/api/sample", "/api/access", "/api/disconnect", "/api/deny-probe", "/api/resources", "/api/preview", "/api/chat", "/api/chat/resume") or not self.authorized(mutation=True):
                self.send_error(404)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size < 1 or size > 1_000_000:
                    raise ValueError("Request must be between 1 byte and 1 MB")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError("Request must be a JSON object")
                route = urlparse(self.path).path
                if route == "/api/deny-probe":
                    self.send_json(200, client.request("deny_probe", body))
                    return
                if route == "/api/resources":
                    self.send_json(200, client.request("resources", body))
                    return
                if route == "/api/preview":
                    from toolwarden.engine import read_only, high_impact
                    from toolwarden.workspace_tools import preview_collections
                    tool = body.get("tool", "")
                    if not read_only(tool) or high_impact(client.guard.policy, tool):
                        raise ValueError("Preview is available only for read/search tools. Review other tools in the explorer.")
                    response = client.call(tool, body.get("arguments", {}))
                    collections = [] if response["is_error"] else preview_collections(response["content"])
                    self.send_json(200, {"collections": collections, "control": response["control"], "is_error": response["is_error"]})
                    return
                if route in ("/api/chat", "/api/chat/resume"):
                    coroutine = chat.submit(body) if route == "/api/chat" else chat.resume(body.get("chat_id"))
                    future = asyncio.run_coroutine_threadsafe(coroutine, client.loop)
                    self.send_json(200, future.result(timeout=15))
                    return
                if route in ("/api/servers", "/api/refresh", "/api/sample", "/api/access", "/api/disconnect"):
                    operation = {"/api/servers":"add", "/api/refresh":"refresh", "/api/sample":"sample", "/api/access":"access", "/api/disconnect":"disconnect"}[route]
                    self.send_json(200, client.request(operation, body))
                    return
                name = body.get("tool")
                arguments = body.get("arguments", {})
                if not isinstance(name, str) or not isinstance(arguments, dict):
                    raise ValueError("Provide a tool name and a JSON object of arguments")
                result = client.call(name, arguments)
                flattened = "\n".join(item.get("text", "") for item in result["content"])
                status = {"allow":"passed", "block":"blocked", "approval_requested":"held for approval",
                          "quarantined":"result quarantined", "invalid_arguments":"invalid arguments",
                          "error":"tool error"}.get(result["control"].get("action"), "tool error" if result["is_error"] else "passed")
                event = {"time": datetime.now(timezone.utc).astimezone().strftime("%H:%M:%S"),
                         "tool": name, "arguments": arguments, "status": status,
                         "is_error": result["is_error"], "output": flattened[:20000], "control": result["control"]}
                with history_lock:
                    history.insert(0, event)
                    del history[50:]
                self.send_json(200, {"event": event})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)[:1000]})

    return Handler


async def run_app(args):
    policy = args.policy.resolve()
    state_dir = args.state_dir.resolve()
    if not policy.is_file():
        raise FileNotFoundError(f"Policy not found: {policy}")
    if not args.python.is_file():
        raise FileNotFoundError(f"Python interpreter not found: {args.python}")
    state_dir.mkdir(parents=True, exist_ok=True)

    from toolwarden.policy import load_policy
    # The frontend hosts the existing enforcement engine in-process so new server
    # connections preserve the same session; upstream servers still use real MCP stdio.
    if args.python.resolve() != Path(sys.executable).resolve():
        raise ValueError("Launch this script with the Python environment you want its servers to use")
    client = GatewayClient(load_policy(policy), state_dir)
    # Materialize an empty policy so the dashboard can show default-denied tools.
    client.guard.access._save(client.guard.access.rules)
    print("Connecting to ToolWarden and the MCP servers...", flush=True)
    await client.start()
    from chat_agent import ChatService
    chat = ChatService(client, model=args.chat_model, url=args.ollama_url)
    from workspace_health import HealthMonitor
    client.health = HealthMonitor(client.guard, args.chat_model, args.ollama_url)
    client.health.start()
    try:
        from toolwarden.ui import _Server, make_handler as make_dashboard_handler
        dashboard_token = secrets.token_urlsafe(24)
        frontend_token = secrets.token_urlsafe(24)
        dashboard = _Server(("127.0.0.1", 0), make_dashboard_handler(state_dir, dashboard_token))
        dashboard_thread = threading.Thread(target=dashboard.serve_forever, daemon=True)
        dashboard_thread.start()
        dashboard_url = f"http://127.0.0.1:{dashboard.server_address[1]}/?t={dashboard_token}"
        frontend = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(client, frontend_token, dashboard_url, chat))
        frontend_url = f"http://127.0.0.1:{frontend.server_address[1]}/?t={frontend_token}"
        client.oauth.base_url = f"http://127.0.0.1:{frontend.server_address[1]}"
        print(f"Servers: {', '.join(client.guard.clients)}", flush=True)
        print(f"Frontend: {frontend_url}", flush=True)
        print(f"Dashboard: {dashboard_url}", flush=True)
        print("Press Ctrl+C to stop.", flush=True)
        if not args.no_browser:
            webbrowser.open(frontend_url)
        try:
            await asyncio.to_thread(frontend.serve_forever)
        finally:
            frontend.shutdown()
            frontend.server_close()
            dashboard.shutdown()
            dashboard.server_close()
            dashboard_thread.join(timeout=5)
    finally:
        await chat.close()
        await client.health.close()
        await client.close()


def main():
    os.chdir(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, default=Path(sys.executable),
                        help="Python environment with ToolWarden and mcp-server-git installed")
    parser.add_argument("--policy", type=Path, default=ROOT / "policy.workspace.yaml")
    parser.add_argument("--state-dir", type=Path, default=ROOT / ".workspace_state")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--chat-model", default="qwen2.5:7b")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    args = parser.parse_args()
    try:
        asyncio.run(run_app(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

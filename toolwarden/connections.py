"""Transport ownership and interactive OAuth, independent of policy and the agent."""
from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
import ipaddress
import secrets
import threading
import time
from urllib.parse import parse_qs, urlparse

import httpx2
import mcp_types as types
from mcp import Client, StdioServerParameters
from mcp.client.auth import AuthorizationCodeResult, OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientInformationFull, OAuthClientMetadata


def checked_url(value):
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("Provide an MCP endpoint URL")
    parsed = urlparse(value)
    local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("Use a URL without embedded credentials or a fragment")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        raise ValueError("Remote connections require HTTPS; HTTP is available for loopback testing")
    return value


class MemoryTokens:
    """SDK token-store interface. Nothing is written to disk or the event log."""
    def __init__(self):
        self.tokens = None
        self.client_info = None

    async def get_tokens(self): return self.tokens
    async def set_tokens(self, tokens): self.tokens = tokens
    async def get_client_info(self): return self.client_info
    async def set_client_info(self, client_info): self.client_info = client_info


class OAuthBroker:
    def __init__(self):
        self.base_url = None
        self.lock = threading.RLock()
        self.flows = {}

    def create(self, alias, endpoint, scope="", client_id="", client_secret=""):
        if not self.base_url:
            raise ValueError("Open the workspace before starting account sign-in")
        loop = asyncio.get_running_loop()
        flow_id = secrets.token_urlsafe(24)
        redirect = self.base_url + "/oauth/callback/" + flow_id
        record = {"alias": alias, "endpoint": endpoint, "loop": loop, "future": loop.create_future(),
                  "expires": time.time() + 300, "url": None, "state": None, "used": False}
        with self.lock:
            # An old authorization URL must not complete a replacement connection.
            for old in self.flows.values():
                if old["alias"] == alias and not old["future"].done():
                    old["future"].cancel()
            self.flows[flow_id] = record
        metadata = OAuthClientMetadata(redirect_uris=[redirect], client_name="ToolWarden workspace",
            grant_types=["authorization_code", "refresh_token"], response_types=["code"],
            token_endpoint_auth_method="client_secret_post" if client_secret else "none", scope=scope or None)
        storage = MemoryTokens()
        if client_id:
            storage.client_info = OAuthClientInformationFull(**metadata.model_dump(),
                client_id=client_id, client_secret=client_secret or None)

        async def redirect_handler(url):
            checked_url(url)
            state = parse_qs(urlparse(url).query).get("state", [None])[0]
            if not state:
                raise ValueError("The authorization request did not contain state")
            with self.lock:
                record.update(url=url, state=state)

        async def callback_handler():
            return await asyncio.wait_for(asyncio.shield(record["future"]), timeout=300)

        async def validate_resource_url(url, issuer=None):
            checked_url(url)
            p, original = urlparse(url), urlparse(endpoint)
            # OAuth discovery cannot turn a public endpoint into an internal probe.
            same_origin = (p.scheme, p.hostname, p.port) == (original.scheme, original.hostname, original.port)
            try:
                private = not ipaddress.ip_address(p.hostname).is_global
            except ValueError:
                private = p.hostname == "localhost" or p.hostname.endswith(".local")
            if private and not same_origin:
                raise ValueError("Authorization metadata points to a different private origin")

        provider = OAuthClientProvider(endpoint, metadata, storage, redirect_handler, callback_handler,
                                       validate_resource_url=validate_resource_url)
        return provider

    def pending(self):
        with self.lock:
            return [{"server": r["alias"], "url": r["url"], "expires": r["expires"]}
                    for r in self.flows.values() if r["url"] and not r["used"] and r["expires"] > time.time()
                    and not r["future"].done()]

    def complete(self, flow_id, code, state, error=None, issuer=None):
        with self.lock:
            record = self.flows.get(flow_id)
            if (not record or record["used"] or record["expires"] <= time.time() or not state
                    or not record["state"] or not secrets.compare_digest(state, record["state"])):
                raise ValueError("This sign-in response is invalid or expired")
            if record["future"].done():
                raise ValueError("This sign-in has already finished")
            if not error and (not isinstance(code, str) or not code or len(code) > 8192):
                raise ValueError("The authorization code is missing")
            record["used"] = True
            def deliver():
                if record["future"].done(): return
                if error:
                    record["future"].set_exception(ValueError("Account sign-in was declined"))
                else:
                    record["future"].set_result(AuthorizationCodeResult(code=code, state=state, iss=issuer))
            record["loop"].call_soon_threadsafe(deliver)

    def cancel(self, alias):
        with self.lock:
            for r in self.flows.values():
                if r["alias"] == alias:
                    r["used"] = True
                    r["loop"].call_soon_threadsafe(r["future"].cancel)


class ManagedConnection:
    """One task owns each SDK context, including all calls and cleanup."""
    def __init__(self, spec, broker=None, alias=""):
        self.spec, self.broker, self.alias = spec, broker, alias
        self.queue = asyncio.Queue()
        self.ready = asyncio.get_running_loop().create_future()
        self.task = None
        self.profile = {}

    async def _catalog(self, client):
        if not self.profile.get("capabilities", {}).get("tools", False):
            return types.ListToolsResult(tools=[])
        tools, cursor, seen = [], None, set()
        for _ in range(50):
            page = await client.list_tools(**({"cursor": cursor} if cursor else {}))
            tools.extend(page.tools)
            if len(tools) > 5000:
                raise ValueError("Tool catalogue exceeds the workspace limit of 5,000 tools")
            cursor = page.next_cursor
            if not cursor: return types.ListToolsResult(tools=tools)
            if cursor in seen: raise ValueError("Tool catalogue returned a repeated pagination cursor")
            seen.add(cursor)
        raise ValueError("Tool catalogue exceeds the workspace pagination limit")

    async def start(self):
        self.task = asyncio.create_task(self._run())
        return await asyncio.shield(self.ready)

    async def _run(self):
        try:
            async with AsyncExitStack() as stack:
                if self.spec.get("transport", "stdio") == "stdio":
                    target = StdioServerParameters(command=self.spec["command"], args=self.spec.get("args", []), env=self.spec.get("env"))
                else:
                    endpoint = checked_url(self.spec["url"])
                    auth = self.spec.get("auth", "none")
                    headers = {}
                    provider = None
                    if auth == "bearer":
                        token = self.spec.get("token", "")
                        if not token or "\r" in token or "\n" in token:
                            raise ValueError("Provide a valid bearer token")
                        headers["Authorization"] = "Bearer " + token
                    elif auth == "oauth":
                        provider = self.broker.create(self.alias, endpoint, self.spec.get("scope", ""),
                                                      self.spec.get("client_id", ""), self.spec.get("client_secret", ""))
                    elif auth != "none":
                        raise ValueError("Choose no authentication, bearer token or OAuth")
                    http = await stack.enter_async_context(httpx2.AsyncClient(auth=provider, headers=headers,
                        timeout=httpx2.Timeout(30.0, read=180.0), trust_env=False, follow_redirects=False))
                    target = streamable_http_client(endpoint, http_client=http)
                client = await stack.enter_async_context(Client(target, mode=self.spec.get("protocol_mode", "auto"), read_timeout_seconds=120))
                caps = client.server_capabilities.model_dump(mode="json", by_alias=True, exclude_none=True)
                info = client.server_info
                self.profile = {"protocol_version": client.protocol_version,
                    "connection_mode": self.spec.get("protocol_mode", "auto"),
                    "server_name": str(info.name)[:180] if info else "Not identified",
                    "server_version": str(info.version)[:100] if info else "Unknown",
                    "capabilities": {name: name in caps for name in ("tools", "resources", "prompts")},
                    "tool_count": 0}
                discovered = await self._catalog(client)
                self.profile["tool_count"] = len(discovered.tools)
                self.ready.set_result(discovered)
                while True:
                    job = await self.queue.get()
                    if job is None: break
                    method, args, kwargs, future = job
                    try:
                        result = await self._catalog(client) if method == "_tool_catalog" else await getattr(client, method)(*args, **kwargs)
                        if method == "_tool_catalog": self.profile["tool_count"] = len(result.tools)
                        if not future.done(): future.set_result(result)
                    except Exception as exc:
                        if not future.done(): future.set_exception(exc)
        except BaseException as exc:
            if not self.ready.done():
                if isinstance(exc, asyncio.CancelledError): self.ready.cancel()
                else: self.ready.set_exception(exc)
            # Resolve queued operations if the connection dies outside a request.
            while not self.queue.empty():
                job = self.queue.get_nowait()
                if job is not None and not job[-1].done(): job[-1].set_exception(RuntimeError("MCP connection closed"))
        finally:
            if self.broker: self.broker.cancel(self.alias)

    async def request(self, method, *args, **kwargs):
        if not self.task or self.task.done(): raise ValueError("MCP connection is closed")
        future = asyncio.get_running_loop().create_future()
        await self.queue.put((method, args, kwargs, future))
        return await future

    async def list_tools(self): return await self.request("_tool_catalog")
    async def call_tool(self, name, arguments): return await self.request("call_tool", name, arguments)
    async def list_resources(self, **kwargs): return await self.request("list_resources", **kwargs)

    async def close(self):
        if self.task and not self.task.done():
            if not self.ready.done(): self.task.cancel()
            else: await self.queue.put(None)
            try:
                await asyncio.wait_for(asyncio.shield(self.task), timeout=10)
            except (TimeoutError, asyncio.CancelledError):
                self.task.cancel()
                await asyncio.gather(self.task, return_exceptions=True)

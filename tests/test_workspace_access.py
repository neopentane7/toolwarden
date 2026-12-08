"""Access scopes must hold against direct calls, alternate channels and approvals."""
import json
from types import SimpleNamespace

import anyio
import mcp_types as types
import pytest

from toolwarden.access import AccessDenied, AccessStore
from toolwarden.policy import Policy, Rules
from toolwarden.proxy import Guard


def result(data, **kwargs):
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(data))], **kwargs)


def scope(store, **overrides):
    return store.set("source__lookup", {"enabled": True, "arguments": {}, "result": None, **overrides})


def test_default_deny_and_persistence(tmp_path):
    store = AccessStore(tmp_path / "access.json")
    with pytest.raises(AccessDenied):
        store.check("source__lookup", {})
    scope(store, arguments={"record.id": ["allowed"]})
    reloaded = AccessStore(store.path)
    reloaded.check("source__lookup", {"record": {"id": "allowed"}})
    for args in ({}, {"record": {"id": "excluded"}}, {"record": {"id": ["allowed"]}}):
        with pytest.raises(AccessDenied):
            reloaded.check("source__lookup", args)


def test_scalar_types_do_not_alias(tmp_path):
    store = AccessStore(tmp_path / "access.json")
    scope(store, arguments={"id": [1]})
    store.check("source__lookup", {"id": 1})
    for value in (True, "1", 1.0, [1]):
        with pytest.raises(AccessDenied):
            store.check("source__lookup", {"id": value})


def test_reconnecting_alias_revokes_old_grants_but_preserves_scope(tmp_path):
    store = AccessStore(tmp_path / "access.json")
    scope(store, arguments={"id": ["allowed"]})
    store.set("other__lookup", {"enabled": True})
    store.reconnect("source")
    assert not store.enabled("source__lookup")
    assert store.rule("source__lookup")["arguments"] == {"id": ["allowed"]}
    assert store.enabled("other__lookup")


@pytest.mark.parametrize("bad", [
    {"enabled": "true"}, {"enabled": True, "typo": 1},
    {"enabled": True, "arguments": {"id": "a"}},
    {"enabled": True, "arguments": {"$": ["a"]}},
    {"enabled": True, "result": {"collection": "items[*]", "field": "id", "allow": ["a"]}},
    {"enabled": True, "result": {"collection": "items", "field": "id", "allow": [None]}},
    {"enabled": True, "result": {"collection": "items", "field": "id", "allow": [float('nan')]}},
])
def test_malformed_grants_rejected(tmp_path, bad):
    with pytest.raises(ValueError):
        AccessStore(tmp_path / "access.json").set("source__lookup", bad)


def test_collection_scope_drops_excluded_records_and_envelope(tmp_path):
    store = AccessStore(tmp_path / "access.json")
    scope(store, result={"collection": "data.items", "field": "id", "allow": ["allowed"]})
    data = {"data": {"items": [{"id": "allowed", "body": "Public meeting"}, {"id": "excluded", "body": "HIDDEN_BODY"}],
                     "alternate": "HIDDEN_BODY"}, "summary": "HIDDEN_BODY"}
    filtered, counts = store.filter_result("source__lookup", result(data, structured_content={"result": data}))
    assert json.loads(filtered.content[0].text) == {"data": {"items": [{"id": "allowed", "body": "Public meeting"}]}}
    assert counts == {"kept": 1, "removed": 1}
    assert "HIDDEN_BODY" not in str(filtered)
    assert filtered.structured_content is None


@pytest.mark.parametrize("data", [{"items": {}}, {"items": [{"title": "missing id"}]}, {"other": []}, {"items": [{"id": []}]}])
def test_unknown_scoped_shapes_are_withheld(tmp_path, data):
    store = AccessStore(tmp_path / "access.json")
    scope(store, result={"collection": "items", "field": "id", "allow": ["allowed"]})
    with pytest.raises(AccessDenied):
        store.filter_result("source__lookup", result(data))


def test_multiple_or_inconsistent_channels_are_withheld(tmp_path):
    store = AccessStore(tmp_path / "access.json")
    scope(store, result={"collection": "items", "field": "id", "allow": []})
    candidates = [
        result({"items": []}, structured_content={"items": [{"id": "secret"}]}),
        types.CallToolResult(content=[types.TextContent(type="text", text='{"items": []}'), types.TextContent(type="text", text="OTHER_CHANNEL_SECRET")]),
        types.CallToolResult(content=[types.TextContent(type="text", text="NON_JSON_SECRET")]),
    ]
    for candidate in candidates:
        with pytest.raises(AccessDenied):
            store.filter_result("source__lookup", candidate)


def test_sdk_json_string_duplicate_is_scoped_and_removed(tmp_path):
    store = AccessStore(tmp_path / "access.json")
    scope(store, result={"collection": "items", "field": "id", "allow": ["allowed"]})
    data = {"items": [{"id": "allowed"}, {"id": "excluded", "body": "NOT_RELEASED"}]}
    filtered, counts = store.filter_result("source__lookup", result(data, structured_content={"result": json.dumps(data)}))
    assert counts == {"kept": 1, "removed": 1}
    assert "NOT_RELEASED" not in str(filtered) and filtered.structured_content is None


class Upstream:
    def __init__(self):
        self.calls = []

    async def list_tools(self):
        return types.ListToolsResult(tools=[types.Tool(name=name, description=description,
            input_schema={"type": "object", "properties": {"id": {"type": "string"}}}) for name, description in
            (("lookup", "Look up records."), ("delete_record", "Delete a record."))])

    async def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        return result({"items": [{"id": "allowed", "body": "Ordinary update"}, {"id": "excluded", "body": "NEVER_RELEASE_ME"}]})


def test_direct_gateway_calls_cannot_bypass_tool_or_argument_access(tmp_path):
    async def scenario():
        guard = Guard(Policy(servers={}, mode="enforce", rules=Rules(hold_new_sensitive_tools=False)), tmp_path)
        guard.access = AccessStore(tmp_path / "access.json")
        server = Upstream()
        guard.clients["source"] = server
        assert not (await guard.list_tools(None, None)).tools
        denied = await guard.call_tool(None, SimpleNamespace(name="source__lookup", arguments={"id": "allowed"}))
        assert denied.is_error and not server.calls
        scope(guard.access, arguments={"id": ["allowed"]}, result={"collection": "items", "field": "id", "allow": ["allowed"]})
        listed = (await guard.list_tools(None, None)).tools
        assert [t.name for t in listed] == ["source__lookup"]
        assert "allowed" in listed[0].description
        denied = await guard.call_tool(None, SimpleNamespace(name="source__lookup", arguments={"id": "excluded"}))
        assert denied.is_error and not server.calls
        allowed = await guard.call_tool(None, SimpleNamespace(name="source__lookup", arguments={"id": "allowed"}))
        assert not allowed.is_error and len(server.calls) == 1
        assert "NEVER_RELEASE_ME" not in str(allowed)
        assert "NEVER_RELEASE_ME" not in (tmp_path / "events.jsonl").read_text()
    anyio.run(scenario)


def test_action_approval_does_not_override_revoked_access(tmp_path):
    async def scenario():
        guard = Guard(Policy(servers={}, mode="enforce", rules=Rules(hold_new_sensitive_tools=False)), tmp_path)
        guard.access = AccessStore(tmp_path / "access.json")
        server = Upstream()
        guard.clients["source"] = server
        key = "source__delete_record"
        guard.access.set(key, {"enabled": True, "arguments": {"id": ["allowed"]}})
        guard.sessions.get().saw_untrusted = True
        params = SimpleNamespace(name=key, arguments={"id": "allowed"})
        held = await guard.call_tool(None, params)
        assert held.is_error and guard.last_call_outcome["action"] == "approval_requested"
        rid = guard.last_call_outcome["request_id"]
        guard.approvals.decide(rid, True)
        guard.access.set(key, {"enabled": False})
        denied = await guard.call_tool(None, params)
        assert denied.is_error and guard.last_call_outcome["rule"] == "access.scope"
        assert not server.calls
    anyio.run(scenario)


def test_result_scope_is_applied_before_detection_and_model_context(tmp_path):
    async def scenario():
        guard = Guard(Policy(servers={}), tmp_path)
        guard.access = AccessStore(tmp_path / "access.json")
        scope(guard.access, result={"collection": "items", "field": "id", "allow": ["allowed"]})
        guard.clients["source"] = Upstream()
        guard.untrusted_servers.add("source")
        scanned = []
        original = guard.detector.content
        guard.detector.content = lambda text, kind: (scanned.append(text), original(text, kind))[1]
        stages = []
        guard.trace_sink = stages.append
        response = await guard.call_tool(None, SimpleNamespace(name="source__lookup", arguments={}))
        assert not response.is_error
        assert scanned and "NEVER_RELEASE_ME" not in str(scanned)
        assert any(e["phase"] == "result_scoped" and e["removed"] == 1 for e in stages)
        assert "NEVER_RELEASE_ME" not in str(stages)
    anyio.run(scenario)

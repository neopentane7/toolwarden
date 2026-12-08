"""A provider-neutral account of negotiated features and actual enforcement evidence."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import time

from jsonschema import validators


def schema_support(schema):
    try:
        validators.validator_for(schema).check_schema(schema)
    except Exception:
        return "invalid schema"
    def external(obj):
        if isinstance(obj, dict):
            return any(k == "$ref" and isinstance(v, str) and not v.startswith("#") or external(v) for k, v in obj.items())
        if isinstance(obj, list): return any(external(v) for v in obj)
        return False
    return "external schema reference unsupported" if external(schema) else "supported"


def build_report(server, connection, profile, catalog, policy, proof=None, events=()):
    """No credentials, endpoint queries, argument values or retrieved bodies."""
    connected = connection.get("status") == "connected"
    tools = []
    for t in catalog:
        if t["server"] != server: continue
        access = t["access"]
        tools.append({"name": t["name"], "schema": schema_support(t["input_schema"]),
            "definition": t["definition_status"], "revision": t.get("revision", hashlib.sha256(json.dumps(t["input_schema"],sort_keys=True).encode()).hexdigest()), "enabled": access["enabled"],
            "argument_scope_fields": sorted(access["arguments"]),
            "record_scope": {"collection": access["result"]["collection"], "field": access["result"]["field"],
                             "allowed_value_count": len(access["result"]["allow"])} if access["result"] else None})
    capabilities = profile.get("capabilities", {})
    warnings = []
    if connected and not tools:
        warnings.append("Connected for discovery; no callable tools were advertised. Chat retrieval is unavailable for this source.")
    if any(t["schema"] != "supported" for t in tools):
        warnings.append("Some tool schemas cannot be validated. Those calls will be refused by the gateway.")
    unrestricted = [t["name"] for t in tools if t["enabled"] and not t["argument_scope_fields"] and not t["record_scope"]]
    if unrestricted: warnings.append("Some enabled tools have no data restriction. Review every alternate route to the same data.")
    if capabilities.get("prompts"):
        warnings.append("Server prompts are advertised but are not imported into the chatbot.")
    if capabilities.get("resources"):
        warnings.append("Resource metadata browsing is supported. Resource bodies are not read directly by the chatbot; use granted tools.")
    warnings.append("Optional client features such as sampling and elicitation are not enabled by this workspace.")
    warnings.append("Text and structured text are inspected. Images, audio and binary content do not have equivalent detector coverage.")
    enabled = [t for t in tools if t["enabled"] and t["definition"] == "approved" and t["schema"] == "supported"]
    schema_digest = hashlib.sha256(json.dumps([{k:t[k] for k in ("name","schema","definition","revision")} for t in tools],sort_keys=True).encode()).hexdigest()
    if proof and (proof.get("catalog_digest") != schema_digest or
                  not any(t["name"] == proof.get("tool") and not t["enabled"] for t in tools)):
        proof = None
    activity = Counter(e.get("decision") for e in events if e.get("event") == "call" and e.get("tool", "").startswith(server+"__"))
    return {"format_version": 1, "server": server, "checked_at": time.time(),
        "status": "not connected" if not connected else "limited" if not tools or any(t["schema"] != "supported" for t in tools) else "tool interface recognized",
        "transport": connection.get("transport"), "protocol_version": profile.get("protocol_version", "not negotiated"),
        "connection_mode": profile.get("connection_mode"), "server_identity": {"name": profile.get("server_name"), "version": profile.get("server_version")},
        "advertised_capabilities": capabilities, "catalog_digest": schema_digest, "tools": tools,
        "counts": {"discovered": len(tools), "ready": len(enabled), "workspace_blocked": sum(not t["enabled"] for t in tools),
                   "definition_held": sum(t["definition"] != "approved" for t in tools), "unrestricted_enabled": len(unrestricted)},
        "protection": {"mode": policy.mode, "access_checks": True, "schema_checks": True,
            "high_impact_approval": policy.rules.hold_high_impact_after_untrusted,
            "response_quarantine": policy.rules.quarantine_injected_results,
            "content_detector": policy.detectors.content, "reviewer_configured": policy.ai_reviewer.enabled},
        "denial_probe": proof, "activity": dict(activity), "warnings": warnings,
        "procedure": [{"step":"Connect", "status":"done" if connected else "pending"},
                      {"step":"Discover", "status":"done" if connected else "pending"},
                      {"step":"Grant access", "status":"done" if enabled else "pending"},
                      {"step":"Verify denial", "status":"done" if proof and proof.get("passed") else "pending"},
                      {"step":"Chat", "status":"ready" if enabled else "pending"},
                      {"step":"Audit", "status":"available"}]}

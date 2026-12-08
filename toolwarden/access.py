"""Explicit workspace grants, independent of detection and action approval.

No provider names or tool-name heuristics: scopes refer to actual JSON fields.
Enforcement is opt-in for existing CLI users; the chat workspace always enables it.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import mcp_types as types


class AccessDenied(ValueError):
    pass


def _parts(path):
    if not isinstance(path, str) or not re.fullmatch(r"\$|[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*)*", path):
        raise ValueError("Use a dotted JSON field path, or $ for the entire result")
    return [] if path == "$" else path.split(".")


def _get(obj, path):
    for part in _parts(path):
        if not isinstance(obj, dict) or part not in obj:
            raise AccessDenied("A required access-scope field was missing; nothing was released")
        obj = obj[part]
    return obj


def _same(a, b):
    # True must never match the numeric identifier 1.
    return type(a) is type(b) and a == b


def _values(values):
    if not isinstance(values, list) or len(values) > 1000 or not all(
        isinstance(v, (str, int, float, bool)) and not isinstance(v, (dict, list)) for v in values
    ):
        raise ValueError("Allowed values must be a JSON array of at most 1,000 scalar values")
    if any(isinstance(v, float) and (v != v or abs(v) == float('inf')) for v in values):
        raise ValueError("Allowed numbers must be finite")
    return values


class AccessStore:
    def __init__(self, path: Path):
        self.path = path
        self.rules = {}
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("version") != 1 or not isinstance(data.get("tools"), dict):
                raise ValueError("Invalid access policy; fix the file before starting")
            self.rules = {key: self.validate(rule) for key, rule in data["tools"].items()}

    @staticmethod
    def validate(rule):
        if not isinstance(rule, dict) or set(rule) - {"enabled", "arguments", "result"}:
            raise ValueError("Unknown access-rule fields")
        if type(rule.get("enabled")) is not bool:
            raise ValueError("Choose whether the tool is enabled")
        arguments = rule.get("arguments", {})
        if not isinstance(arguments, dict) or len(arguments) > 50:
            raise ValueError("Argument restrictions must be an object with at most 50 fields")
        for path, values in arguments.items():
            if path == "$":
                raise ValueError("Argument restrictions need a named field")
            _parts(path)
            _values(values)
        result = rule.get("result")
        if result is not None:
            if not isinstance(result, dict) or set(result) != {"collection", "field", "allow"}:
                raise ValueError("A result scope needs collection, field and allow")
            _parts(result["collection"])
            _parts(result["field"])
            _values(result["allow"])
        return copy.deepcopy({"enabled": rule["enabled"], "arguments": arguments, "result": result})

    def rule(self, key):
        return copy.deepcopy(self.rules.get(key, {"enabled": False, "arguments": {}, "result": None}))

    def enabled(self, key):
        return self.rule(key)["enabled"]

    def set(self, key, rule):
        rule = self.validate(rule)
        updated = {**self.rules, key: rule}
        self._save(updated)
        return self.rule(key)

    def _save(self, updated):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps({"version": 1, "tools": updated}, indent=2, allow_nan=False), encoding="utf-8")
        temp.replace(self.path)
        self.rules = updated

    def reconnect(self, server):
        """An alias is not an identity. Reconnects require fresh tool grants."""
        updated = copy.deepcopy(self.rules)
        for key, rule in updated.items():
            if key.startswith(server + "__"):
                rule["enabled"] = False
        self._save(updated)

    def check(self, key, arguments):
        rule = self.rule(key)
        if not rule["enabled"]:
            raise AccessDenied("You have not allowed this tool in workspace access settings")
        for field, values in rule["arguments"].items():
            value = _get(arguments, field)
            if not any(_same(value, allowed) for allowed in values):
                raise AccessDenied(f"The request is outside the allowed values for {field}")

    def description(self, key):
        rule = self.rule(key)
        return " Workspace access constraints (enforced by gateway): " + json.dumps(
            {"arguments": rule["arguments"], "result": rule["result"]}, ensure_ascii=False) + (
                " Result restrictions are applied automatically to returned records. They are not input filters; "
                "do not copy result allow-list values into unrelated input arguments." if rule["result"] else "")

    def filter_result(self, key, result):
        scope = self.rule(key)["result"]
        if scope is None:
            return result, None
        # Normalize only a single JSON representation. Reject unknown/media channels,
        # inconsistent structured duplicates, or error prose rather than release them.
        content = result.content or []
        if len(content) != 1 or getattr(content[0], "type", None) != "text":
            raise AccessDenied("The scoped result was not one JSON document; nothing was released")
        try:
            original = json.loads(content[0].text)
        except (ValueError, TypeError):
            raise AccessDenied("The scoped result was not JSON; nothing was released") from None
        structured = getattr(result, "structured_content", None)
        if structured is not None and structured != original and structured != {"result": original}:
            # SDK tool functions returning a JSON string have a structured string
            # duplicate. Decode that exact one-field wrapper; never merge channels.
            duplicate = None
            if isinstance(structured, dict) and set(structured) == {"result"} and isinstance(structured["result"], str):
                try: duplicate = json.loads(structured["result"])
                except (ValueError, TypeError): pass
            if duplicate != original:
                raise AccessDenied("The server returned inconsistent result channels; nothing was released")
        collection = _get(original, scope["collection"])
        if not isinstance(collection, list):
            raise AccessDenied("The configured collection was not a list; nothing was released")
        kept = []
        for record in collection:
            value = _get(record, scope["field"])
            if isinstance(value, (dict, list)) or value is None:
                raise AccessDenied("A scoped record had an invalid field; nothing was released")
            if any(_same(value, allowed) for allowed in scope["allow"]):
                kept.append(record)
        # Rebuild only the configured collection, dropping ALL sibling fields,
        # metadata and alternate encodings which could contain forbidden records.
        output = kept
        for part in reversed(_parts(scope["collection"])):
            output = {part: output}
        filtered = types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(output, ensure_ascii=False))],
                                        is_error=bool(result.is_error))
        return filtered, {"kept": len(kept), "removed": len(collection) - len(kept)}

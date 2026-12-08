"""Provider-neutral presentation and metadata projections for guided grants."""
import json

from .engine import high_impact, read_only
from .labels import name_tokens


def capability(key, info, policy):
    labels = set(info["labels"])
    tokens = set(name_tokens(key.split("__", 1)[-1]))
    if tokens & {"delete", "remove", "drop", "destroy", "wipe", "purge"}:
        return "Delete"
    if high_impact(policy, key) or "destructive" in labels:
        return "High impact"
    if read_only(key):
        return "Read / search"
    if "outbound" in labels:
        return "Send / share"
    return "Modify / other"


def preview_collections(contents):
    """Already-gated results only. Expose scalar identifiers and titles, not bodies."""
    found = []
    def visit(obj, path, depth=0):
        if depth > 6 or len(found) >= 12: return
        if isinstance(obj, list) and obj and all(isinstance(r, dict) for r in obj):
            fields = [k for k in ("id", "name", "uri", "path", "project_id", "folder", "entityType", "type")
                      if all(isinstance(r.get(k), (str, int, float, bool)) for r in obj)]
            if fields:
                rows = []
                for r in obj[:200]:
                    values = {k: r[k] for k in fields}
                    title = next((r[k] for k in ("title", "subject", "name", "id", "uri", "path") if isinstance(r.get(k), str)), "Record")
                    rows.append({"title": title[:180], "values": values})
                found.append({"collection": path or "$", "fields": fields, "rows": rows,
                              "shown": len(rows), "total_returned": len(obj)})
        elif isinstance(obj, dict):
            for key, value in obj.items():
                # Dotted field paths have an intentionally bounded grammar.
                import re
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", key):
                    visit(value, path + "." + key if path else key, depth + 1)
    documents = []
    for c in contents:
        if c.get("type", "text") == "text":
            try: documents.append(json.loads(c.get("text", "")))
            except (ValueError, TypeError): pass
    if len(documents) == 1: visit(documents[0], "")
    return found


def coverage(catalog):
    """No universal row-security claim: every enabled unscoped route is visible."""
    return [{"tool": t["name"], "server": t["server"],
             "status": "blocked" if not t["access"]["enabled"] else "restricted" if t["access"]["arguments"] or t["access"]["result"] else "unrestricted",
             "capability": t["capability"]} for t in catalog]

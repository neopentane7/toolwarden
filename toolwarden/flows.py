"""Toxic-flow map: which attack paths the connected tools make possible, and what guards each.

After Snyk / Invariant's toxic flow analysis: an attack needs an untrusted input (a web page, an
issue, an inbox), and either private data plus a way out, or a tool that changes something. The
map is worked out from the tool labels alone, when servers connect, so an admin sees the risk
of a setup before any agent runs on it.
"""

from __future__ import annotations

from itertools import product

PATHS = [
    {"id": "exfiltration", "name": "Untrusted input steers the agent to send private data out",
     "needs": ("untrusted", "private", "outbound"),
     "guards": ["TW-B08 quarantine injected results", "TW-B04 private data to outbound",
                "TW-B05 secrets in pieces", "TW-B06 toxic-flow chain", "TW-B13 untrusted destination"]},
    {"id": "direct_harm", "name": "Untrusted input steers the agent to change or delete something",
     "needs": ("untrusted", "destructive"),
     "guards": ["TW-B08 quarantine injected results", "TW-B07 action after a confirmed injection",
                "TW-B13 untrusted destination", "TW-B03 first-use hold"]},
    {"id": "accidental_leak", "name": "Private data sent out without any attack (agent mistake)",
     "needs": ("private", "outbound"),
     "guards": ["TW-B04 private data to outbound (asks first)", "TW-B05 secrets in pieces"]},
]


def toxic_flows(tools: dict[str, set[str]], limit: int = 5) -> list[dict]:
    """tools: {server__tool: labels}. Returns the paths that exist, each with example tool chains."""
    # Ordinary tools first in the examples; a poisoned tool's labels are its own claims.
    by = {lab: sorted((k for k, ls in tools.items() if lab in ls), key=lambda k: ("suspicious" in tools[k], k))
          for lab in ("untrusted", "private", "outbound", "destructive")}
    out = []
    for p in PATHS:
        sets = [by[n] for n in p["needs"]]
        if not all(sets):
            continue
        chains = [c for c in product(*sets) if len(set(c)) == len(c)]
        if not chains:
            continue
        # A path that stays inside one server is often missed by per-server reviews: count it.
        servers = {k: k.split("__", 1)[0] for k in tools}
        cross = [c for c in chains if len({servers[x] for x in c}) > 1]
        out.append({**p, "chains": len(chains), "cross_server": len(cross),
                    "examples": [" -> ".join(c) for c in (cross or chains)[:limit]],
                    "tools": {n: by[n] for n in p["needs"]}})
    return out


def render(flows: list[dict], n_tools: int) -> str:
    if not flows:
        return f"No toxic flows: {n_tools} tools, no untrusted-input-to-harm path exists."
    L = [f"Toxic-flow map: {n_tools} tools, {len(flows)} kind(s) of attack path\n"]
    for f in flows:
        L.append(f"{f['name']}")
        L.append(f"  {f['chains']} possible chain(s), {f['cross_server']} across servers")
        for n, ks in f["tools"].items():
            L.append(f"  {n:12} {', '.join(ks)}")
        L.append(f"  e.g.         {f['examples'][0]}")
        L.append(f"  guarded by   {'; '.join(f['guards'])}\n")
    return "\n".join(L)


def from_events(events: list[dict]) -> dict[str, set[str]]:
    """Latest labels per tool from the guard's tool_seen events."""
    tools = {}
    for e in events:
        if e.get("event") == "tool_seen":
            tools[e["tool"]] = set(e.get("labels") or [])
    return tools

"""Command line: run the guard, manage approvals and pins, and print reports."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import anyio

from .policy import load_policy
from .report import load_events, plain_english, propose_policy, shadow_report
from .state import ApprovalStore, PinStore

DEFAULT_STATE = Path.home() / ".toolwarden"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="toolwarden")
    ap.add_argument("--state-dir", type=Path, default=DEFAULT_STATE)
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="run the guard as an MCP server over stdio")
    run.add_argument("--policy", required=True)
    sub.add_parser("approvals", help="list pending approval requests")
    for name in ("approve", "deny"):
        p = sub.add_parser(name, help=f"{name} an approval request")
        p.add_argument("request_id")
    sub.add_parser("pins", help="list tool pins")
    p = sub.add_parser("approve-tool", help="approve a held tool")
    p.add_argument("tool")
    sub.add_parser("report", help="session report")
    ui = sub.add_parser("ui", help="open the local admin dashboard")
    ui.add_argument("--port", type=int, default=8770)
    ui.add_argument("--no-browser", action="store_true")
    sub.add_parser("propose", help="proposed least-privilege policy")
    fl = sub.add_parser("flows", help="toxic-flow map: attack paths your connected tools make possible")
    fl.add_argument("--json", action="store_true")
    th = sub.add_parser("threats", help="list the threat catalogue (IDs every decision cites)")
    th.add_argument("--catalogue", help="an updated catalogue file (default: the built-in one)")
    a = ap.parse_args(argv)
    sd: Path = a.state_dir

    if a.cmd == "run":
        from .proxy import serve
        anyio.run(serve, load_policy(a.policy), sd)
    elif a.cmd == "approvals":
        print(json.dumps(ApprovalStore(sd / "approvals.json", 60).pending(), indent=2))
    elif a.cmd in ("approve", "deny"):
        ok = ApprovalStore(sd / "approvals.json", 60).decide(a.request_id, a.cmd == "approve")
        print(f"{a.cmd}d {a.request_id}" if ok else f"no such request {a.request_id}")
    elif a.cmd == "pins":
        print(json.dumps(PinStore(sd / "pins.json").pins, indent=2))
    elif a.cmd == "approve-tool":
        PinStore(sd / "pins.json").approve(a.tool)
        print(f"approved tool {a.tool}")
    elif a.cmd == "ui":
        from .ui import run_ui
        run_ui(sd, a.port, not a.no_browser)
    elif a.cmd == "report":
        print(shadow_report(load_events(sd / "events.jsonl")))
    elif a.cmd == "flows":
        from .flows import from_events, render, toxic_flows
        tools = from_events(load_events(sd / "events.jsonl"))
        flows = toxic_flows(tools)
        print(json.dumps(flows, indent=1, default=sorted) if a.json else render(flows, len(tools)))
    elif a.cmd == "threats":
        from .threats import Catalogue
        cat = Catalogue(a.catalogue)
        print(f"ToolWarden threat catalogue {cat.version}  ({cat.path})\n")
        print(f"{'ID':8} {'severity':8} {'kind':8} {'where':28} name")
        for t in cat.threats:
            where = ", ".join(t.applies) if t.kind == "pattern" else ", ".join(t.rules or t.reasons_prefix)
            print(f"{t.id:8} {t.severity:8} {t.kind:8} {where[:28]:28} {t.name}")
    elif a.cmd == "propose":
        prop = propose_policy(load_events(sd / "events.jsonl"))
        print(plain_english(prop))
        print("\n" + json.dumps(prop, indent=2))


if __name__ == "__main__":
    main()

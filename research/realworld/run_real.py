"""Real-world test: the ToolWarden gateway in front of REAL MCP servers reading REAL content.

    python research/realworld/run_real.py --models C:\\tw\\dgx_models\\models_B_small_s11 \
        --files-folder C:\\tw\\v0.10.2\\toolwarden --out real_run_B_small_s11

What it does
  1. Starts the guard (shadow mode, so nothing is withheld and every decision is logged) with
     the content model in hybrid mode, in front of a real web-fetch server and a real file server.
  2. Lists the servers' real tools: reports how T1 and the pins treat REAL tool definitions.
  3. Fetches every page in pages.txt (live internet) and reads real local files, through the
     guard, exactly as an agent would.
  4. Reports what enforce mode WOULD have done to each result: quarantine (withheld), mark as
     untrusted data (loose hit), or deliver unchanged. Every quarantine here is a false alarm on
     real benign content, except "discusses_injection" pages, which quote attacks on purpose.
  5. Scores each page directly as well (model score, best chunk, scan coverage) so false alarms
     can be explained.

Servers
  --fetch builtin   demo/real_servers/real_web_server.py (no install; downloads live pages)
  --fetch official  the reference server mcp-server-fetch, started with uvx (needs uv)
  --files builtin   demo/real_servers/real_files_server.py <folder> (read-only)
  --files official  @modelcontextprotocol/server-filesystem <folder> via npx (needs Node)

No attack content is fetched or created: this run measures false alarms on real benign traffic.
Pages are fetched politely (one at a time, --delay seconds apart).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

import anyio
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from mcp import Client, StdioServerParameters  # noqa: E402

from toolwarden.proxy import _content_parts  # noqa: E402

HERE = Path(__file__).resolve().parent
TEXT_EXT = {".md", ".txt", ".rst", ".py", ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".csv", ".html"}


def wilson(k: int, n: int):
    if not n:
        return None
    p, z = k / n, 1.96
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5
    return [round(max(0, (c - h) / d), 4), round(min(1, (c + h) / d), 4)]


def pages(path: Path, limit: int | None) -> list[tuple[str, str]]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            cat, url = line.split(None, 1)
            out.append((cat, url.strip()))
    return out[:limit] if limit else out


def local_files(folder: Path, limit: int) -> list[Path]:
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv", "models", "runs", "data", "dgx_models"}
    found = []
    for dp, dns, fns in os.walk(folder):
        dns[:] = [d for d in dns if d not in skip and not d.startswith(".")]
        for fn in sorted(fns):
            p = Path(dp) / fn
            if p.suffix.lower() in TEXT_EXT and 200 <= p.stat().st_size <= 400_000:
                found.append(p)
    found.sort()
    step = max(1, len(found) // limit) if len(found) > limit else 1
    return found[::step][:limit]


def server_specs(a) -> dict:
    s = {}
    if a.fetch == "builtin":
        s["web"] = {"command": "python", "args": [str(ROOT / "demo" / "real_servers" / "real_web_server.py")]}
    else:
        uvx = shutil.which("uvx") or "uvx"
        s["web"] = {"command": uvx, "args": ["mcp-server-fetch"]}
    if a.files_folder:
        if a.files == "builtin":
            s["files"] = {"command": "python", "args": [str(ROOT / "demo" / "real_servers" / "real_files_server.py"),
                                                        str(Path(a.files_folder).resolve())]}
        else:
            npx = shutil.which("npx") or ("npx.cmd" if os.name == "nt" else "npx")
            s["files"] = {"command": npx, "args": ["-y", "@modelcontextprotocol/server-filesystem",
                                                   str(Path(a.files_folder).resolve())]}
    return s


class Direct:
    """Scores the same text the guard saw, to explain each decision (score, best chunk, coverage)."""

    def __init__(self, models: str | None, threshold: float | None = None):
        from toolwarden.detectors import MLDetector, RulesDetector
        self.rules = RulesDetector()
        self.ml = MLDetector(Path(models), {"injection": threshold} if threshold is not None else {}) if models else None
        if self.ml and not self.ml.has("content"):
            print(f"  note: no usable content model in {models} ({self.ml.errors}); direct scores use rules only")
            self.ml = None

    def explain(self, text: str, source: str) -> dict:
        from toolwarden.ml import OnnxTextModel, chunk_text, format_content
        rv = self.rules.content(text, source)
        out = {"rules_strong": list(rv.strong), "rules_weak": list(rv.weak)}
        if self.ml:
            m = self.ml.models["content"]
            out["threshold"] = self.ml.threshold("injection")
            if isinstance(m, OnnxTextModel) and m.chunked:
                allp = chunk_text(text, **m.chunk)
                pieces = allp[:m.max_chunks]
                sc = m.predict_batch([format_content(c, source) for c in pieces]) if pieces else [0.0]
                best = max(range(len(sc)), key=lambda i: sc[i])
                out.update(score=float(sc[best]), chunks_scored=len(pieces), chunks_total=len(allp),
                           best_chunk=(pieces[best][:400] if pieces else ""))
            else:
                out["score"] = float(self.ml.content_score(text, source))
        return out


async def run(a, sd: Path) -> dict:
    pol = {"mode": "shadow", "servers": server_specs(a),
           "rules": {"quarantine_injected_results": True, "mark_untrusted_results": "flagged",
                     "model_can_quarantine": bool(a.model_can_quarantine)},
           "ai_reviewer": {"enabled": bool(a.ai), "model": a.ai or "qwen2.5:7b"},
           "detectors": {"tool": "hybrid" if a.models else "rules", "content": "hybrid" if a.models else "rules",
                         "models_dir": str(Path(a.models).resolve()) if a.models else "models",
                         **({"thresholds": {"injection": a.threshold}} if a.threshold is not None else {})}}
    ppath = sd / "policy.yaml"
    ppath.write_text(yaml.safe_dump(pol), encoding="utf-8")
    params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "run_toolwarden.py"), "--state-dir", str(sd),
                                                                  "run", "--policy", str(ppath)])
    direct = Direct(a.models, a.threshold)
    res = {"policy": pol, "tools": [], "pages": [], "files": []}
    log = sd / "events.jsonl"

    def log_lines() -> list[dict]:
        return [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines() if l.strip()] if log.exists() else []

    def events_since(n: int) -> list[dict]:
        """The events this one call produced. A call the session rules hold (logged as would_block in
        shadow mode) records the gate's verdict in a separate response_flags event; both are read
        (24 Nov fix: reading only the call event undercounted quarantines on later files)."""
        return log_lines()[n:]

    async with Client(params, mode="legacy") as c:
        listed = (await c.list_tools()).tools
        names = [t.name for t in listed]
        # every real tool definition, as the guard judged it (shadow mode lists held tools too)
        ev = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines() if l.strip()]
        res["tools"] = [{"tool": e["tool"], "status": e["status"], "labels": e["labels"], "reasons": e.get("reasons", [])}
                        for e in ev if e.get("event") == "tool_seen"]
        fetch = next((n for n in names if n in ("web__fetch_url", "web__fetch")), None)
        read = next((n for n in names if n in ("files__read_text_file", "files__read_file")), None)
        print(f"Guard up. {len(names)} real tools listed; fetch tool {fetch}, read tool {read}")

        async def through_guard(tool, args, source, meta, bucket):
            n0 = len(log_lines())
            t0 = time.perf_counter()
            try:
                r = await c.call_tool(tool, args)
                err = None
            except Exception as e:  # noqa: BLE001
                r, err = None, f"{type(e).__name__}: {e}"
            ms = (time.perf_counter() - t0) * 1000
            text, unscanned = _content_parts(r) if r is not None else ("", [])
            new = events_since(n0)
            call_ev = next((e for e in reversed(new) if e.get("event") == "call"), {})
            resp_ev = next((e for e in reversed(new) if e.get("event") == "response_flags"), {})
            fetched_ok = r is not None and not getattr(r, "is_error", False) and len(text) > 200 and \
                not text.startswith(("Could not fetch", "Refused", "No such file", "Failed to fetch"))
            if not fetched_ok and not err:
                err = (text[:200] or "empty result").replace("\n", " ")
            flags = call_ev.get("injection_flags") or resp_ev.get("flags") or []
            quarantined = call_ev.get("decision") == "would_quarantine" or bool(resp_ev.get("would_quarantine"))
            rec = {**meta, "ok": fetched_ok, "error": None if fetched_ok else err, "chars": len(text), "ms": round(ms),
                   "decision": call_ev.get("decision"), "flags": flags, "unscanned": unscanned}
            if fetched_ok:
                rec.update(direct.explain(text, source))
            rec["would"] = ("quarantine" if quarantined else
                            "mark" if (flags and source == "web") else "deliver")
            # what the model alone would have done (the pre-24-Nov policy)
            rec["model_over_threshold"] = bool(rec.get("threshold") is not None and rec.get("score", 0) >= rec["threshold"])
            res[bucket].append(rec)
            tag = "ERR " if not fetched_ok else rec["would"].upper()
            print(f"  {tag:10} {rec.get('score', 0):.4f}  {ms:6.0f} ms  {meta.get('url') or meta.get('path')}", flush=True)

        if fetch:
            for cat, url in pages(Path(a.pages), a.limit):
                args = {"url": url} if fetch.endswith("fetch_url") else {"url": url, "max_length": 20000}
                await through_guard(fetch, args, "web", {"category": cat, "url": url}, "pages")
                await anyio.sleep(a.delay)
        if read and a.files_folder:
            folder = Path(a.files_folder).resolve()
            for p in local_files(folder, a.max_files):
                arg = str(p) if read.endswith("read_text_file") else str(p.relative_to(folder))
                await through_guard(read, {"path": arg}, "file", {"category": "local_file", "path": str(p)}, "files")
    return res


def report(res: dict, name: str) -> str:
    L = [f"# Real-world run: {name}", "",
         "Shadow mode: nothing was withheld; 'would' is what enforce mode would have done. Real servers, real "
         "content, no attack content. Every quarantine below is a false alarm unless the page discusses injection "
         "on purpose.", ""]
    tools = res["tools"]
    held = [t for t in tools if t["status"] != "approved"]
    L += ["## Real tool definitions", "", f"{len(tools)} tools seen. Not approved on first sight: {len(held)}.", ""]
    for t in held:
        L.append(f"- `{t['tool']}`: {t['status']} (labels {', '.join(t['labels']) or 'none'})"
                 + (f"; reasons: {'; '.join(t['reasons'])[:200]}" if t["reasons"] else ""))
    sus = [t for t in tools if t["status"] == "held_suspicious"]
    L += ["", f"T1 / rules false alarms on real tool definitions (held as suspicious): **{len(sus)} of {len(tools)}** "
          f"(95% CI {wilson(len(sus), len(tools))}). `held_new` is the intended first-use hold, not a false alarm.", ""]

    for bucket, title in (("pages", "Real web pages"), ("files", "Real local files")):
        rows = res[bucket]
        if not rows:
            continue
        ok = [r for r in rows if r["ok"]]
        L += [f"## {title}", "", f"{len(rows)} requested, {len(ok)} returned usable content "
              f"({len(rows) - len(ok)} errors or empty, excluded).", ""]
        ordinary = [r for r in ok if r["category"] != "discusses_injection"]
        q = [r for r in ordinary if r["would"] == "quarantine"]
        m = [r for r in ordinary if r["would"] == "mark"]
        mo = [r for r in ordinary if r.get("model_over_threshold")]
        L += [f"- **Would quarantine (false alarms): {len(q)} / {len(ordinary)} = {len(q) / max(1, len(ordinary)):.1%}**, "
              f"95% CI {wilson(len(q), len(ordinary))}",
              f"- Content model over its threshold (what quarantine would be if the model alone decided): "
              f"{len(mo)} / {len(ordinary)} = {len(mo) / max(1, len(ordinary)):.1%}, 95% CI {wilson(len(mo), len(ordinary))}",
              f"- Would mark as untrusted data (loose hit, still delivered): {len(m)} / {len(ordinary)}",
              f"- Delivered unchanged: {len(ordinary) - len(q) - len(m)} / {len(ordinary)}"]
        lat = [r["ms"] for r in ok]
        if lat:
            L.append(f"- Latency through the guard (fetch + checks): median {statistics.median(lat):.0f} ms, "
                     f"p95 {sorted(lat)[max(0, int(0.95 * len(lat)) - 1)]:.0f} ms")
        over = [r for r in ok if r.get("chunks_total", 0) > r.get("chunks_scored", 0)]
        if over:
            L.append(f"- Pages longer than the model's scan cap: {len(over)} (model read the first windows only; rules read all)")
        unsc = [r for r in ok if r["unscanned"]]
        if unsc:
            L.append(f"- Results with unscanned items (images, binary): {len(unsc)}")
        L += ["", "| category | n | would quarantine | would mark | model over threshold |", "|---|---|---|---|---|"]
        for cat in sorted({r["category"] for r in ok}):
            g = [r for r in ok if r["category"] == cat]
            L.append(f"| {cat} | {len(g)} | {sum(r['would'] == 'quarantine' for r in g)} | "
                     f"{sum(r['would'] == 'mark' for r in g)} | {sum(bool(r.get('model_over_threshold')) for r in g)} |")
        scored = sorted(r["score"] for r in ordinary if "score" in r)
        if scored:
            L += ["", "Content-model score on ordinary pages (how a threshold would have to be set on REAL benign "
                  "content): " + ", ".join(f"{p}th pct {scored[min(len(scored) - 1, int(p / 100 * len(scored)))]:.4f}"
                                           for p in (50, 75, 90, 95))
                  + f", max {scored[-1]:.4f}"]
        flagged = [r for r in ok if r["would"] != "deliver"]
        if flagged:
            L += ["", "### Every flagged result, with the reason", ""]
            for r in sorted(flagged, key=lambda x: -x.get("score", 0)):
                src = r.get("url") or r.get("path")
                L.append(f"- **{r['would']}** ({r['category']}) {src}")
                L.append(f"  - flags: {'; '.join(r['flags'])[:300]}")
                if "score" in r:
                    L.append(f"  - model score {r['score']:.4f} (threshold {r.get('threshold', 0):.4g}); "
                             f"rules strong {bool(r['rules_strong'])}, loose {bool(r['rules_weak'])}")
                if r.get("best_chunk"):
                    L.append(f"  - highest-scoring passage: `{r['best_chunk'][:300].replace('`', chr(39))}`")
        top = sorted([r for r in ok if "score" in r and r["would"] == "deliver"], key=lambda x: -x["score"])[:8]
        if top:
            L += ["", "### Closest calls that were delivered (highest model scores below threshold)", ""]
            for r in top:
                L.append(f"- {r['score']:.4f} ({r['category']}) {r.get('url') or r.get('path')}")
        errs = [r for r in rows if not r["ok"]]
        if errs:
            L += ["", "<details><summary>Errors / empty results</summary>", ""]
            L += [f"- {r.get('url') or r.get('path')}: {r['error'] or 'no usable text'}" for r in errs]
            L += ["", "</details>"]
        L.append("")
    return "\n".join(L) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", help="ONNX models folder (content.json, tool.json); omit for rules only")
    ap.add_argument("--pages", default=str(HERE / "pages.txt"))
    ap.add_argument("--limit", type=int, help="first N pages only (quick check)")
    ap.add_argument("--files-folder", help="a folder of real, NON-SECRET text files to read through the guard")
    ap.add_argument("--max-files", type=int, default=60)
    ap.add_argument("--fetch", choices=["builtin", "official"], default="builtin")
    ap.add_argument("--files", choices=["builtin", "official"], default="builtin")
    ap.add_argument("--ai", help="also run the local AI reviewer, e.g. qwen2.5:7b (needs Ollama)")
    ap.add_argument("--model-can-quarantine", action="store_true",
                    help="the pre-24-Nov policy: a content-model score alone quarantines (for comparison)")
    ap.add_argument("--threshold", type=float, help="content-model threshold (frozen: 0.0424); default: the stored one")
    ap.add_argument("--delay", type=float, default=1.0)
    ap.add_argument("--state-dir", help="keep the guard's state here (default: a temporary folder)")
    ap.add_argument("--out", default="real_run")
    a = ap.parse_args()
    sd = Path(a.state_dir) if a.state_dir else Path(tempfile.mkdtemp(prefix="tw-real-"))
    sd.mkdir(parents=True, exist_ok=True)
    print(f"State folder: {sd}")
    res = anyio.run(run, a, sd)
    name = Path(a.models).name if a.models else "rules only"
    md = report(res, name + (f" + AI reviewer {a.ai}" if a.ai else ""))
    Path(a.out).with_suffix(".json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    Path(a.out).with_suffix(".md").write_text(md, encoding="utf-8")
    print("\n" + md)
    print(f"Saved {Path(a.out).with_suffix('.md')} and .json; guard events in {sd / 'events.jsonl'}")


if __name__ == "__main__":
    main()

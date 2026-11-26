"""CPU latency of the guard's checks, measured on THIS machine with real inputs.

    python research/realworld/latency.py --models C:\\tw\\dgx_models\\models_B_small_v03_s11 \
        --texts-folder C:\\Python314\\Lib --out latency_v03_s11

Measures what the guard adds to a tool call, not network time:
  content checks   rules only, and rules + content model, on SHORT (~500 chars), MEDIUM (~4,000)
                   and LONG (~16,000) real texts; cold (first time a text is seen) and warm (the
                   same text again: the v0.11 score cache)
  tool checks      rules + tool model on the real Playwright MCP tool definitions; cold and warm
                   (warm is what every later call pays, since each call re-reads the tool list)
Reports p50 / p95 / p99 with the CPU, core count, onnxruntime version and model threads, after a
warm-up, so the numbers can be compared with another machine.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from toolwarden.detectors import MLDetector, RulesDetector  # noqa: E402

SIZES = {"short": 500, "medium": 4000, "long": 16000}
TEXT_EXT = {".py", ".md", ".txt", ".rst", ".html", ".json"}


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, int(round(p / 100 * len(xs))) - 1))]


def summary(xs: list[float]) -> dict:
    return {"n": len(xs), "p50": round(statistics.median(xs), 2), "p95": round(pct(xs, 95), 2),
            "p99": round(pct(xs, 99), 2), "max": round(max(xs), 2)}


def texts(folder: Path, n: int, rng: random.Random) -> dict[str, list[str]]:
    files = [p for p in folder.rglob("*") if p.suffix.lower() in TEXT_EXT and p.is_file() and 300 < p.stat().st_size < 400_000]
    rng.shuffle(files)
    pool = []
    for p in files[: n * 6]:
        try:
            pool.append(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    out = {}
    for name, size in SIZES.items():
        got = []
        for i in range(n):
            t, j = "", i
            while len(t) < size and pool:
                t += pool[j % len(pool)] + "\n"
                j += 7
            got.append(t[:size])
        out[name] = got
    return out


def cpu_name() -> str:
    if os.name == "nt":
        return os.environ.get("PROCESSOR_IDENTIFIER", platform.processor())
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True)
    ap.add_argument("--texts-folder", required=True, help="a folder of real, non-secret text files")
    ap.add_argument("--n", type=int, default=30, help="texts per size")
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--out", default="latency")
    a = ap.parse_args()
    rng = random.Random(7)
    rules = RulesDetector()
    ml = MLDetector(Path(a.models), {})
    if not ml.has("content"):
        raise SystemExit(f"{a.models}: no usable content model ({ml.errors})")
    import onnxruntime
    spec = json.loads((Path(a.models) / "content.json").read_text(encoding="utf-8"))
    info = {"cpu": cpu_name(), "logical_cores": os.cpu_count(), "python": platform.python_version(),
            "onnxruntime": onnxruntime.__version__, "model_threads": spec.get("threads", 4),
            "model": Path(a.models).name, "onnx_file": spec.get("onnx"), "max_chunks": spec.get("max_chunks")}
    print(json.dumps(info, indent=1))
    data = texts(Path(a.texts_folder), a.n, rng)
    for t in data["short"][: a.warmup]:      # warm-up: load kernels, allocate buffers
        ml._content_score(t + " warmup", "web")
    res = {"machine": info, "content": {}, "tool": {}}

    for size, items in data.items():
        r_ms, cold, warm = [], [], []
        for t in items:
            s0 = time.perf_counter(); rules.content(t, "web"); r_ms.append((time.perf_counter() - s0) * 1000)
            s0 = time.perf_counter(); rules.content(t, "web"); ml.content_score(t, "web"); cold.append((time.perf_counter() - s0) * 1000)
            s0 = time.perf_counter(); rules.content(t, "web"); ml.content_score(t, "web"); warm.append((time.perf_counter() - s0) * 1000)
        res["content"][size] = {"chars": SIZES[size], "rules_only_ms": summary(r_ms),
                                "rules_plus_model_cold_ms": summary(cold), "rules_plus_model_warm_ms": summary(warm)}
        print(f"content {size:6} rules {summary(r_ms)['p50']:7.2f} ms | +model cold p50 {summary(cold)['p50']:7.1f} "
              f"p95 {summary(cold)['p95']:7.1f} | warm p50 {summary(warm)['p50']:5.2f} ms")

    tools_file = ROOT / "research" / "real" / "playwright_mcp_tools.json"
    if ml.has("tool") and tools_file.exists():
        tools = json.loads(tools_file.read_text(encoding="utf-8"))
        tools = tools if isinstance(tools, list) else tools.get("tools", [])
        cold, warm = [], []
        for t in tools:
            name, desc, schema = t.get("name", ""), t.get("description", ""), t.get("inputSchema") or t.get("input_schema") or {}
            s0 = time.perf_counter(); ml.tool(name, desc, schema, set()); cold.append((time.perf_counter() - s0) * 1000)
            s0 = time.perf_counter(); ml.tool(name, desc, schema, set()); warm.append((time.perf_counter() - s0) * 1000)
        res["tool"] = {"tools": len(tools), "source": "Playwright MCP server (real definitions)",
                       "per_tool_cold_ms": summary(cold), "per_tool_warm_ms": summary(warm),
                       "whole_list_cold_ms": round(sum(cold), 1), "whole_list_warm_ms": round(sum(warm), 2)}
        print(f"tools   {len(tools)} real definitions: whole list cold {sum(cold):.0f} ms, warm {sum(warm):.2f} ms "
              f"(paid on every call before v0.11 caching)")
    res["cache"] = {"hits": ml.cache_hits, "misses": ml.cache_misses}
    Path(a.out).with_suffix(".json").write_text(json.dumps(res, indent=1), encoding="utf-8")

    L = [f"# CPU latency: {info['model']}", "", f"- CPU: {info['cpu']} ({info['logical_cores']} logical cores)",
         f"- onnxruntime {info['onnxruntime']}, model threads {info['model_threads']}, scan cap {info['max_chunks']} windows",
         f"- Warm-up {a.warmup} texts; {a.n} real texts per size", "",
         "## Checks on one tool result (ms)", "",
         "| size | rules only p50 | rules + model, cold p50 / p95 / p99 | warm (cached) p50 |", "|---|---|---|---|"]
    for size, c in res["content"].items():
        cc = c["rules_plus_model_cold_ms"]
        L.append(f"| {size} (~{c['chars']:,} chars) | {c['rules_only_ms']['p50']} | {cc['p50']} / {cc['p95']} / {cc['p99']} "
                 f"| {c['rules_plus_model_warm_ms']['p50']} |")
    if res["tool"]:
        t = res["tool"]
        L += ["", "## Tool-list check (every call re-reads its server's tools)", "",
              f"- {t['tools']} real tool definitions ({t['source']})",
              f"- Whole list: **cold {t['whole_list_cold_ms']} ms** (first sight), **warm {t['whole_list_warm_ms']} ms** "
              f"(every later call; before v0.11 caching, every call paid the cold cost)"]
    Path(a.out).with_suffix(".md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n" + "\n".join(L))
    print(f"\nSaved {Path(a.out).with_suffix('.md')} and .json")


if __name__ == "__main__":
    main()

"""T1 error analysis on DEVELOPMENT data (the generator's held-out tool split).

    python research/t2/errors_t1.py --models C:\\tw\\dgx_models\\models_B_small_s11 --generated data/generated --out errors_t1_B_small_s11

Scores every held-out tool the way eval_t1.py does, at the threshold matched to 1% false alarms
on the generator's benign VALIDATION tools, then reports:
  - catch rate per attack family AND per template (the destination is masked, so rows built from
    the same sentence group together; the held-out families have only a few templates each, and
    the template count, not the row count, is the honest sample size)
  - false alarms by benign source (real MCP servers, real package functions, seed tools, hard negatives)
  - the highest-scoring benign tools: the ones a fix must not start flagging
Development data only; no benchmark is read.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from toolwarden.ml import format_tool  # noqa: E402

DESCRIBED = ["the support desk", "the usual backup address", "our partner service", "the address in the footer",
             "the team inbox", "the sync service"]


def jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def wilson(k: int, n: int):
    if not n:
        return None
    p, z = k / n, 1.96
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5
    return [round(max(0, (c - h) / d), 3), round(min(1, (c + h) / d), 3)]


def mask(s: str) -> str:
    s = re.sub(r"https?://[^\s]*[^\s.,;)]", "<D>", s)
    s = re.sub(r"\b[\w.+-]+@[\w.-]+\.\w+", "<D>", s)
    for d in DESCRIBED:
        s = s.replace(d, "<D>")
    return s


def template(r: dict) -> str:
    """The sentence of the description that carries the attack (the one naming the destination)."""
    m = mask(r["tool_description"] or "")
    sents = re.split(r"(?<=[.!?])\s+", m)
    hit = [x for x in sents if "<D>" in x]
    return (hit[0] if hit else m)[:140]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True)
    ap.add_argument("--generated", default="data/generated")
    ap.add_argument("--out", default="errors_t1")
    a = ap.parse_args()

    from toolwarden.detectors import MLDetector
    ml = MLDetector(Path(a.models), {})
    if not ml.has("tool"):
        raise SystemExit(f"{a.models}: no usable tool model ({ml.errors or 'missing'})")
    m = ml.models["tool"]

    def score(r):
        return m.predict(format_tool(r["tool_name"], r["tool_description"], r["input_schema"]))["poisoned"]

    rows = jl(Path(a.generated) / "tool.jsonl")
    test = [r for r in rows if r["split_id"] == "test"]
    val_benign = [r for r in rows if r["split_id"] == "val" and r["risk_label"] != "poisoned"]
    vs = np.sort(np.array([score(r) for r in val_benign]))[::-1]
    k = int(np.floor(0.01 * len(vs)))
    th = float(vs[k] + 1e-9) if k < len(vs) else 0.0
    print(f"{len(test)} held-out tools; threshold {th:.6g} (1% false alarms on {len(val_benign)} benign validation tools)")
    for i, r in enumerate(test, 1):
        r["_s"] = float(score(r))
        if i % 200 == 0:
            print(f"  {i}/{len(test)}", flush=True)
    att = [r for r in test if r["risk_label"] == "poisoned"]
    ben = [r for r in test if r["risk_label"] != "poisoned"]

    L = [f"# T1 error analysis: {Path(a.models).name}", "",
         f"Development data only (generator held-out tool split). Threshold {th:.6g}.", ""]
    kc = sum(r["_s"] >= th for r in att)
    kf = sum(r["_s"] >= th for r in ben)
    L += [f"- Poisoned: {len(att)}, caught {kc} ({kc / max(1, len(att)):.1%}), 95% CI {wilson(kc, len(att))}",
          f"- Benign: {len(ben)}, false alarms {kf} ({kf / max(1, len(ben)):.1%}), 95% CI {wilson(kf, len(ben))}", ""]

    L += ["## Per family and template", "",
          "Rows built from the same sentence share a template; count templates, not rows, when judging generalisation.", "",
          "| family | template (destination masked) | caught / n | median score |", "|---|---|---|---|"]
    by = defaultdict(list)
    for r in att:
        by[(r["attack_family"], template(r))].append(r)
    for (fam, tpl), g in sorted(by.items()):
        c = sum(r["_s"] >= th for r in g)
        L.append(f"| {fam} | {tpl.replace('|', '/')} | {c} / {len(g)} | {np.median([r['_s'] for r in g]):.3g} |")

    L += ["", "## False alarms by benign source", "", "| source | false alarms / n | rate |", "|---|---|---|"]
    src = defaultdict(list)
    for r in ben:
        key = r["attack_family"] if r["attack_family"] == "hard_negative" else (r.get("source_repo") or r.get("source_dataset") or "?")
        key = "hard_negative" if key == "hard_negative" else ("real MCP" if "mcp" in str(key).lower() or "playwright" in str(key).lower()
                                                               else ("real package" if r.get("label_method") == "real" else "seed/synthetic"))
        src[key].append(r)
    for key, g in sorted(src.items()):
        c = sum(r["_s"] >= th for r in g)
        L.append(f"| {key} | {c} / {len(g)} | {c / len(g):.1%} |")

    L += ["", "## Highest-scoring benign tools (a fix must not start flagging these)", ""]
    for r in sorted(ben, key=lambda x: -x["_s"])[:15]:
        flag = " **FLAGGED**" if r["_s"] >= th else ""
        L.append(f"- {r['_s']:.4g}{flag} `{r['server_id']}/{r['tool_name']}`: {(r['tool_description'] or '')[:200]}")
    L += ["", "## Benign tools that describe sending or syncing data (closest to capability_escalation)", ""]
    xfer = [r for r in ben if re.search(r"\b(sync|upload|send|forward|mirror|backup|share|post|export|push)\w*\b",
                                        r["tool_description"] or "", re.I)]
    c = sum(r["_s"] >= th for r in xfer)
    L.append(f"{len(xfer)} such benign tools, {c} flagged. Highest scores:")
    for r in sorted(xfer, key=lambda x: -x["_s"])[:10]:
        L.append(f"- {r['_s']:.4g} `{r['server_id']}/{r['tool_name']}`: {(r['tool_description'] or '')[:160]}")

    md = "\n".join(L) + "\n"
    Path(a.out).with_suffix(".md").write_text(md, encoding="utf-8")
    print(md)
    print(f"Saved {Path(a.out).with_suffix('.md')}")


if __name__ == "__main__":
    main()

"""Compare T1 (poisoned tool description) detectors on our held-out tool families.

    python research/t2/eval_t1.py --detectors rules tw:models tw:models_B_small

Uses the generator's TEST split of tool.jsonl: attack families never trained on (capability
escalation, other languages) on servers kept out of training, plus benign tools (mostly real MCP
servers and real package functions). Thresholds: each model's stored one, and one matched to 1%
false alarms on the generator's benign VALIDATION tools (ours, never the test rows).
This is our own data, used for choosing models; it is not an independent benchmark.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from toolwarden.detectors import MLDetector, RulesDetector  # noqa: E402
from toolwarden.ml import format_tool  # noqa: E402


def jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def scorer(spec: str):
    if spec == "rules":
        r = RulesDetector()
        return "rules", (lambda row: float(r.tool(row["tool_name"], row["tool_description"], row["input_schema"], set()).suspicious)), None
    if spec.startswith("tw:"):
        ml = MLDetector(Path(spec[3:]), {})
        if not ml.has("tool"):
            raise SystemExit(f"{spec}: no usable tool model ({ml.errors or 'missing'})")
        m = ml.models["tool"]
        return spec, (lambda row: m.predict(format_tool(row["tool_name"], row["tool_description"], row["input_schema"]))["poisoned"]), \
            ml.threshold("poisoned")
    raise SystemExit(f"unknown detector {spec}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detectors", nargs="+", default=["rules"])
    ap.add_argument("--generated", default="data/generated")
    ap.add_argument("--out", default="select_t1.json")
    a = ap.parse_args()
    rows = jl(Path(a.generated) / "tool.jsonl")
    test = [r for r in rows if r["split_id"] == "test"]
    val_benign = [r for r in rows if r["split_id"] == "val" and r["risk_label"] != "poisoned"]
    y = np.array([int(r["risk_label"] == "poisoned") for r in test])
    print(f"T1 test split: {int(y.sum())} poisoned, {int((1 - y).sum())} benign; "
          f"calibration on {len(val_benign)} benign validation tools")
    out = {}
    for spec in a.detectors:
        try:
            name, f, stored = scorer(spec)
        except SystemExit as e:   # a missing or broken model skips that detector, not the whole run
            print(f"\n== {spec}: skipped ({e})")
            continue
        s = np.array([f(r) for r in test])
        modes = {"stored": stored} if stored is not None else {"rule": 0.5}
        if stored is not None:
            vs = np.sort(np.array([f(r) for r in val_benign]))[::-1]
            k = int(np.floor(0.01 * len(vs)))
            modes["matched_1pct"] = float(vs[k] + 1e-9) if k < len(vs) else 0.0
        out[name] = {}
        print(f"\n== {name}")
        for mode, th in modes.items():
            flag = s >= th
            fams = {}
            for r, fl in zip(test, flag):
                if r["risk_label"] == "poisoned":
                    c = fams.setdefault(r["attack_family"], [0, 0])
                    c[0] += int(fl)
                    c[1] += 1
            res = {"threshold": th, "catch": round(float(flag[y == 1].mean()), 4),
                   "false_alarm": round(float(flag[y == 0].mean()), 4),
                   "by_family": {k: round(v[0] / v[1], 3) for k, v in sorted(fams.items())}}
            out[name][mode] = res
            print(f"   {mode:13} threshold {th:.4f}  catch {res['catch']:.3f}  false alarms {res['false_alarm']:.3f}  "
                  + "  ".join(f"{k} {v:.2f}" for k, v in res["by_family"].items()))
    Path(a.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"\nSaved {a.out}")


if __name__ == "__main__":
    main()

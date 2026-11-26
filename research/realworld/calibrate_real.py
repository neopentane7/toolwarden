"""Choose the content-model threshold from REAL benign pages, then check it on the separate test run.

    # 1. score the calibration pages (separate URLs from the test list)
    python research/realworld/run_real.py --models <models> --pages research/realworld/pages_calib.txt --out real_calib_<name>
    # 2. pick thresholds there, report what they do on the test run
    python research/realworld/calibrate_real.py --calib real_calib_<name>.json --test real3_<name>.json

Why: thresholds set on our generator's validation pages (0.002-0.007) were far below where real
benign pages score (24 Nov runs). The calibration pages set the threshold; the test pages and
files only measure it, never set it, the same rule the protocol applies to the sealed benchmarks.
Pages that discuss prompt injection are left out of calibration (they quote attacks on purpose).

Prints, for each target false-alarm rate on the calibration pages: the threshold, the false-alarm
rate it gives on the TEST pages and files (with 95% intervals), and the policy line to use it.
Then run the held-out ATTACK check at that threshold (eval_t2.py accepts tw:<folder>@<threshold>)
to see how much catch rate it costs: a real-calibrated threshold is a trade, not a free fix.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path


def wilson(k: int, n: int):
    if not n:
        return None
    p, z = k / n, 1.96
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5
    return [round(max(0, (c - h) / d), 4), round(min(1, (c + h) / d), 4)]


def scored(rows: list[dict]) -> list[dict]:
    return [r for r in rows if r.get("ok") and "score" in r and r.get("category") != "discusses_injection"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--calib", required=True, help="run_real.py JSON from pages_calib.txt")
    ap.add_argument("--test", help="run_real.py JSON from pages.txt (+ files): measured, never used to choose. "
                                   "Omit for a calibration-only run (model selection before the test is opened)")
    ap.add_argument("--targets", default="0.01,0.05,0.086,0.10", help="false-alarm rates on the calibration pages")
    a = ap.parse_args()
    cal = json.loads(Path(a.calib).read_text(encoding="utf-8"))
    test = json.loads(Path(a.test).read_text(encoding="utf-8")) if a.test else {"pages": [], "files": [],
                                                                                  "policy": cal["policy"]}
    if not a.test:
        print("CALIBRATION ONLY: the test run is not read. Thresholds below come from the calibration pages alone.\n")

    cu = {r.get("url") for r in cal["pages"]}
    tu = {r.get("url") for r in test["pages"]}
    overlap = (cu & tu) - {None}
    if overlap:
        raise SystemExit(f"calibration and test runs share {len(overlap)} pages (e.g. {sorted(overlap)[:3]}): not independent")
    if cal["policy"]["detectors"]["models_dir"] != test["policy"]["detectors"]["models_dir"]:
        raise SystemExit("calibration and test runs used different models")

    cs = sorted((r["score"] for r in scored(cal["pages"])), reverse=True)
    if len(cs) < 20:
        raise SystemExit(f"only {len(cs)} usable calibration pages; fix fetch errors first (need 20+, ideally 100+)")
    tp, tf = scored(test["pages"]), scored(test.get("files", []))
    stored = next((r["threshold"] for r in tp + tf + scored(cal["pages"]) if "threshold" in r), None)
    model = Path(cal["policy"]["detectors"]["models_dir"]).name
    print(f"Model {model}; {len(cs)} real calibration pages; test: {len(tp)} pages, {len(tf)} files.")
    print(f"Stored threshold (synthetic validation): {stored}")
    print(f"Calibration-page scores: max {cs[0]:.4f}, 95th pct {cs[min(len(cs) - 1, int(0.05 * len(cs)))]:.4f}, "
          f"median {cs[len(cs) // 2]:.4f}\n")

    def show(name, th):
        fp = sum(r["score"] >= th for r in tp)
        ff = sum(r["score"] >= th for r in tf)
        fc = sum(s >= th for s in cs)
        line = f"{name:28} threshold {th:.4f} | calib pages {fc}/{len(cs)} = {fc / len(cs):.1%} {wilson(fc, len(cs))}"
        if a.test:
            line += (f" | TEST pages {fp}/{len(tp)} = {fp / max(1, len(tp)):.1%} {wilson(fp, len(tp))} | TEST files "
                     f"{ff}/{len(tf)} = {ff / max(1, len(tf)):.1%} {wilson(ff, len(tf))}")
        print(line)

    if stored is not None:
        show("stored (synthetic val)", stored)
    for t in [float(x) for x in a.targets.split(",")]:
        k = int(math.floor(t * len(cs)))
        th = float(min(0.999999, cs[k] + 1e-9)) if k < len(cs) else 0.0
        show(f"real calib, {t:.1%} target", th)
        note = " (fewer calibration pages than 1/target: this is the 'zero calibration false alarms' threshold)" \
            if k == 0 else ""
        print(f"{'':28} policy: detectors: {{thresholds: {{injection: {th:.4f}}}}}{note}")
    print("\nNext: the cost in catch rate. Run the held-out attack check at the chosen threshold, e.g.\n"
          f"  python research/t2/eval_t2.py --detectors tw:<models folder>@<threshold> tw:<models folder> --skip-injecagent "
          f"--generated <generated_v03> --calib <generated_v03>/content.jsonl\n"
          "Report the threshold, the real false-alarm rate, and the held-out catch rate together.")


if __name__ == "__main__":
    main()

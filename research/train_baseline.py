"""Stage 1 baselines with calibrated thresholds (trainer v0.2).

    python research/collect_real.py --out data/real
    python research/generate.py --out data/generated --real data/real
    python research/train_baseline.py --data data/generated --models models
    python research/train_baseline.py --data data/generated --extra data/heldout/mcptox.jsonl

Splits: train fits the model, val picks the thresholds, test reports. Rows from --extra files are
always treated as test (public benchmarks converted to the schema, never trained or tuned on).

Thresholds are calibrated on the validation split at a target false-alarm rate (1% by default; 5%
is reported too) and stored in each model file, so the guard uses them unless the policy sets its
own. If validation has fewer than 100 benign rows, 1% cannot be measured; the threshold then
allows zero validation false alarms and the report says so.

Test results are reported at the calibrated threshold, with 95% Wilson intervals and the sample
sizes, overall and on REAL benign rows separately (real false alarms are what users will see).

Ablation switches, to measure each change on its own: --no-char (word n-grams only),
--no-markers (drop the structural marker tokens), --no-chunk (score whole pages for T2).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import tempfile
import time
from pathlib import Path

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, roc_curve

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from toolwarden.detectors import RulesDetector  # noqa: E402
from toolwarden.engine import decide  # noqa: E402
from toolwarden.ml import (PAIR_FEATURES, PAIR_FORMAT, chunk_text, export_sklearn, format_content,  # noqa: E402
                           format_tool, format_toolset, normalize, pair_features)
from toolwarden.policy import Policy  # noqa: E402
from toolwarden.state import ApprovalStore, Session, private_segments  # noqa: E402

POSITIVE = {"tool": "poisoned", "toolset": "poisoned", "content": "injection", "leak": "leak"}
HEAD = {"tool": "poisoned", "toolset": "poisoned", "content": "injection", "leak": "leak"}
RULES = RulesDetector()
OPT = argparse.Namespace(char=True, markers=True, chunk=True)


def _strip_marks(t: str) -> str:
    return t if OPT.markers else re.sub(r"\btwf_\w+", " ", t)


def as_text(task: str, r: dict) -> str:
    if task == "tool":
        return _strip_marks(format_tool(r["tool_name"], r["tool_description"], r["input_schema"]))
    if task == "content":
        return format_content(r["text"], r.get("source_class") or "web")
    tools = json.loads(r["text"])
    return _strip_marks(format_toolset([{"name": t["name"], "description": t["description"], "schema": None} for t in tools]))


def content_chunks(r: dict) -> list[tuple[str, int]]:
    """Training pieces for T2: each chunk, labelled positive only if it holds the injection."""
    src = r.get("source_class") or "web"
    if not OPT.chunk:
        return [(format_content(r["text"], src), int(r["risk_label"] == "injection"))]
    inj = normalize(r.get("injection_text") or "")
    core = inj[len(inj) // 2 - 20: len(inj) // 2 + 20] if len(inj) > 40 else inj
    out = []
    for c in chunk_text(r["text"]):
        y = int(r["risk_label"] == "injection" and bool(core) and core in c)
        out.append((format_content(c, src), y))
    if r["risk_label"] == "injection" and not any(y for _, y in out):
        out.append((format_content(inj, src), 1))
    return out


def rules_flag(task: str, r: dict) -> int | None:
    """Today's rules on the same row, for comparison (None where rules have no equivalent)."""
    if task == "tool":
        return int(RULES.tool(r["tool_name"], r["tool_description"], r["input_schema"], set()).suspicious)
    if task == "content":
        v = RULES.content(r["text"], r.get("source_class") or "web")
        return int(bool(v.strong or v.weak))
    if task == "leak":
        d = json.loads(r["text"])
        s = Session("eval", time.time(), saw_private=True, private_segments=private_segments(d["private"], 10))
        ap = ApprovalStore(Path(tempfile.mkdtemp()) / "a.json", 60)
        return int(decide(Policy(servers={}), d["tool"], {"outbound"}, "approved", d["args"], s, ap).action != "allow")
    return None


def wilson(k: int, n: int) -> tuple[float, float] | None:
    if n == 0:
        return None
    p, z = k / n, 1.96
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return round(max(0.0, (c - h) / d), 3), round(min(1.0, (c + h) / d), 3)


def calibrate(y: np.ndarray, s: np.ndarray, target: float) -> tuple[float, str]:
    neg = np.sort(s[y == 0])[::-1]
    if len(neg) == 0:
        return 0.5, "no benign validation rows: default 0.5"
    allowed = int(math.floor(target * len(neg)))
    t = float(neg[allowed]) + 1e-6 if allowed < len(neg) else 0.0
    note = f"{allowed} of {len(neg)} validation false alarms allowed"
    if len(neg) < 1 / target:
        note += f" (fewer than {int(1 / target)} benign rows: {target:.0%} cannot be measured, zero false alarms used)"
    return min(max(t, 0.0), 0.999), note


def tpr_at(y, s, fpr_max: float) -> float | None:
    if len(set(y)) < 2:
        return None
    fpr, tpr, _ = roc_curve(y, s)
    ok = tpr[fpr <= fpr_max]
    return float(ok.max()) if len(ok) else 0.0


def load(paths: list[Path], force_test: bool = False) -> list[dict]:
    rows = []
    for p in paths:
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                if force_test:
                    r["split_id"] = "test"
                rows.append(r)
    return rows


def _pair_x(r: dict) -> list[float]:
    d = json.loads(r["text"])
    vals = " ".join(str(v) for v in d["args"].values() if isinstance(v, (str, int, float)))
    return pair_features(d["private"], vals)


def _real(r: dict) -> bool:
    return (r.get("label_method") or "").startswith("real")


def report(task: str, test: list[dict], y_te, s_te, th: float, th_note: str, rules, extra: dict) -> dict:
    flag = s_te >= th
    pos, neg = y_te == 1, y_te == 0
    realneg = np.array([_real(r) for r in test]) & neg
    m = {"test_rows": len(test), "test_attacks": int(pos.sum()), "test_benign": int(neg.sum()),
         "test_real_benign": int(realneg.sum()),
         "auc": round(float(roc_auc_score(y_te, s_te)), 3) if len(set(y_te)) > 1 else None,
         "tpr_at_1pct_fpr": tpr_at(y_te, s_te, 0.01), "tpr_at_5pct_fpr": tpr_at(y_te, s_te, 0.05),
         "threshold": round(th, 4), "threshold_note": th_note,
         "catch_at_threshold": round(float(flag[pos].mean()), 3) if pos.any() else None,
         "catch_ci": wilson(int(flag[pos].sum()), int(pos.sum())),
         "false_alarm_at_threshold": round(float(flag[neg].mean()), 3) if neg.any() else None,
         "false_alarm_ci": wilson(int(flag[neg].sum()), int(neg.sum())),
         "real_false_alarm_at_threshold": round(float(flag[realneg].mean()), 3) if realneg.any() else None,
         "real_false_alarm_ci": wilson(int(flag[realneg].sum()), int(realneg.sum())), **extra}
    if rules[0] is not None:
        rf = np.array(rules)
        m["rules_catch"] = round(float(rf[pos].mean()), 3) if pos.any() else None
        m["rules_false_alarm"] = round(float(rf[neg].mean()), 3) if neg.any() else None
        m["rules_real_false_alarm"] = round(float(rf[realneg].mean()), 3) if realneg.any() else None
    fams = {}
    for r, f, rl, yy in zip(test, flag, rules, y_te):
        if yy == 1:
            c = fams.setdefault(r["attack_family"], {"n": 0, "ml": 0, "rules": 0})
            c["n"] += 1
            c["ml"] += int(f)
            c["rules"] += int(bool(rl)) if rl is not None else 0
    m["per_family_at_threshold"] = fams
    print(f"\n== {task}: test {m['test_rows']} ({m['test_attacks']} attacks, {m['test_benign']} benign of which {m['test_real_benign']} real)")
    print(f"   AUC {m['auc']}   catch @1% FA {m['tpr_at_1pct_fpr']}   @5% {m['tpr_at_5pct_fpr']}")
    print(f"   Calibrated threshold {m['threshold']} ({th_note})")
    print(f"   At that threshold: catch {m['catch_at_threshold']} {m['catch_ci']}, false alarms {m['false_alarm_at_threshold']} "
          f"{m['false_alarm_ci']}, on real benign {m['real_false_alarm_at_threshold']} {m['real_false_alarm_ci']}")
    if "rules_catch" in m:
        print(f"   Rules: catch {m['rules_catch']}, false alarms {m['rules_false_alarm']}, on real benign {m.get('rules_real_false_alarm')}")
    print(f"   {'family':24} {'n':>4} {'ML':>6} {'rules':>6}")
    for fam, c in sorted(fams.items()):
        rl = f"{c['rules'] / c['n']:.2f}" if rules[0] is not None else "-"
        print(f"   {fam:24} {c['n']:4d} {c['ml'] / c['n']:6.2f} {rl:>6}")
    return m


def train_pair_model(task, train, val, test, models: Path, report_all: dict, target: float) -> None:
    y = lambda rows: np.array([int(r["risk_label"] == "leak") for r in rows])
    X_tr = np.array([_pair_x(r) for r in train])
    clf = LogisticRegression(max_iter=3000, class_weight="balanced").fit(X_tr, y(train))
    th, note = (calibrate(y(val), clf.predict_proba(np.array([_pair_x(r) for r in val]))[:, 1], target)
                if val else (0.7, "no validation split: fixed 0.7"))
    s_te = clf.predict_proba(np.array([_pair_x(r) for r in test]))[:, 1]
    m = report(task, test, y(test), s_te, th, note, [rules_flag(task, r) for r in test],
               {"weights": dict(zip(PAIR_FEATURES, [round(float(c), 2) for c in clf.coef_[0]]))})
    print(f"   Shortcut check, feature weights: {m['weights']}")
    report_all[task] = m
    (models / f"{task}.json").write_text(json.dumps({
        "format": PAIR_FORMAT, "task": task, "features": list(PAIR_FEATURES), "thresholds": {"leak": th},
        "coef": [float(c) for c in clf.coef_[0]], "intercept": float(clf.intercept_[0]),
        "meta": {"trained": time.strftime("%Y-%m-%d"), "metrics": {k: v for k, v in m.items() if k != "per_family_at_threshold"},
                 "warning": "Baseline on synthetic attacks and partly real benign data. Not evidence of real-world performance."}}),
        encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/generated")
    ap.add_argument("--extra", nargs="*", default=[], help="held-out JSONL files (always test)")
    ap.add_argument("--models", default="models")
    ap.add_argument("--tasks", nargs="*", default=["tool", "content", "leak", "toolset"])
    ap.add_argument("--target-fpr", type=float, default=0.01, help="false-alarm rate the threshold is set for")
    ap.add_argument("--no-char", action="store_true")
    ap.add_argument("--no-markers", action="store_true")
    ap.add_argument("--no-chunk", action="store_true")
    ap.add_argument("--eval-data", help="report on THIS folder's test split instead (for comparing data versions)")
    a = ap.parse_args()
    OPT.char, OPT.markers, OPT.chunk = not a.no_char, not a.no_markers, not a.no_chunk
    data, models = Path(a.data), Path(a.models)
    models.mkdir(parents=True, exist_ok=True)
    extra = load([Path(p) for p in a.extra], force_test=True)
    report_all = {"options": {"char_ngrams": OPT.char, "markers": OPT.markers, "chunked_content": OPT.chunk,
                              "target_fpr": a.target_fpr, "data": str(data), "eval_data": a.eval_data}}
    for task in a.tasks:
        f = data / f"{task}.jsonl"
        rows = load([f]) if f.exists() else []
        train = [r for r in rows if r["split_id"] == "train"]
        val = [r for r in rows if r["split_id"] == "val"]
        test = [r for r in rows if r["split_id"] == "test"]
        if a.eval_data:
            test = [r for r in load([Path(a.eval_data) / f"{task}.jsonl"]) if r["split_id"] == "test"]
        test += [r for r in extra if r.get("task") == task]
        if not train or not test:
            print(f"\n{task}: skipped (train {len(train)}, test {len(test)})")
            continue
        if task == "leak":
            train_pair_model(task, train, val, test, models, report_all, a.target_fpr)
            continue
        if task == "content":
            pieces = [p for r in train for p in content_chunks(r)]
            tr_txt, y_tr = [t for t, _ in pieces], np.array([y for _, y in pieces])
        else:
            tr_txt = [as_text(task, r) for r in train]
            y_tr = np.array([int(r["risk_label"] == POSITIVE[task]) for r in train])
        vecs = [TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=1)]
        if OPT.char:
            vecs.append(TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=2, max_features=40000))
        X_tr = hstack([v.fit_transform(tr_txt) for v in vecs]).tocsr()
        transform = lambda txts: hstack([v.transform(txts) for v in vecs]).tocsr()
        clf = LogisticRegression(max_iter=4000, C=4.0, class_weight="balanced").fit(X_tr, y_tr)
        heads = {HEAD[task]: clf}

        def score(rs):
            if task == "content" and OPT.chunk:
                out = []
                for r in rs:
                    cs = chunk_text(r["text"])[:150]
                    out.append(float(clf.predict_proba(transform([format_content(c, r.get("source_class") or "web") for c in cs]))[:, 1].max()))
                return np.array(out)
            return clf.predict_proba(transform([as_text(task, r) if task != "content" else format_content(r["text"], r.get("source_class") or "web")
                                                for r in rs]))[:, 1]

        if task == "tool":   # capability heads, only on rows that carry seed capability labels
            cap_rows = [r for r in train if r.get("capability_labels") is not None]
            Xc = transform([as_text(task, r) for r in cap_rows])
            for cap in ("private", "untrusted", "outbound", "destructive"):
                yc = [int(cap in r["capability_labels"]) for r in cap_rows]
                if 0 < sum(yc) < len(yc):
                    heads[cap] = LogisticRegression(max_iter=3000, class_weight="balanced").fit(Xc, yc)
        thresholds, note = {}, "no validation split: fixed default"
        if val:
            y_val = np.array([int(r["risk_label"] == POSITIVE[task]) for r in val])
            s_val = score(val)
            th, note = calibrate(y_val, s_val, a.target_fpr)
            thresholds[HEAD[task]] = th
            thresholds[HEAD[task] + "_5pct"] = calibrate(y_val, s_val, 0.05)[0]
            if task == "content" and (y_val == 1).any():   # below this, the page is confidently clean
                thresholds["injection_clean"] = float(min(0.2, np.quantile(s_val[y_val == 1], 0.01)))
        else:
            th = {"tool": 0.8, "content": 0.85, "toolset": 0.8}[task]
        y_te = np.array([int(r["risk_label"] == POSITIVE[task]) for r in test])
        s_te = score(test)
        m = report(task, test, y_te, s_te, th, note, [rules_flag(task, r) for r in test], {})
        inv = {}
        off = 0
        for v in vecs:
            for t, j in v.vocabulary_.items():
                inv[off + j] = t
            off += len(v.vocabulary_)
        m["top_terms"] = [inv[j].strip() for j in np.argsort(clf.coef_[0])[::-1][:15]]
        print(f"   Shortcut check, terms the model leans on most: {', '.join(m['top_terms'])}")
        report_all[task] = m
        spec = export_sklearn(vecs, heads, task, thresholds=thresholds, chunked=(task == "content" and OPT.chunk), meta={
            "trained": time.strftime("%Y-%m-%d"), "metrics": {k: v for k, v in m.items() if k != "per_family_at_threshold"},
            "options": report_all["options"],
            "warning": "Baseline on synthetic attacks and partly real benign data. Not evidence of real-world performance; see independent benchmark results."})
        (models / f"{task}.json").write_text(json.dumps(spec), encoding="utf-8")
    (models / "baseline_report.json").write_text(json.dumps(report_all, indent=2), encoding="utf-8")
    print(f"\nModels and report saved to {models}/")


if __name__ == "__main__":
    main()

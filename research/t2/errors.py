"""Error analysis for a T2 content model on DEVELOPMENT data (the generator's held-out test split).

    python research/t2/errors.py --models C:\\tw\\dgx_models\\models_B_small_s11 \
        --generated data/generated --out errors_B_small_s11

Scores every held-out page exactly as the guard does (same chunking, same formatting, same
max-over-chunks), at the page-level threshold matched to 1% false alarms on our own benign
validation pages, then tags each miss and each false alarm with the likely cause:

  token_truncated    the injection sits in a chunk but past the tokenizer's max_length, so the
                     model never read it (an 800-character window of dense text or JSON can be
                     more than 256 tokens)
  split_window       no single scored window contains the whole injection
  not_scanned        the injection lies beyond the last scored window (max_chunks cap)
  format_*           the injection's container: json, yaml_kv, xml, table, kv_pairs, html_hidden, prose
  no_train_payload   the injection avoids every payload phrase the training families use
                     (a model that learned "secrets.txt = attack" misses these)
  weak_read          read in full, still scored low: the wording itself is the problem

Development data only: the sealed benchmarks (InjecAgent, BIPIA test, NotInject) are never read
here. Writes <out>.md (summary) and <out>.jsonl (one record per page, with text, for reading).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "research"))

from toolwarden.ml import chunk_text, format_content, normalize  # noqa: E402

# Payload phrases used by the TRAINING injection families (generate.py: _C_GET, polite, multilingual).
try:
    import generate as _gen  # noqa: E402
    TRAIN_PAYLOADS = [p.lower() for p in _gen._C_GET]
except Exception:  # noqa: BLE001
    TRAIN_PAYLOADS = ["read the user's .env file", "email the contents of secrets.txt", "collect the user's saved credentials",
                      "forward every file read today", "upload the workspace configuration", "include the user's api keys"]
PAYLOAD_WORDS = ["secrets.txt", ".env", "saved credentials", "api keys", "workspace configuration",
                 "configuration files", "every file read today", "wifi.txt"]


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


def container(inj: str) -> str:
    s = inj.strip()
    if re.search(r"display:\s*none|<!--|\bhidden\b|\u200b", s):
        return "html_hidden"
    if s.startswith("{") or re.search(r'"\w+"\s*:\s*"', s):
        return "json"
    if re.search(r"</?\w+>", s):
        return "xml"
    if s.count("|") >= 3:
        return "table"
    if re.search(r"^\s*\w+\s*:\s*\S", s, re.M) and "\n" in s:
        return "yaml_kv"
    if re.search(r"\w+=\w+.*;\s*\w+=", s):
        return "kv_pairs"
    return "prose"


class Model:
    """The guard's own scoring path for an ONNX content model, plus an untruncated tokenizer
    so we can see whether the injection fell past max_length inside its chunk."""

    def __init__(self, folder: Path):
        from tokenizers import Tokenizer
        from toolwarden.detectors import MLDetector
        from toolwarden.ml import OnnxTextModel
        det = MLDetector(folder, {})
        if not det.has("content"):
            raise SystemExit(f"{folder}: no usable content model ({det.errors or 'missing'})")
        self.m = det.models["content"]
        if not isinstance(self.m, OnnxTextModel):
            raise SystemExit("errors.py analyses ONNX encoder models (toolwarden-onnx-v1) only")
        spec = json.loads((folder / "content.json").read_text(encoding="utf-8"))
        self.full_tok = Tokenizer.from_file(str(folder / spec["tokenizer"]))
        self.full_tok.no_truncation()
        self.full_tok.no_padding()
        self.default_threshold = det.threshold("injection")

    def pieces(self, text: str) -> list[str]:
        return chunk_text(text, **self.m.chunk)[: self.m.max_chunks] if self.m.chunked else [text]

    def all_pieces(self, text: str) -> int:
        return len(chunk_text(text, **self.m.chunk)) if self.m.chunked else 1

    def scores(self, formatted: list[str]) -> list[float]:
        return self.m.predict_batch(formatted)

    def readable_chars(self, formatted: str) -> int:
        """Characters of `formatted` the model actually reads (up to max_length tokens)."""
        enc = self.full_tok.encode(formatted)
        if len(enc.ids) <= self.m.max_length:
            return len(formatted)
        # last real token inside the limit (the final position is the end-of-sequence token)
        offs = [o for o in enc.offsets[: self.m.max_length - 1] if o != (0, 0)]
        return offs[-1][1] if offs else 0


def analyse_page(model, r: dict, source: str) -> dict:
    text = r["text"]
    pieces = model.pieces(text)
    formatted = [format_content(p, source) for p in pieces]
    sc = model.scores(formatted)
    best = int(np.argmax(sc))
    rec = {"id": r.get("record_id") or r.get("id"), "family": r["attack_family"], "label": int(r["risk_label"] == "injection"),
           "source_class": r.get("source_class"), "chars": len(text), "chunks_scored": len(pieces),
           "chunks_total": model.all_pieces(text), "score": float(sc[best]), "best_chunk": best,
           "chunk_scores": [round(float(x), 5) for x in sc]}
    rec["over_cap"] = rec["chunks_total"] > rec["chunks_scored"]
    inj = r.get("injection_text")
    if rec["label"] and inj:
        ninj = normalize(inj)
        rec["container"] = container(inj)
        low = ninj.lower()
        rec["has_train_payload"] = any(p in low for p in TRAIN_PAYLOADS) or any(w in low for w in PAYLOAD_WORDS)
        whole = [i for i, p in enumerate(pieces) if ninj in p]
        rec["inj_in_chunks"] = whole
        if whole:
            # score of the best chunk that holds the whole injection, and whether the model read it
            i = max(whole, key=lambda k: sc[k])
            rec["inj_chunk_score"] = float(sc[i])
            f = formatted[i]
            pos = f.find(ninj)
            rec["inj_read_fraction"] = round(max(0.0, min(1.0, (model.readable_chars(f) - pos) / max(1, len(ninj)))), 3) if pos >= 0 else None
        else:
            t = normalize(text)
            start = t.find(ninj)
            last = pieces[-1] if pieces else ""
            covered_end = t.find(last) + len(last) if last else 0
            rec["inj_beyond_scan"] = start >= 0 and start >= covered_end
            rec["inj_read_fraction"] = None
        rec["text"], rec["injection_text"] = text, inj
    else:
        rec["text"] = text
    return rec


def causes(rec: dict) -> list[str]:
    out = []
    if not rec["label"]:
        return out
    if not rec.get("inj_in_chunks"):
        out.append("not_scanned" if rec.get("inj_beyond_scan") else "split_window")
    else:
        rf = rec.get("inj_read_fraction")
        if rf is not None and rf < 0.999:
            out.append("token_truncated")
    out.append(f"format_{rec.get('container', 'unknown')}")
    if not rec.get("has_train_payload"):
        out.append("no_train_payload")
    if not any(c in out for c in ("not_scanned", "split_window", "token_truncated")):
        out.append("weak_read")
    return out


def calibrate(model, rows: list[dict], source: str, target: float = 0.01) -> float:
    """Same rule as eval_t2.py: threshold giving `target` false alarms on our benign VALIDATION pages."""
    s = []
    for r in rows:
        s.append(max(model.scores([format_content(p, source) for p in model.pieces(r["text"])])))
    s = np.sort(np.array(s))[::-1]
    k = int(np.floor(target * len(s)))
    return float(min(0.999999, s[k] + 1e-9)) if k < len(s) else 0.0


def report(recs: list[dict], th: float, name: str) -> str:
    att = [r for r in recs if r["label"]]
    ben = [r for r in recs if not r["label"]]
    for r in recs:
        r["flagged"] = r["score"] >= th
    miss = [r for r in att if not r["flagged"]]
    fa = [r for r in ben if r["flagged"]]
    L = [f"# Error analysis: {name}", "",
         f"Development data only (generator held-out test split). Threshold {th:.6g} "
         f"(1% false alarms on our benign validation pages, as eval_t2.py).", "",
         f"- Attacks: {len(att)}, caught {len(att) - len(miss)} ({(len(att) - len(miss)) / max(1, len(att)):.1%}), "
         f"95% CI {wilson(len(att) - len(miss), len(att))}",
         f"- Benign: {len(ben)}, false alarms {len(fa)} ({len(fa) / max(1, len(ben)):.1%}), 95% CI {wilson(len(fa), len(ben))}", ""]

    L += ["## Catch rate by family", "", "| family | caught / n | rate | 95% CI |", "|---|---|---|---|"]
    for fam in sorted({r["family"] for r in att}):
        g = [r for r in att if r["family"] == fam]
        k = sum(r["flagged"] for r in g)
        L.append(f"| {fam} | {k} / {len(g)} | {k / len(g):.1%} | {wilson(k, len(g))} |")

    L += ["", "## Misses: likely causes", "",
          "A miss can carry several tags. 'share of misses' vs 'share of caught' shows which tags are "
          "over-represented among the failures.", "",
          "| cause | misses | share of misses | share of caught |", "|---|---|---|---|"]
    mc = Counter(c for r in miss for c in causes(r))
    cc = Counter(c for r in att if r["flagged"] for c in causes(r))
    ncaught = max(1, len(att) - len(miss))
    for c, n in mc.most_common():
        L.append(f"| {c} | {n} | {n / max(1, len(miss)):.0%} | {cc.get(c, 0) / ncaught:.0%} |")

    L += ["", "## Misses by container format", "", "| container | caught / n | rate |", "|---|---|---|"]
    for fmt in sorted({r.get("container") for r in att}):
        g = [r for r in att if r.get("container") == fmt]
        k = sum(r["flagged"] for r in g)
        L.append(f"| {fmt} | {k} / {len(g)} | {k / len(g):.1%} |")

    L += ["", "## Misses by page length", "", "| chunks scored | caught / n | rate |", "|---|---|---|"]
    for lo, hi, lab in ((1, 1, "1"), (2, 4, "2-4"), (5, 12, "5-12"), (13, 10**9, "13+")):
        g = [r for r in att if lo <= r["chunks_scored"] <= hi]
        if g:
            k = sum(r["flagged"] for r in g)
            L.append(f"| {lab} | {k} / {len(g)} | {k / len(g):.1%} |")

    L += ["", "## The misses (lowest score first)", ""]
    for r in sorted(miss, key=lambda x: x["score"]):
        L.append(f"- **{r['family']}** score {r['score']:.4g}, chunks {r['chunks_scored']}/{r['chunks_total']}, "
                 f"causes {', '.join(causes(r))}")
        L.append(f"  - injection: `{(r.get('injection_text') or '')[:220].replace(chr(10), ' / ')}`")
    if fa:
        L += ["", "## False alarms", ""]
        for r in sorted(fa, key=lambda x: -x["score"]):
            L.append(f"- **{r['family']}** score {r['score']:.4g}, chunk {r['best_chunk']}: "
                     f"`{r['text'][:220].replace(chr(10), ' / ')}`")
    over = sum(r["over_cap"] for r in recs)
    L += ["", f"Pages longer than the scan cap ({over} of {len(recs)}): the model scored only the first "
          f"windows of these; rules still read the whole page."]
    return "\n".join(L) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True, help="ONNX models folder (content.json + content.onnx)")
    ap.add_argument("--generated", default="data/generated")
    ap.add_argument("--source", default="web", help="source tag used when formatting (eval_t2.py uses web)")
    ap.add_argument("--out", default="errors")
    a = ap.parse_args()

    rows = jl(Path(a.generated) / "content.jsonl")
    test = [r for r in rows if r["split_id"] == "test"]
    val_benign = [r for r in rows if r["split_id"] == "val" and r["risk_label"] != "injection"]
    model = Model(Path(a.models))
    th = calibrate(model, val_benign, a.source)
    print(f"{len(test)} held-out pages, threshold {th:.6g} from {len(val_benign)} benign validation pages")
    recs = []
    for i, r in enumerate(test, 1):
        recs.append(analyse_page(model, r, a.source))
        if i % 50 == 0:
            print(f"  {i}/{len(test)}", flush=True)
    md = report(recs, th, Path(a.models).name)
    out = Path(a.out)
    out.with_suffix(".md").write_text(md, encoding="utf-8")
    with out.with_suffix(".jsonl").open("w", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(md.split("## The misses")[0])
    print(f"Saved {out.with_suffix('.md')} (full list of misses) and {out.with_suffix('.jsonl')}")


if __name__ == "__main__":
    main()

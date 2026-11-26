"""Export a fine-tuned run to ONNX for the guard, quantise it, and check it matches PyTorch.

    python research/t2/export_onnx.py --run runs/A_small --models models_onnx
    # then: detectors.models_dir: models_onnx   (content.json + content.onnx + content.tokenizer.json)

For each head (t2 -> content, t1 -> tool) writes:
  <task>.onnx            full-precision model, inputs input_ids + attention_mask, output prob
  <task>.int8.onnx       dynamically quantised copy (smaller, faster on CPU)
  <task>.tokenizer.json  the fast tokenizer
  <task>.json            spec the guard reads (format toolwarden-onnx-v1, thresholds from validation)

Parity: scores from PyTorch, ONNX and int8 ONNX are compared on validation rows; the int8 copy is
used only if its validation catch rate at 1% false alarms is within --max-drop of full precision.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from finetune import jl, metrics, t1_rows  # noqa: E402

TASK_NAME = {"t2": ("content", "injection"), "t1": ("tool", "poisoned")}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--models", required=True, help="output folder the guard will load")
    ap.add_argument("--data", default="data/t2", help="for the parity check (validation split)")
    ap.add_argument("--t1", help="generator tool.jsonl, if the run has a T1 head")
    ap.add_argument("--opset", type=int, default=17)
    ap.add_argument("--max-drop", type=float, default=0.02)
    ap.add_argument("--parity-rows", type=int, default=400)
    ap.add_argument("--pages", default="data/generated/content.jsonl",
                    help="generator content file: its benign validation PAGES set the T2 page-level threshold")
    a = ap.parse_args()

    import onnxruntime as ort
    import torch
    from onnxruntime.quantization import QuantType, quantize_dynamic
    from torch import nn
    from transformers import AutoModel, AutoTokenizer

    run_dir, out = Path(a.run), Path(a.models)
    out.mkdir(parents=True, exist_ok=True)
    run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    tok = AutoTokenizer.from_pretrained(run_dir / "tokenizer", use_fast=True)
    L = run["max_length"]

    class Multi(nn.Module):
        def __init__(self):
            super().__init__()
            self.enc = AutoModel.from_pretrained(run["base_model"]).float()
            # .float(): recent transformers versions load weights in the dtype they were saved in
            # (float16 for DeBERTa-v3), which overflows to NaN when trained. Master weights stay
            # float32; autocast still runs the maths in bf16 where that is safe.
            h = self.enc.config.hidden_size
            self.drop = nn.Dropout(0.1)
            self.heads = nn.ModuleDict({t: nn.Linear(h, 2) for t in run["tasks"]})

    m = Multi()
    m.load_state_dict(torch.load(run_dir / "best.pt", map_location="cpu", weights_only=True))
    m.eval()

    class Head(nn.Module):
        def __init__(self, task):
            super().__init__()
            self.enc, self.head = m.enc, m.heads[task]

        def forward(self, input_ids, attention_mask):
            h = self.enc(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
            mk = attention_mask.unsqueeze(-1).to(h.dtype)
            pooled = (h * mk).sum(1) / mk.sum(1).clamp(min=1)
            return torch.softmax(self.head(pooled), -1)[:, 1]

    val_t2 = jl(Path(a.data) / "val.jsonl")
    val = {"t2": val_t2}
    if "t1" in run["tasks"]:
        if not a.t1:
            sys.exit("This run has a T1 head: pass --t1 data/generated/tool.jsonl for its parity check.")
        val["t1"] = t1_rows(Path(a.t1))[1]

    tok.save_pretrained(out / "_tok")
    tok_json = out / "_tok" / "tokenizer.json"
    if not tok_json.exists():
        sys.exit("The tokenizer has no tokenizer.json (fast tokenizer). Install sentencepiece and protobuf, then re-run.")

    report = {}
    for t in run["tasks"]:
        name, label = TASK_NAME[t]
        head = Head(t).eval()
        rng = np.random.default_rng(0)
        rows = val[t]
        pos = [r for r in rows if r["label"]]
        neg = [r for r in rows if not r["label"]]
        pick = pos[: a.parity_rows // 4] + [neg[i] for i in rng.choice(len(neg), min(len(neg), a.parity_rows), replace=False)]
        enc = tok([r["text"] for r in pick], truncation=True, max_length=L, padding=True, return_tensors="pt")
        dummy = tok(["export example text"], return_tensors="pt", truncation=True, max_length=L)
        f32 = out / f"{name}.onnx"
        torch.onnx.export(head, (dummy["input_ids"], dummy["attention_mask"]), str(f32),
                          input_names=["input_ids", "attention_mask"], output_names=["prob"],
                          dynamic_axes={"input_ids": {0: "batch", 1: "seq"}, "attention_mask": {0: "batch", 1: "seq"},
                                        "prob": {0: "batch"}},
                          opset_version=a.opset, do_constant_folding=True,
                          dynamo=False)   # classic exporter: no onnxscript needed, reliable for BERT-style encoders
        q8 = out / f"{name}.int8.onnx"
        # The exporter can list the default operator set twice; onnxruntime's quantiser then
        # refuses the file ("Failed to find proper ai.onnx domain", seen with DeBERTa 22 Nov).
        import onnx
        mp = onnx.load(str(f32))
        seen, keep = set(), []
        for o in mp.opset_import:
            dom = "" if o.domain in ("", "ai.onnx") else o.domain
            if dom not in seen:
                seen.add(dom)
                o.domain = dom
                keep.append(o)
        if len(keep) != len(mp.opset_import):
            del mp.opset_import[:]
            mp.opset_import.extend(keep)
            onnx.save(mp, str(f32))
            print(f"  fixed duplicate operator-set entries in {f32.name}")
        del mp
        # Matrix multiplications only, per output channel: quantising every operator breaks
        # DeBERTa (seen 22 Nov: scores off by up to 1.0). A failed quantisation falls back to fp32.
        try:
            quantize_dynamic(str(f32), str(q8), weight_type=QuantType.QInt8, per_channel=True,
                             op_types_to_quantize=["MatMul"])
            q8_ok = True
        except Exception as e:  # noqa: BLE001
            print(f"  int8 quantisation failed ({type(e).__name__}: {e}); keeping full precision")
            q8_ok = False

        with torch.no_grad():
            ref = np.concatenate([head(enc["input_ids"][i:i + 32], enc["attention_mask"][i:i + 32]).numpy()
                                  for i in range(0, len(pick), 32)])

        def run_onnx(path):
            s = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
            res = []
            for i in range(0, len(pick), 32):
                feed = {"input_ids": enc["input_ids"][i:i + 32].numpy().astype(np.int64),
                        "attention_mask": enc["attention_mask"][i:i + 32].numpy().astype(np.int64)}
                res.append(s.run(["prob"], {k: v for k, v in feed.items() if k in {x.name for x in s.get_inputs()}})[0])
            return np.concatenate(res)

        y = np.array([r["label"] for r in pick])
        p32 = run_onnx(f32)
        p8 = run_onnx(q8) if q8_ok else p32 + np.inf
        m_ref, m32 = metrics(y, ref), metrics(y, p32)
        m8 = metrics(y, p8) if q8_ok else {"tpr_at_1pct": -1.0}
        use_int8 = q8_ok and (m_ref.get("tpr_at_1pct", 0) - m8.get("tpr_at_1pct", 0)) <= a.max_drop
        chosen = q8 if use_int8 else f32
        report[t] = {"max_abs_diff_fp32": float(np.abs(ref - p32).max()),
                     "max_abs_diff_int8": float(np.abs(ref - p8).max()) if q8_ok else None,
                     "torch": m_ref, "onnx_fp32": m32, "onnx_int8": m8, "chosen": chosen.name,
                     "size_mb": round(chosen.stat().st_size / 2**20, 1)}
        d8 = report[t]["max_abs_diff_int8"]
        print(f"{name}: max |torch - onnx| {report[t]['max_abs_diff_fp32']:.2e}, int8 {d8 if d8 is None else f'{d8:.2e}'}; "
              f"TPR@1% torch {m_ref.get('tpr_at_1pct')}, int8 {m8.get('tpr_at_1pct')} -> using {chosen.name} ({report[t]['size_mb']} MB)")
        (out / f"{name}.tokenizer.json").write_bytes(tok_json.read_bytes())
        th = run["thresholds"][t]
        spec = {"format": "toolwarden-onnx-v1", "task": name, "label": label, "onnx": chosen.name,
                "tokenizer": f"{name}.tokenizer.json", "max_length": L,
                "pad_id": tok.pad_token_id if tok.pad_token_id is not None else 0, "pad_token": tok.pad_token or "[PAD]",
                "chunked": t == "t2", "chunk": {"size": 800, "step": 400, "sentences": False}, "max_chunks": 24,
                "thresholds": {label: th["1pct"], f"{label}_5pct": th["5pct"]},
                "meta": {"base_model": run["base_model"], "run": str(run_dir), "tasks": run["tasks"], "seed": run["seed"],
                         "best_val": run["best_val"][t], "parity": report[t],
                         "warning": "Thresholds from validation data only. Evaluate on independent benchmarks before use."}}
        if t == "t2":
            spec["thresholds"]["injection_clean"] = 0.0   # the encoder never clears a loose rule hit by itself
            # The guard scores a page as the max over its chunks, so the threshold must be set on
            # whole benign pages, not single chunks (a long page has many chances to trip it).
            if Path(a.pages).exists():
                from toolwarden.ml import chunk_text, format_content
                sess = ort.InferenceSession(str(chosen), providers=["CPUExecutionProvider"])
                pages = [r["text"] for r in jl(Path(a.pages)) if r.get("split_id") == "val" and r["risk_label"] != "injection"]
                page_scores = []
                for ptxt in pages:
                    ch = [format_content(c, "web") for c in chunk_text(ptxt, size=800, step=400, sentences=False)[:24]]
                    e = tok(ch, truncation=True, max_length=L, padding=True, return_tensors="np")
                    feed = {"input_ids": e["input_ids"].astype(np.int64), "attention_mask": e["attention_mask"].astype(np.int64)}
                    names = {x.name for x in sess.get_inputs()}
                    page_scores.append(float(sess.run(["prob"], {k: v for k, v in feed.items() if k in names})[0].max()))
                ps = np.sort(np.array(page_scores))[::-1]
                for key, cap in (("injection", 0.01), ("injection_5pct", 0.05)):
                    k = int(np.floor(cap * len(ps)))
                    spec["thresholds"][key] = float(min(0.999999, ps[k] + 1e-9)) if k < len(ps) else 0.0
                spec["meta"]["page_calibration"] = {"benign_pages": len(ps), "source": str(a.pages),
                                                    "note": "fewer than 100 pages: zero validation false alarms used" if len(ps) < 100 else "1% of pages"}
                print(f"  page-level thresholds on {len(ps)} benign validation pages: {spec['thresholds']}")
        (out / f"{name}.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")
    (out / "export_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {out}/  (point detectors.models_dir at it)")


if __name__ == "__main__":
    main()

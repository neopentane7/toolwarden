"""Fine-tune a small encoder for T2 (experiment A) or T1+T2 with a shared encoder (experiment B).

    # 2-minute check on any machine (catches errors before GPU time):
    python research/t2/finetune.py --model nreimers/MiniLM-L6-H384-uncased --data data/t2 --smoke --out runs/smoke

    # Experiment A: T2 only
    python research/t2/finetune.py --model microsoft/deberta-v3-small --data data/t2 --out runs/A_small
    # Experiment B: T1 + T2, one shared encoder
    python research/t2/finetune.py --model microsoft/deberta-v3-small --data data/t2 \
        --t1 data/generated/tool.jsonl --out runs/B_small

Same seed, data, validation split and budget for A and B (the Day 4 gate). Model selection and the
threshold use the validation split only; test benchmarks are never read here.

Saves runs/<name>/best.pt (PyTorch weights: trusted research machines only, never loaded by the
guard), tokenizer/, and run.json (settings, per-epoch validation metrics, calibrated thresholds).
Export with research/t2/export_onnx.py; the guard loads only the exported ONNX files.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def t1_rows(path: Path) -> tuple[list[dict], list[dict]]:
    from toolwarden.ml import format_tool
    tr, va = [], []
    for r in jl(path):
        if r["split_id"] == "test":
            continue
        row = {"text": format_tool(r["tool_name"], r["tool_description"], r["input_schema"]),
               "label": int(r["risk_label"] == "poisoned"), "task": "t1"}
        (va if r["split_id"] == "val" else tr).append(row)
    return tr, va


def metrics(y: np.ndarray, s: np.ndarray) -> dict:
    from sklearn.metrics import roc_auc_score, roc_curve
    if len(set(y.tolist())) < 2:
        return {"n": int(len(y))}
    fpr, tpr, thr = roc_curve(y, s)
    out = {"n": int(len(y)), "attacks": int(y.sum()), "auc": float(roc_auc_score(y, s))}
    for name, cap in (("1pct", 0.01), ("5pct", 0.05)):
        ok = fpr <= cap
        out[f"tpr_at_{name}"] = float(tpr[ok].max()) if ok.any() else 0.0
        neg = np.sort(s[y == 0])[::-1]
        k = int(math.floor(cap * len(neg)))
        out[f"threshold_{name}"] = float(min(0.999, neg[k] + 1e-6)) if k < len(neg) else 0.0
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, help="hub name or local folder of the pretrained encoder")
    ap.add_argument("--data", default="data/t2")
    ap.add_argument("--t1", help="generator tool.jsonl: adds the T1 head (experiment B)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--batch-size", type=int, default=16)
    ap.add_argument("--grad-accum", type=int, default=2)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--epochs", type=int, default=4)
    ap.add_argument("--patience", type=int, default=2, help="epochs without improvement before stopping")
    ap.add_argument("--warmup", type=float, default=0.06)
    ap.add_argument("--precision", choices=["auto", "bf16", "fp16", "fp32"], default="auto")
    ap.add_argument("--grad-checkpointing", action="store_true")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--smoke", action="store_true", help="tiny run on CPU or GPU to check the pipeline")
    ap.add_argument("--teacher", help="distillation: a finished run folder (best.pt + run.json + tokenizer/) whose "
                                      "soft scores the student also learns from; same data, same evaluation")
    ap.add_argument("--alpha", type=float, default=0.5, help="distillation: weight of the hard-label loss (rest: teacher)")
    ap.add_argument("--temperature", type=float, default=2.0, help="distillation: softmax temperature for both models")
    a = ap.parse_args()

    import torch
    from torch import nn
    from transformers import AutoModel, AutoTokenizer, get_linear_schedule_with_warmup

    random.seed(a.seed)
    np.random.seed(a.seed)
    torch.manual_seed(a.seed)
    dev = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    prec = a.precision
    if prec == "auto":
        prec = "bf16" if dev.type == "cuda" and torch.cuda.is_bf16_supported() else ("fp16" if dev.type == "cuda" else "fp32")
    amp_dtype = {"bf16": torch.bfloat16, "fp16": torch.float16}.get(prec)

    data = Path(a.data)
    train = {"t2": jl(data / "train.jsonl")}
    val = {"t2": jl(data / "val.jsonl")}
    if a.t1:
        train["t1"], val["t1"] = t1_rows(Path(a.t1))
    if a.smoke:
        rng = random.Random(a.seed)
        for d in (train, val):
            for t in d:
                pos = [r for r in d[t] if r["label"]][:32]
                neg = [r for r in d[t] if not r["label"]][:96]
                d[t] = pos + neg
                rng.shuffle(d[t])
        a.epochs, a.max_length, a.batch_size, a.grad_accum = 1, 64, 8, 1
    tasks = sorted(train)
    for t in tasks:
        print(f"{t}: train {len(train[t])} ({sum(r['label'] for r in train[t])} attacks), "
              f"val {len(val[t])} ({sum(r['label'] for r in val[t])} attacks)")

    tok = AutoTokenizer.from_pretrained(a.model, use_fast=True)

    class Multi(nn.Module):
        def __init__(self):
            super().__init__()
            self.enc = AutoModel.from_pretrained(a.model).float()
            # .float(): recent transformers versions load weights in the dtype they were saved in
            # (float16 for DeBERTa-v3), which overflows to NaN when trained. Master weights stay
            # float32; autocast still runs the maths in bf16 where that is safe.
            if a.grad_checkpointing:
                self.enc.gradient_checkpointing_enable()
            h = self.enc.config.hidden_size
            self.drop = nn.Dropout(0.1)
            self.heads = nn.ModuleDict({t: nn.Linear(h, 2) for t in tasks})

        def forward(self, input_ids, attention_mask, task):
            out = self.enc(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
            m = attention_mask.unsqueeze(-1).to(out.dtype)
            pooled = (out * m).sum(1) / m.sum(1).clamp(min=1)
            return self.heads[task](self.drop(pooled))

    model = Multi().to(dev)

    teacher, t_tok, t_run, distill = None, None, None, None
    if a.teacher:
        import hashlib
        td = Path(a.teacher)
        t_run = json.loads((td / "run.json").read_text(encoding="utf-8"))
        missing = set(tasks) - set(t_run["tasks"])
        if missing:
            sys.exit(f"teacher {td} has no head for {sorted(missing)}; it cannot teach this student")
        t_tok = AutoTokenizer.from_pretrained(td / "tokenizer", use_fast=True)

        class TeacherNet(nn.Module):
            def __init__(self):
                super().__init__()
                self.enc = AutoModel.from_pretrained(t_run["base_model"]).float()
                h = self.enc.config.hidden_size
                self.drop = nn.Dropout(0.1)
                self.heads = nn.ModuleDict({tt: nn.Linear(h, 2) for tt in t_run["tasks"]})

            def forward(self, input_ids, attention_mask, task):
                out = self.enc(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
                m = attention_mask.unsqueeze(-1).to(out.dtype)
                return self.heads[task]((out * m).sum(1) / m.sum(1).clamp(min=1))
        teacher = TeacherNet()
        teacher.load_state_dict(torch.load(td / "best.pt", map_location="cpu", weights_only=True))
        teacher = teacher.to(dev).eval()
        for p_ in teacher.parameters():
            p_.requires_grad_(False)
        distill = {"teacher_run": str(td), "teacher_base_model": t_run["base_model"],
                   "teacher_checkpoint_sha256": hashlib.sha256((td / "best.pt").read_bytes()).hexdigest(),
                   "alpha": a.alpha, "temperature": a.temperature, "teacher_max_length": t_run["max_length"]}
        print(f"Distilling from {td} (alpha {a.alpha}, temperature {a.temperature})")
    weights = {}
    for t in tasks:
        pos = max(1, sum(r["label"] for r in train[t]))
        neg = max(1, len(train[t]) - pos)
        weights[t] = torch.tensor([1.0, min(10.0, neg / pos)], device=dev)

    def batches(rows, shuffle):
        idx = list(range(len(rows)))
        if shuffle:
            random.shuffle(idx)
        for i in range(0, len(idx), a.batch_size):
            b = [rows[j] for j in idx[i:i + a.batch_size]]
            texts = [r["text"] for r in b]
            enc = tok(texts, truncation=True, max_length=a.max_length, padding=True, return_tensors="pt")
            yield enc["input_ids"].to(dev), enc["attention_mask"].to(dev), torch.tensor([r["label"] for r in b], device=dev), texts

    # task sampling proportional to sqrt(size), so the small T1 set is not drowned out
    sizes = {t: len(train[t]) for t in tasks}
    probs = np.array([math.sqrt(sizes[t]) for t in tasks])
    probs = probs / probs.sum()
    steps_per_epoch = max(1, sum(math.ceil(sizes[t] / a.batch_size) for t in tasks))
    opt = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=0.01)
    total = steps_per_epoch * a.epochs // a.grad_accum + 1
    sched = get_linear_schedule_with_warmup(opt, int(a.warmup * total), total)
    scaler = torch.amp.GradScaler("cuda", enabled=(prec == "fp16"))

    @torch.no_grad()
    def evaluate():
        model.eval()
        res = {}
        for t in tasks:
            scores, ys = [], []
            for ids, mask, y, _ in batches(val[t], False):
                with torch.autocast(dev.type, dtype=amp_dtype, enabled=amp_dtype is not None):
                    logits = model(ids, mask, t)
                scores += torch.softmax(logits.float(), -1)[:, 1].tolist()
                ys += y.tolist()
            res[t] = metrics(np.array(ys), np.array(scores))
        model.train()
        return res

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    history, best, bad, bad_steps = [], -1.0, 0, 0
    iters = {t: iter(()) for t in tasks}
    model.train()
    t0 = time.time()
    for ep in range(1, a.epochs + 1):
        running, n = 0.0, 0
        for step in range(steps_per_epoch):
            t = tasks[int(np.random.choice(len(tasks), p=probs))]
            try:
                ids, mask, y, texts = next(iters[t])
            except StopIteration:
                iters[t] = batches(train[t], True)
                ids, mask, y, texts = next(iters[t])
            with torch.autocast(dev.type, dtype=amp_dtype, enabled=amp_dtype is not None):
                logits = model(ids, mask, t)
            loss = nn.functional.cross_entropy(logits.float(), y, weight=weights[t])
            if teacher is not None:
                # Distillation: also match the teacher's softened scores. The teacher reads the same
                # texts with its own tokenizer; its weights never change.
                te = t_tok(texts, truncation=True, max_length=t_run["max_length"], padding=True, return_tensors="pt")
                with torch.no_grad(), torch.autocast(dev.type, dtype=amp_dtype, enabled=amp_dtype is not None):
                    t_logits = teacher(te["input_ids"].to(dev), te["attention_mask"].to(dev), t).float()
                T = a.temperature
                soft = nn.functional.kl_div(nn.functional.log_softmax(logits.float() / T, -1),
                                            nn.functional.softmax(t_logits / T, -1), reduction="batchmean") * T * T
                loss = a.alpha * loss + (1 - a.alpha) * soft
            loss = loss / a.grad_accum
            if not torch.isfinite(loss):
                # A NaN or infinite loss would poison the weights: skip this batch. DeBERTa-v3 is
                # known to overflow at reduced precision; many skips mean the run must use fp32.
                bad_steps += 1
                opt.zero_grad(set_to_none=True)
                if bad_steps > 20:
                    sys.exit(f"Stopped: {bad_steps} batches gave a NaN or infinite loss with precision {prec}. "
                             f"Re-run with --precision fp32 (and --batch-size 8 --grad-accum 4 on a 6 GB GPU).")
                continue
            scaler.scale(loss).backward()
            if (step + 1) % a.grad_accum == 0:
                scaler.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(opt)
                scaler.update()
                opt.zero_grad(set_to_none=True)
                sched.step()
            running += float(loss.detach()) * a.grad_accum
            n += 1
            if step % 200 == 0:
                print(f"  epoch {ep} step {step}/{steps_per_epoch} loss {running / max(n, 1):.4f} ({time.time() - t0:.0f}s)", flush=True)
        res = evaluate()
        sel = res["t2"].get("tpr_at_1pct", 0.0) + 1e-3 * res["t2"].get("auc", 0.0)
        history.append({"epoch": ep, "train_loss": running / max(n, 1), "val": res, "seconds": round(time.time() - t0),
                        "skipped_nonfinite_batches": bad_steps})
        print(json.dumps(history[-1]), flush=True)
        if sel > best:
            best, bad = sel, 0
            torch.save(model.state_dict(), out / "best.pt")
            tok.save_pretrained(out / "tokenizer")
            best_res = res
        else:
            bad += 1
            if bad >= a.patience:
                print(f"Early stop: no improvement for {a.patience} epochs")
                break
    run = {"base_model": a.model, "tasks": tasks, "max_length": a.max_length, "precision": prec, "device": str(dev),
           "seed": a.seed, "args": vars(a), "history": history, "best_val": best_res, "distillation": distill,
           "thresholds": {t: {"1pct": best_res[t].get("threshold_1pct"), "5pct": best_res[t].get("threshold_5pct")} for t in tasks},
           "data_manifest": json.loads((data / "manifest.json").read_text(encoding="utf-8")) if (data / "manifest.json").exists() else None,
           "warning": "Chosen on validation only. best.pt is a PyTorch file: load only on trusted research machines."}
    (out / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    print(f"\nBest validation T2: TPR@1% {best_res['t2'].get('tpr_at_1pct')}, AUC {best_res['t2'].get('auc')}")
    if "t1" in best_res:
        print(f"Best validation T1: TPR@1% {best_res['t1'].get('tpr_at_1pct')}, AUC {best_res['t1'].get('auc')}")
    print(f"Saved {out}/ (best.pt, tokenizer/, run.json)")


if __name__ == "__main__":
    main()

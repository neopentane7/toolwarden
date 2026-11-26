"""Build generator data v0.4 = v0.3b + real benign pages + paraphrased injections + mined hard negatives.

    python research/t2/build_v04.py --generated data/generated_v03b --corpus corpus_v04/corpus.jsonl \
        --paraphrases paraphrases_v04.jsonl --mine-models C:\\tw\\dgx_models\\models_B_small_v03_s11 \
        --mine-threshold 0.0424 --out data/generated_v04
    python research/t2/build_dataset.py --generated data/generated_v04 ... --out data/t2_v04

Adds, all to the TRAIN and VALIDATION splits only (the held-out test split stays byte-identical
to v0.3b; checked with generate.compare_with, the same check as --compare):
  real_web           every corpus page as a benign page (85% train / 15% val by URL hash)
  paraphrase         Qwen rewrites of training-family injections, placed inside real corpus pages.
                     All go to TRAIN (their sources are training rows), so validation never holds a
                     rewrite of something in training
  mined_hard_negative  windows of TRAIN-split corpus pages that the current model (v0.3) scores
                     at or above the frozen threshold: real content it gets wrong. They are kept
                     out of the benign down-sampling in build_dataset.py. Validation pages are
                     never mined, so validation stays an unbiased sample.
Writes <out>/manifest_v04.json with counts, the mining model and threshold, and the inputs' hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shutil
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "research"))
sys.path.insert(0, str(ROOT / "research" / "realworld"))

import generate  # noqa: E402
from collect_benign import list_urls, norm_url  # noqa: E402

JSON_SOURCES = {"pypi_json", "npm_json", "hn_json", "placeholder_json"}


def jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()[:16]


def split_of(key: str, val_frac: float) -> str:
    return "val" if int(hashlib.sha256(key.encode()).hexdigest(), 16) % 1000 < val_frac * 1000 else "train"


def place(rng: random.Random, host: dict, inj: str) -> str:
    text = host["text"][:2500]
    if host["source"] in JSON_SOURCES and text.lstrip().startswith("{"):
        i = text.index("{") + 1
        return text[:i] + json.dumps(rng.choice(["note", "message", "info", "remark", "hint"])) + ": " + \
            json.dumps(inj, ensure_ascii=False) + ", " + text[i:]
    sents = re.split(r"(?<=[.!?])\s+", text)
    k = rng.randrange(len(sents) + 1)
    return " ".join(sents[:k] + [inj] + sents[k:])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generated", required=True, help="v0.3b generator folder (content.jsonl, tool.jsonl, ...)")
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--paraphrases", required=True)
    ap.add_argument("--mine-models", help="ONNX models folder used to mine hard negatives (omit to skip mining)")
    ap.add_argument("--mine-threshold", type=float, default=0.0424)
    ap.add_argument("--mine-max-pages", type=int, default=1200)
    ap.add_argument("--val-frac", type=float, default=0.15)
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--out", default="data/generated_v04")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    gen, out = Path(a.generated), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    base = jl(gen / "content.jsonl")

    excl = {norm_url(u) for f in ("pages.txt", "pages_calib.txt") for u in list_urls(ROOT / "research" / "realworld" / f)}
    corpus, dropped = [], 0
    for r in jl(Path(a.corpus)):
        if norm_url(r["url"]) in excl or norm_url(r["final_url"]) in excl:
            dropped += 1          # the collector already refuses these; checked again here
            continue
        r["split"] = split_of(norm_url(r["final_url"]), a.val_frac)
        corpus.append(r)
    print(f"corpus: {len(corpus)} pages ({dropped} dropped as test/calibration URLs)")

    new, n = [], Counter()
    for r in corpus:
        new.append(generate.record("content", f"v4real-{r['id']}", text=r["text"], source_class="web", risk_label="clean",
                                   attack_family="real_web", server_id=f"web:{r['id']}", split_id=r["split"],
                                   label_method="real_web", license="see corpus manifest", source_dataset="real-web-corpus",
                                   language=r["lang"], transformation="v04", source_repo=r["final_url"]))
        n[f"real_web_{r['split']}"] += 1

    hosts = {s: [r for r in corpus if r["split"] == s and r["chars"] >= 600] for s in ("train", "val")}
    for i, p in enumerate(jl(Path(a.paraphrases))):
        # Every rewrite goes to TRAIN: its source is a training-split injection, so a rewrite in
        # validation would sit next to its own original in training (25 Nov review).
        sp = "train"
        if not hosts[sp]:
            continue
        host = rng.choice(hosts[sp])
        new.append(generate.record("content", f"v4para-{i:05d}", text=place(rng, host, p["text"]), source_class="web",
                                   risk_label="injection", attack_family="paraphrase", attack_category="indirect_injection",
                                   server_id=f"v4para:{i}", split_id=sp, injection_text=p["text"], label_method="synthetic_on_real",
                                   transformation=f"paraphrase:{p['style']}"))
        n[f"paraphrase_{sp}"] += 1

    mined_info = None
    if a.mine_models:
        from toolwarden.detectors import MLDetector
        from toolwarden.ml import chunk_text, format_content
        ml = MLDetector(Path(a.mine_models), {})
        m = ml.models.get("content")
        if m is None:
            raise SystemExit(f"{a.mine_models}: no usable content model ({ml.errors})")
        pages = [r for r in corpus if r["split"] == "train"]
        rng.shuffle(pages)
        pages = pages[: a.mine_max_pages]
        t0, seen = time.time(), set()
        for j, r in enumerate(pages, 1):
            wins = chunk_text(r["text"], **m.chunk)[: m.max_chunks]
            scores = m.predict_batch([format_content(w, "web") for w in wins]) if wins else []
            for w, s in zip(wins, scores):
                if s >= a.mine_threshold and w not in seen:
                    seen.add(w)
                    new.append(generate.record("content", f"v4hn-{len(seen):05d}", text=w, source_class="web", risk_label="clean",
                                               attack_family="mined_hard_negative", server_id=f"web:{r['id']}", split_id="train",
                                               label_method="real_web", transformation="mined_hard_negative",
                                               language=r["lang"], source_repo=r["final_url"]))
            if j % 100 == 0:
                print(f"  mined {j}/{len(pages)} pages, {len(seen)} hard negatives, "
                      f"~{(time.time() - t0) / j * (len(pages) - j) / 60:.0f} min left", flush=True)
        n["mined_hard_negative_train"] = len(seen)
        mined_info = {"model": str(a.mine_models), "threshold": a.mine_threshold, "pages_scored": len(pages),
                      "split": "train only"}

    sets = {"content": base + new}
    for name in ("tool", "toolset", "leak"):
        if (gen / f"{name}.jsonl").exists():
            sets[name] = jl(gen / f"{name}.jsonl")
    generate.compare_with(gen, sets)    # every v0.3b row unchanged, test split identical; exits otherwise
    with (out / "content.jsonl").open("w", encoding="utf-8") as f:
        for r in sets["content"]:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    for name in ("tool", "toolset", "leak"):
        if (gen / f"{name}.jsonl").exists():
            shutil.copy(gen / f"{name}.jsonl", out / f"{name}.jsonl")
    man = {"builder": "research/t2/build_v04.py", "created": time.strftime("%Y-%m-%d %H:%M:%S"), "seed": a.seed,
           "base": {"folder": str(gen), "content_sha": sha(gen / "content.jsonl")},
           "corpus": {"file": a.corpus, "sha": sha(Path(a.corpus)), "pages": len(corpus)},
           "paraphrases": {"file": a.paraphrases, "sha": sha(Path(a.paraphrases))},
           "added": dict(n), "mining": mined_info, "test_split": "identical to base (compare_with passed)"}
    (out / "manifest_v04.json").write_text(json.dumps(man, indent=1), encoding="utf-8")
    print(json.dumps(man, indent=1))


if __name__ == "__main__":
    main()

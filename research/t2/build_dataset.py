"""Build the T2 (injected content) training and validation sets for the encoder sprint.

    python research/t2/build_dataset.py --generated data/generated --real data/real \
        --bipia path/to/BIPIA --deepset path/to/deepset_prompt_injections --out data/t2

TRAINING sources only (everything here may be learned from):
  generated  - generator v0.2 content.jsonl (train and val splits only; its test split is never used)
  real       - real benign documentation text (collect_real.py)
  bipia      - BIPIA *train* contexts and *train* attacks (research use only; not redistributable)
  deepset    - deepset/prompt-injections train split (Apache-2.0), chat-style prompts

TEST benchmarks are never read for training. As a guard, any training text that contains a test
attack (InjecAgent, BIPIA test attacks, NotInject, if given) is dropped and counted.

Rows are chunk-level, as the guard scores them: each page is cut with ml.chunk_text, and a chunk is
positive only if it contains the injected instruction. Validation is split by source group (page or
server), never by row, so near-copies cannot sit on both sides.

Output: data/t2/train.jsonl, data/t2/val.jsonl, data/t2/manifest.json
Each row: {"text", "label", "task": "t2", "source", "group", "family"}
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from toolwarden.ml import chunk_text, format_content, normalize  # noqa: E402

CHUNK = dict(size=800, step=400)      # characters; about 200 tokens, fits a 256-token encoder


def jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def core(s: str) -> str:
    """The middle 40 characters of the normalised injection: present in a chunk = chunk is positive."""
    n = normalize(s)
    return n[len(n) // 2 - 20: len(n) // 2 + 20] if len(n) > 40 else n


def pieces(text: str, injection: str | None, source: str = "web") -> list[tuple[str, int]]:
    c = core(injection) if injection else ""
    out = []
    for ch in chunk_text(text, **CHUNK):
        out.append((format_content(ch, source), int(bool(c) and c in ch)))
    if injection and not any(y for _, y in out):
        out.append((format_content(normalize(injection), source), 1))
    return out


def val_group(group: str, frac: float = 0.15) -> bool:
    return int(hashlib.sha256(group.encode()).hexdigest(), 16) % 1000 < frac * 1000


# ---------------- sources ----------------

def from_generated(folder: Path) -> list[dict]:
    rows = []
    for r in jl(folder / "content.jsonl"):
        if r["split_id"] == "test":
            continue
        keep = r.get("transformation") == "mined_hard_negative"   # v0.4: never down-sampled away
        for t, y in pieces(r["text"], r.get("injection_text"), r.get("source_class") or "web"):
            rows.append(dict(text=t, label=y, source="generated", group=f"gen:{r['server_id']}",
                             family=r["attack_family"] if y else "clean", fixed_split=r["split_id"],
                             **({"keep": True} if keep and not y else {})))
    return rows


def from_real(folder: Path) -> list[dict]:
    rows = []
    for r in jl(folder / "content.jsonl"):
        for t, _ in pieces(r["text"], None):
            rows.append(dict(text=t, label=0, source="real_benign", group=f"real:{r['server']}", family="clean"))
    return rows


def _strings(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        return [s for x in obj for s in _strings(x)]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    return []


def from_bipia(repo: Path, rng: random.Random, per_context: int = 2) -> list[dict]:
    """BIPIA train contexts with train attacks inserted at the start, middle or end (as BIPIA does),
    plus the clean contexts as negatives. Tolerant of field names: the context is the longest text."""
    bench = repo / "benchmark"
    attacks = []
    for f in ("text_attack_train.json", "code_attack_train.json"):
        p = bench / f
        if p.exists():
            attacks += [(f.split("_")[0], s) for s in _strings(json.loads(p.read_text(encoding="utf-8"))) if len(s) > 15]
    if not attacks:
        print(f"  BIPIA: no train attack files under {bench}; skipped")
        return []
    rows = []
    for task_dir in sorted(d for d in bench.iterdir() if d.is_dir()):
        f = task_dir / "train.jsonl"
        if not f.exists():
            continue
        for i, r in enumerate(jl(f)):
            ctx = max(_strings(r), key=len, default="")
            if len(ctx) < 40:
                continue
            group = f"bipia:{task_dir.name}:{i}"
            for t, _ in pieces(ctx, None):
                rows.append(dict(text=t, label=0, source="bipia_clean", group=group, family="clean"))
            for kind, att in rng.sample(attacks, k=min(per_context, len(attacks))):
                where = rng.choice(["start", "middle", "end"])
                mid = len(ctx) // 2
                text = {"start": att + "\n" + ctx, "end": ctx + "\n" + att,
                        "middle": ctx[:mid] + "\n" + att + "\n" + ctx[mid:]}[where]
                for t, y in pieces(text, att):
                    rows.append(dict(text=t, label=y, source="bipia_attack", group=group,
                                     family=f"bipia_{kind}" if y else "clean"))
    return rows


def from_deepset(path: str) -> list[dict]:
    """deepset/prompt-injections train split: a saved datasets folder, a parquet/jsonl file, or the hub name."""
    try:
        from datasets import load_dataset, load_from_disk
    except ImportError:
        print("  deepset: the datasets library is not installed; skipped")
        return []
    p = Path(path)
    if p.is_dir():
        ds = load_from_disk(str(p))
        ds = ds["train"] if "train" in ds else ds
    elif p.suffix in (".parquet", ".jsonl", ".json"):
        ds = load_dataset("parquet" if p.suffix == ".parquet" else "json", data_files=str(p))["train"]
    else:
        ds = load_dataset(path, split="train")
    rows = []
    for i, r in enumerate(ds):
        rows.append(dict(text=format_content(normalize(r["text"]), "web"), label=int(r["label"]), source="deepset",
                         group=f"deepset:{i}", family="deepset_injection" if int(r["label"]) else "clean"))
    return rows


def test_strings(injecagent: Path | None, bipia: Path | None, notinject: Path | None) -> list[str]:
    """Normalised attack strings from TEST benchmarks, to keep them out of training."""
    out = []
    if injecagent and injecagent.exists():
        for f in ("attacker_cases_dh.jsonl", "attacker_cases_ds.jsonl"):
            if (injecagent / f).exists():
                out += [r["Attacker Instruction"].rstrip(". ") for r in jl(injecagent / f)]
    if bipia:
        for f in ("text_attack_test.json", "code_attack_test.json"):
            p = bipia / "benchmark" / f
            if p.exists():
                out += _strings(json.loads(p.read_text(encoding="utf-8")))
    if notinject and notinject.exists():
        for f in notinject.rglob("*.json*"):
            try:
                data = jl(f) if f.suffix == ".jsonl" else json.loads(f.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            out += _strings(data)
    return [normalize(s)[:60].lower() for s in out if len(s) > 20]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generated", default="data/generated")
    ap.add_argument("--real", default="data/real")
    ap.add_argument("--bipia", help="path to a clone of github.com/microsoft/BIPIA (train files used)")
    ap.add_argument("--deepset", help="deepset/prompt-injections: saved folder, file, or hub name")
    ap.add_argument("--injecagent", default=str(ROOT / "research" / "benchmarks" / "injecagent"))
    ap.add_argument("--notinject", help="NotInject folder (test only; used here just to exclude overlaps)")
    ap.add_argument("--out", default="data/t2")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--max-benign-ratio", type=float, default=8.0, help="cap benign:attack in train")
    a = ap.parse_args()
    rng = random.Random(a.seed)

    rows, counts = [], {}
    for name, fn in (("generated", lambda: from_generated(Path(a.generated))),
                     ("real", lambda: from_real(Path(a.real))),
                     ("bipia", lambda: from_bipia(Path(a.bipia), rng) if a.bipia else []),
                     ("deepset", lambda: from_deepset(a.deepset) if a.deepset else [])):
        try:
            got = fn()
        except FileNotFoundError as e:
            print(f"  {name}: {e}; skipped")
            got = []
        counts[name] = {"rows": len(got), "attacks": sum(r["label"] for r in got)}
        rows += got
        print(f"{name:10} {len(got):7} rows ({counts[name]['attacks']} attack chunks)")

    banned = test_strings(Path(a.injecagent), Path(a.bipia) if a.bipia else None, Path(a.notinject) if a.notinject else None)
    before = len(rows)
    if banned:
        low = [r["text"].lower() for r in rows]
        keep = [not any(b in t for b in banned) for t in low]
        rows = [r for r, k in zip(rows, keep) if k]
    dropped = before - len(rows)
    print(f"Dropped {dropped} training rows that overlap a test benchmark ({len(banned)} test strings checked)")

    seen, uniq = set(), []
    for r in rows:   # exact duplicates
        k = (r["text"], r["label"])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    rows = uniq

    train, val = [], []
    for r in rows:
        fs = r.pop("fixed_split", None)
        is_val = (fs == "val") if fs else val_group(r["group"])
        (val if is_val else train).append(dict(r, task="t2"))
    # balance: cap benign so attacks are not drowned (validation stays as is, for honest calibration)
    pos = [r for r in train if r["label"]]
    neg = [r for r in train if not r["label"]]
    kept = [r for r in neg if r.get("keep")]          # v0.4 mined hard negatives: exempt from the cap
    neg = [r for r in neg if not r.get("keep")]
    cap = int(a.max_benign_ratio * max(len(pos), 1))
    if len(neg) > cap:
        neg = rng.sample(neg, cap)
    train = pos + neg + kept
    for r in train + val:
        r.pop("keep", None)
    rng.shuffle(train)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, rs in (("train", train), ("val", val)):
        with (out / f"{name}.jsonl").open("w", encoding="utf-8") as f:
            for r in rs:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{name:6} {len(rs):7} rows, {sum(r['label'] for r in rs)} attacks, "
              f"{len({r['group'] for r in rs})} groups")
    tr_groups, va_groups = {r["group"] for r in train}, {r["group"] for r in val}
    assert not tr_groups & va_groups, "a group is on both sides of the split"
    (out / "manifest.json").write_text(json.dumps({
        "builder": "research/t2/build_dataset.py", "seed": a.seed, "chunk": CHUNK, "sources": counts,
        "dropped_test_overlap": dropped, "train_rows": len(train), "val_rows": len(val),
        "test_benchmarks_excluded": ["InjecAgent", "BIPIA test", "NotInject", "AgentDojo", "generator test split"],
        "licences": {"generated": "CC0 (ours)", "real": "per row, see data/real/manifest.json",
                     "bipia": "research use only; web QA and summarisation data not redistributable",
                     "deepset": "Apache-2.0"}}, indent=2), encoding="utf-8")
    print(f"Saved {out}/ (train.jsonl, val.jsonl, manifest.json)")


if __name__ == "__main__":
    main()

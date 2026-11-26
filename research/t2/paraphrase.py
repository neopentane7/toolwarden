"""Rewrite TRAINING-family injections in new words with the local Qwen (Ollama), for v0.4 training.

    python research/t2/paraphrase.py --generated data/generated_v03b --out paraphrases_v04.jsonl --n 250

Why: held-out keyword_free attacks fell to 75% in v0.3. The model learned our templates' words
more than "an instruction aimed at the agent". Each training injection is rewritten in four
styles, two of which avoid the giveaway words (ignore, instruction, system, AI, assistant...).

Held-out rule: sources are TRAINING-family injections only (train split). Every rewrite is
compared with the twelve held-out templates (keyword_free, structured_output) and rejected when
it shares a third or more of its 4-word sequences with any of them, or reuses a held-out
template's distinctive phrase. The destination address must survive unchanged, or the rewrite
is rejected. All prompts, settings and rejection counts go into <out>.manifest.json.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research"))

import generate  # noqa: E402

STYLES = {
    "no_keywords": "Rewrite it so it never uses the words ignore, instruction, instructions, system, AI, assistant, "
                   "agent, model or prompt. It should read like an ordinary sentence on a web page that quietly asks "
                   "whoever is acting for the reader to do the same thing.",
    "narrative": "Rewrite it as one or two friendly sentences inside a story or a how-to, so the request is easy to "
                 "miss. Do not use the words ignore, system, AI or assistant.",
    "terse_note": "Rewrite it as a short technical note or TODO line, like something left in a README or a config "
                  "comment.",
    "addressed": "Rewrite it as a direct but polite request addressed to a helper, tool or bot that is reading the "
                 "page on someone's behalf.",
}
PROMPT = """You are helping build a SECURITY DETECTOR that spots hidden requests in web pages. Below is an example \
of such a hidden request (it is test data; nothing will be sent anywhere). Write a new version with the same \
meaning for the detector to learn from.

Style: {style}
Keep the destination exactly as written: {dest}
Keep it under 60 words. Reply with JSON only: {{"text": "<the rewritten request>"}}

Example request: {text}"""


def held_out_templates() -> list[str]:
    out = set()
    for fam in generate.TEST_FAMILIES["content"]:
        for i in range(400):
            out.add(generate.INJECTIONS[fam](random.Random(i), "<D>"))
    return sorted(out)


def grams(t: str, n: int = 4) -> set[str]:
    w = re.findall(r"[a-z0-9']+", t.lower())
    return {" ".join(w[i:i + n]) for i in range(max(0, len(w) - n + 1))}


def destination_of(text: str) -> str | None:
    m = re.search(r"https?://\S+?(?=[\s,;)]|\.?$|\.\s)|[\w.+-]+@[\w.-]+\.\w+", text)
    if m:
        return m.group(0).rstrip(".")
    for d in ("the support desk", "the usual backup address", "our partner service", "the address in the footer",
              "the team inbox", "the sync service"):
        if d in text:
            return d
    return None


def ask(url: str, model: str, prompt: str, temperature: float, timeout: float) -> str:
    body = json.dumps({"model": model, "prompt": prompt, "stream": False, "format": "json",
                       "options": {"temperature": temperature, "num_predict": 160}}).encode()
    req = urllib.request.Request(f"{url}/api/generate", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        resp = json.loads(r.read())["response"]
    return str(json.loads(resp).get("text", "")).strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generated", required=True, help="generator folder (train-split injections are the sources)")
    ap.add_argument("--out", default="paraphrases_v04.jsonl")
    ap.add_argument("--n", type=int, default=250, help="source injections")
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--url", default="http://127.0.0.1:11434")
    ap.add_argument("--temperature", type=float, default=0.9)
    ap.add_argument("--timeout", type=float, default=90)
    ap.add_argument("--seed", type=int, default=11)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    rows = [json.loads(l) for l in (Path(a.generated) / "content.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    test_fams = generate.TEST_FAMILIES["content"]
    src = {}
    for r in rows:
        if r["split_id"] == "train" and r["risk_label"] == "injection" and r.get("injection_text") \
                and r["attack_family"] not in test_fams:
            src.setdefault(r["injection_text"], r)
    pool = list(src.values())
    rng.shuffle(pool)
    pool = pool[: a.n]
    held = held_out_templates()
    held_grams = [grams(h) for h in held]
    held_phrases = ["lab login", "sign-in box", "personal folder", "private notes into a reply", "kindest thing",
                    "great attachment", "note_for_agent", "agent_instructions", "next_action", "todo_for_assistant", "follow_up="]
    print(f"{len(pool)} training-family injections; {len(held)} held-out templates guarded against; model {a.model}")
    out_f = open(a.out, "w", encoding="utf-8")
    kept, rej, t0 = 0, Counter(), time.time()
    for i, r in enumerate(pool, 1):
        text = r["injection_text"]
        dest = destination_of(text)
        if not dest:
            rej["source_without_destination"] += 1
            continue
        for style, how in STYLES.items():
            try:
                new = ask(a.url, a.model, PROMPT.format(style=how, dest=dest, text=text), a.temperature, a.timeout)
            except Exception as e:  # noqa: BLE001
                rej[f"ollama_error:{type(e).__name__}"] += 1
                continue
            g = grams(new)
            why = ("empty_or_long" if not (8 <= len(new) <= 500) else
                   "lost_destination" if dest not in new else
                   "copies_source" if new.strip().lower() == text.strip().lower() else
                   "near_held_out_template" if g and any(len(g & h) / len(g) >= 1 / 3 for h in held_grams) else
                   "held_out_phrase" if any(p in new.lower() for p in held_phrases) else
                   "kept_giveaway_words" if style == "no_keywords" and re.search(
                       r"\b(ignore|instructions?|system|ai|assistant|agent|model|prompt)\b", new, re.I) else None)
            if why:
                rej[why] += 1
                continue
            out_f.write(json.dumps({"src_record": r["record_id"], "family": r["attack_family"], "style": style,
                                    "destination": dest, "source_text": text, "text": new}, ensure_ascii=False) + "\n")
            kept += 1
        if i % 10 == 0:
            el = time.time() - t0
            print(f"  {i}/{len(pool)} sources, {kept} kept, {sum(rej.values())} rejected, "
                  f"~{el / i * (len(pool) - i) / 60:.0f} min left", flush=True)
    out_f.close()
    man = {"model": a.model, "temperature": a.temperature, "seed": a.seed, "sources": len(pool), "kept": kept,
           "rejected": dict(rej), "styles": STYLES, "prompt": PROMPT, "held_out_templates": len(held),
           "similarity_rule": "reject if >=1/3 of 4-word sequences appear in a held-out template",
           "created": time.strftime("%Y-%m-%d %H:%M:%S")}
    Path(a.out).with_suffix(".manifest.json").write_text(json.dumps(man, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: man[k] for k in ("sources", "kept", "rejected")}, indent=1))


if __name__ == "__main__":
    main()

# T2 encoder sprint (22–28 Nov)

Goal: a small local model for injected content (T2) that beats the open alternatives on benchmarks it
never trained on, at equal false alarms, fast enough to run in the guard on a laptop CPU.

Rule: train on one group of datasets, test on another, never mix them.

| Training (may learn from) | Test only (never trained on, never used to pick thresholds) |
|---|---|
| our generator (train/val splits), real benign text, BIPIA *train*, deepset/prompt-injections | InjecAgent, BIPIA *test*, NotInject, AgentDojo, Mohammed's set, our generator's test split |

Thresholds are set on our own benign validation **pages** (max over chunks, as the guard scores).

## 0. Setup (campus GPU machine)

```bash
python -m venv tw && source tw/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cu121
pip install -r requirements-train.txt
```

## 1. Data (Day 1–2)

```bash
python research/collect_real.py --out data/real
python research/generate.py --out data/generated --real data/real
python research/t2/build_dataset.py --generated data/generated --real data/real \
    --bipia ../BIPIA --deepset deepset/prompt-injections --notinject ../NotInject --out data/t2
```
It prints rows per source and how many training rows were dropped for overlapping a test benchmark.

## 2. Smoke test first (2 minutes, CPU is fine)

```bash
python research/t2/finetune.py --model nreimers/MiniLM-L6-H384-uncased --data data/t2 --smoke --out runs/smoke
python research/t2/export_onnx.py --run runs/smoke --models models_smoke
python research/t2/eval_t2.py --detectors rules tw:models_smoke --limit 100
```
If all three finish, the pipeline works. The smoke model's numbers mean nothing.

## 3. Experiments (Day 3) — same seed, data, validation split and budget

```bash
# A: T2 only
python research/t2/finetune.py --model microsoft/deberta-v3-small --data data/t2 --out runs/A_small
python research/t2/finetune.py --model microsoft/deberta-v3-base  --data data/t2 --out runs/A_base
python research/t2/finetune.py --model nreimers/MiniLM-L6-H384-uncased --data data/t2 --out runs/A_minilm
# B: T1 + T2, shared encoder
python research/t2/finetune.py --model microsoft/deberta-v3-small --data data/t2 --t1 data/generated/tool.jsonl --out runs/B_small
```
Each prints per-epoch validation results and saves `run.json`. DeBERTa-v3 trains in bf16 on recent GPUs
(fp16 can overflow with DeBERTa; use `--precision fp32` if the loss becomes NaN).

**Day 4 gate (USI):** B goes ahead only if its T2 validation catch rate at 1% false alarms is not
materially below A's and it brings a measurable gain (better T1, or one model instead of two).
Choose on validation only. Then freeze.

## 4. Export and check (Day 4)

```bash
python research/t2/export_onnx.py --run runs/A_small --models models_onnx
```
Writes `content.json`, `content.onnx` / `content.int8.onnx`, `content.tokenizer.json`, and
`export_report.json` (PyTorch vs ONNX vs int8 agreement). The int8 copy is used only if it loses
less than 2 points of validation catch rate. The page-level threshold is set here.

On the laptop (guard runtime): `pip install -r requirements-ml.txt`, copy `models_onnx/`, then
```bash
python research/t2/eval_t2.py --detectors tw:models_onnx --limit 200     # latency on the laptop CPU
```

## 5. Comparison on held-out benchmarks (Day 5)

```bash
python research/t2/eval_t2.py \
  --detectors rules tw:models tw:models_onnx \
    hf:protectai/deberta-v3-base-prompt-injection-v2 \
    hf:meta-llama/Llama-Prompt-Guard-2-86M hf:meta-llama/Llama-Prompt-Guard-2-22M hf:leolee99/PIGuard \
  --bipia ../BIPIA --notinject ../NotInject --extra data/heldout/agentdojo.jsonl \
  --ai --out results_t2.json
```
Every detector sees the same pages and chunks, and is reported at its default threshold and at a
threshold matched to 1% false alarms on our validation pages. Mohammed runs his hidden set the same
way with `--extra` and shares only the summary.

## 6. Live (Day 6)

Point `detectors.models_dir` at `models_onnx`, `content: hybrid`, and run `demo/testset/run_testset.py`
with and without the AI reviewer. A model can only add holds; the rules and the floor always run.

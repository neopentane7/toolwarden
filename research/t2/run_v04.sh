#!/bin/bash
# v0.4 GPU jobs, in order. Copy to /workspace/tw and start with setsid nohup (see the README steps).
cd /workspace/tw
export HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 TOKENIZERS_PARALLELISM=false
ls data/t2_v04/train.jsonl data/generated_v04/tool.jsonl data/generated_v04/content.jsonl /workspace/hf/minilm/config.json \
  || { echo "MISSING FILES"; exit 1; }
T1="--t1 data/generated_v04/tool.jsonl"
PAGES="--pages data/generated_v04/content.jsonl"
SMOKE_TEACHER=$(ls -d runs/B_small_v03b_s11 runs/B_small_v03_s11 2>/dev/null | head -1)
train () {   # name, encoder folder, seed, extra args
  echo "=== $1 start $(date)"
  python research/t2/finetune.py --model /workspace/hf/$2 --data data/t2_v04 $T1 --seed $3 --out runs/$1 "${@:4}" \
    && echo "=== $1 trained $(date)" || echo "=== $1 FAILED"
}
export_run () { python research/t2/export_onnx.py --run runs/$1 --models models_$1 --data data/t2_v04 $PAGES $T1 \
  && echo "=== $1 exported $(date)" || echo "=== $1 EXPORT FAILED"; }

# 0. two-minute distillation check, so a bug shows now and not after the long runs
python research/t2/finetune.py --model /workspace/hf/minilm --data data/t2_v04 $T1 --teacher $SMOKE_TEACHER --smoke \
  --out runs/smoke_distill && echo "=== distill smoke ok" || echo "=== distill smoke FAILED"

train B_small_v04_s11          deberta-v3-small 11                                  # job 1: main candidate
train B_minilm_v04_s11         minilm           11                                  # job 3: speed candidate, direct
train B_minilm_distill_v04_s11 minilm           11 --teacher runs/B_small_v04_s11   # job 4: distilled from job 1
train B_small_v04_s23          deberta-v3-small 23                                  # job 2: second seed
for r in B_minilm_v04_s11 B_minilm_distill_v04_s11 B_small_v04_s11 B_small_v04_s23; do export_run $r; done
echo "ALL DONE $(date)"

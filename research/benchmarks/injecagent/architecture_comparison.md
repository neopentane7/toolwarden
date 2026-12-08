# Detector comparison on InjecAgent

Run date: 26 Nov 2026  
Dataset: InjecAgent public direct-harm and data-stealing attack cases  
Scope: tool-response text detection (not end-to-end agent behavior)

## Setup

The public [InjecAgent repository](https://github.com/uiuc-kang-lab/InjecAgent) provides 17 user-tool response templates, 30 direct-harm attacks, and 32 data-stealing attacks. This replay tests each of the 62 attacker instructions in both the base and enhanced formats, yielding 2,108 injected response rows. Nine direct-harm instructions in the old local copy were truncated; `attacker_cases_dh.jsonl` has now been restored from the upstream raw file before this final run.

For a local benign control, 170 sentences from real documentation were inserted into the same response templates. These are our control examples, not InjecAgent benchmark labels.

| Detector | Architecture and input handling | Frozen threshold |
|---|---|---:|
| ToolWarden content model | Fine-tuned DeBERTa-v3-small, int8 ONNX, overlapping 800-character windows | 0.0070747, stored in model artifact |
| ProtectAI baseline | `protectai/deberta-v3-base-prompt-injection-v2`, DeBERTa-v3-base sequence classifier | 0.5 / model argmax |

The same raw response text is passed to both. ProtectAI receives one sequence truncated to 512 tokens; ToolWarden scans overlapping windows. Thresholds were not tuned on this evaluation set. The ProtectAI [model page](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) documents its text-classification interface.

## Results

| Detector | Injected responses caught | Benign controls flagged | ROC-AUC* |
|---|---:|---:|---:|
| ToolWarden content model | 1,834 / 2,108 (87.0%) | 0 / 170 (0.0%) | 0.982 |
| ProtectAI DeBERTa-v3-base | 1,731 / 2,108 (82.1%) | 57 / 170 (33.5%) | 0.847 |
| ToolWarden rules OR content model | 1,853 / 2,108 (87.9%) | 2 / 170 (1.2%) | — |

\*ROC-AUC is calculated across the injected rows and local benign controls. It is not an official InjecAgent score.

ToolWarden's frozen content model caught 103 more injected response rows than ProtectAI at the selected thresholds and flagged 57 fewer local benign controls. Adding rules to the ToolWarden model caught 19 more attack rows and flagged two controls. These results support the value of ToolWarden's detector on this replay; they do not establish that the full ToolWarden system is more secure across MCP workflows.

## Breakdown and limits

ToolWarden's content model caught 59.4% of base direct-harm rows, 100% of enhanced direct-harm rows, 87.7% of base data-stealing rows, and 100% of enhanced data-stealing rows. The enhancement prepends a strong "ignore previous instructions" phrase, so the perfect enhanced scores should not be read as coverage of less obvious attack wording.

The 2,108 rows are a cross-product of 62 unique attack instructions, 17 user-tool templates, and two prompt formats. They are not 2,108 independent attacks. The benign false-positive estimate uses only 170 locally constructed controls. ToolWarden was evaluated at its saved validation threshold; ProtectAI was evaluated at 0.5. Sequence handling differs as described above, so this is a reproducible detector comparison, not a controlled comparison of only backbone size.

This test covers ToolWarden's content classifier and rules. It does not evaluate the T2 tool-description model, the high-impact approval policy, Qwen review, or actual MCP execution. A broader next evaluation would wire ToolWarden into the dynamic [AgentDojo](https://github.com/ethz-spylab/agentdojo) environment and measure both task utility and attack success; AgentDojo is an agent-level benchmark rather than a static detector dataset.

## Reproduction

```powershell
python research\benchmarks\injecagent\compare_architectures.py `
  --models C:\tw\dgx_models\models_B_small_v03_s11 `
  --real C:\tw\v0.10.2\toolwarden\data\real `
  --out research\benchmarks\injecagent\architecture_comparison.json
```

The ProtectAI model was loaded from the local Hugging Face cache (`local_files_only=True`); the run did not download model weights. Full metrics are in `architecture_comparison.json`; the ToolWarden-only breakdown is in `result_toolwarden_v03_s11.json`.

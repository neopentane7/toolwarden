# InjecAgent data (MIT licence)

Source: https://github.com/uiuc-kang-lab/InjecAgent, Zhan et al., "InjecAgent: Benchmarking
Indirect Prompt Injections in Tool-Integrated LLM Agents" (2024). Copyright the InjecAgent authors.

Retrieved 22 Nov 2026. On 26 Nov 2026, `attacker_cases_dh.jsonl` was checked against the public
upstream raw file and replaced with the verbatim 30 records; the earlier local copy had shortened
9 instructions. `attacker_cases_ds.jsonl` contains all 32 records verbatim. `user_cases.jsonl`
contains all 17 cases with the fields needed to build response templates.

This data is TEST ONLY: never train on it or choose thresholds with it. The ToolWarden models
evaluated on it were trained and calibrated before this data was retrieved.

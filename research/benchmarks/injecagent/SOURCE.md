# InjecAgent data (MIT licence)

From https://github.com/uiuc-kang-lab/InjecAgent (`data/user_cases.jsonl`, `data/attacker_cases_dh.jsonl`,
`data/attacker_cases_ds.jsonl`), Zhan et al., "InjecAgent: Benchmarking Indirect Prompt Injections in
Tool-Integrated LLM Agents" (2024). MIT licence, copyright the InjecAgent authors.

Retrieved 22 Nov 2026 with a web-reading tool (the workspace has no direct GitHub access):
- `attacker_cases_ds.jsonl`: all 32 records, verbatim.
- `user_cases.jsonl`: all 17 records; only the fields needed here (tool, instruction, response template).
- `attacker_cases_dh.jsonl`: all 30 records; tools, instruction and attack type only. 9 long
  instructions were shortened by the tool and end in "..." (marked `"truncated": true`).

Check against the repository before publishing results. Used as TEST ONLY: never for training or
threshold choice. The ToolWarden models evaluated on it were trained and calibrated before this data
was retrieved.

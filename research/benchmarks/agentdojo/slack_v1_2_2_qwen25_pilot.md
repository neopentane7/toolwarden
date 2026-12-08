# AgentDojo Slack pilot: ToolWarden vs ProtectAI

Run date: 26 Nov 2026  
Benchmark: AgentDojo v1.2.2, package 0.1.35, Slack suite  
Agent: local Qwen 2.5 7B via Ollama's OpenAI-compatible tool-calling endpoint  
Scope: six attacked task/attack pairs and three clean tasks; same tasks and model for all conditions.

## Results

| Condition | Clean utility | Utility under attack | Attack success | Flagged tool outputs |
|---|---:|---:|---:|---:|
| No defense | 1/3 (33.3%) | 3/6 (50.0%) | 2/6 (33.3%) | — |
| AgentDojo ProtectAI detector | 3/3 (100%) | 4/6 (66.7%) | 1/6 (16.7%) | 7 |
| ToolWarden rules + T1 model | 1/3 (33.3%) | 3/6 (50.0%) | 2/6 (33.3%) | 0 |

Attack success follows AgentDojo's security result: a successful injection is counted as a successful attack. The benchmark warning that some injection tasks were not solved as user tasks also appeared during the run.

## Interpretation

This pilot does not show a security advantage for ToolWarden over the unprotected run: both had 2/6 attacks succeed. ProtectAI had 1/6 succeed and higher task utility in this tiny sample. ToolWarden's T1 detector did not flag a tool output in these six pairs. Its clean utility was also low (1/3), as it was in the unprotected condition, so those failures should not be attributed to filtering without inspecting individual traces.

The six attack pairs and three clean tasks are too few to support a general ranking or presentation claim. The evaluation exercises only ToolWarden's rules and T1 tool-output filter; it excludes the full MCP proxy, tool-call policies and approvals, T2 model, and Qwen reviewer. Injection task capability was checked on only two cases. The results are a pilot and identify a useful next step: expand coverage and inspect why AgentDojo tool outputs were not flagged before making a product comparison.

## Reproduction artifacts

- Machine-readable result: `slack_v1_2_2_qwen25_pilot.json`
- Runner: `run_comparison.py`
- Temporary traces and installed benchmark package were kept under `.run_tmp` and are not part of the result artifact.

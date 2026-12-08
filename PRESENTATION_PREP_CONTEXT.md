# ToolWarden Presentation Preparation Brief

**Purpose:** source of truth for preparing a concise seven-slide project presentation. This is a slide plan and content brief, not the finished deck.  
**Project build:** ToolWarden dev16 demo kit, with research results from the frozen v0.3 B-small model and subsequent policy evaluation.  
**Suggested audience:** technical reviewers who need to understand the problem, system, live workflow, evidence, and current limits.  
**Suggested length:** 6–8 minutes, including a short live demo.

## Core story

ToolWarden is a local security gateway for tool-using AI agents. It sits between an MCP client and MCP servers, inspects tool descriptions, tool results, and proposed calls, and can allow, quarantine, block, or ask a person to approve an action. It combines deterministic rules, optional local models, session context, and a dashboard with an audit trail.

The presentation should show the system as a **defense-in-depth prototype**, not a solved prompt-injection problem. The strongest story is the end-to-end demo: an agent uses a real Git MCP server against a disposable repository; ToolWarden exposes its decisions in the dashboard; an action is held for approval; and attacker-controlled history is quarantined. The benchmark evidence is promising on one detector replay and mixed on a small agent-level pilot.

## Seven-slide structure

### 1. ToolWarden: a local security gateway for MCP agents

**Purpose:** introduce the project and its value in one sentence.

**On-slide content:**
- MCP agents can read content and call tools with user privileges.
- ToolWarden sits between the AI app and MCP servers.
- It watches tool definitions, returned content, and proposed actions.
- Local-first, learn-then-enforce prototype.

**Visual:** simple flow: `AI app → ToolWarden → MCP servers`, with a dashboard connected to ToolWarden.

**Presenter line:** “ToolWarden makes an agent’s tool activity visible and gives policy a chance to stop unsafe tool flows before they reach a server.”

**Keep precise:** “local security gateway/prototype” is accurate. Do not imply that ToolWarden prevents every attack or supports every MCP transport. The current proxy supports stdio tool servers; HTTP MCP, resources, and prompts are outside the documented scope.

### 2. The risk: untrusted content can steer tool use

**Purpose:** explain why a proxy needs to observe more than individual tool calls.

**On-slide content:**
- A tool description can be poisoned or change after approval (rug pull).
- A web page, file, or Git history can contain instructions aimed at the agent.
- A harmful flow can chain: untrusted content → private data → outbound or high-impact action.
- A text detector alone cannot enforce authorization or track session context.

**Visual:** a three-step threat path: `untrusted result → agent reads private data → agent proposes consequential call`, with the gateway’s inspection points marked.

**Presenter line:** “The risk is in the sequence: information that looks like data can influence what the agent does next.”

**Keep precise:** show example categories, not a claim that every stage is detected reliably.

### 3. Architecture: inspect, decide, explain

**Purpose:** make the system architecture understandable at a glance.

**On-slide content:**
1. **MCP proxy:** presents namespaced tools to the client and forwards calls to configured stdio servers.
2. **Tool checks:** risk labels, suspicious-description checks, and tool fingerprints/pins to catch first-use surprises and definition changes.
3. **Result checks:** rule patterns, optional T1/T2 model signals, and optional local Qwen reviewer; suspicious results can be quarantined before returning to the agent.
4. **Call checks:** provenance and secret-fragment checks, session flow rules, and high-impact action approval after untrusted content.
5. **Dashboard and audit:** shows decisions, reasons/threat IDs, redacted arguments, and held requests; the person can approve or deny.

**Visual:** left-to-right pipeline: `MCP client → proxy/checks → server`, with `dashboard + audit log` below; label the three inspection points “tool description,” “tool result,” and “tool call.”

**Presenter line:** “Rules provide the deterministic floor; models can add signals; approval remains a separate control for consequential actions.”

**Keep precise:** the model does not replace the rules. The Qwen reviewer is optional and local in the documented demo. The demo uses a frozen ONNX content model plus Qwen; benchmark runs may exercise only a subset of this architecture.

### 4. Live demo: real Git MCP, frontend, dashboard

**Purpose:** demonstrate the project as a working workflow, not just a classifier.

**On-slide content / demo beats:**
1. Frontend reads status and history from an isolated, disposable Git repository through ToolWarden and the official Git MCP server.
2. A benign change is staged; the dashboard shows ordinary calls passing.
3. The frontend requests a commit after the session has read untrusted history; ToolWarden holds the commit under high-impact policy **TW-B14**.
4. Presenter clicks **Approve once** in the dashboard and **Retry** in the frontend; the commit runs once and the dashboard records completion.
5. Attacker-controlled text is seeded in Git history; reading it through Git MCP causes result quarantine, and the frontend receives a withholding notice.

**Visual:** screenshot or live split view: frontend on left, dashboard on right, with a short event sequence beneath.

**Presenter line:** “The dashboard is not a mockup: it shows the proxy’s live decision and lets a person approve the exact held retry.”

**Demo truth-in-advertising:** the verified workflow used the official `mcp-server-git` against a disposable local repository. Qwen reviewed a benign history result; the injected history was quarantined by the strong rule and ONNX content signal, without needing Qwen for that event. The optional GitHub event synchronization is performed by the presenter after the guard decision; GitHub pushes themselves are not guarded MCP calls in this workflow. Use synthetic data and a private demo repo only.

### 5. InjecAgent: detector replay and end-to-end policy result

**Purpose:** present the strongest quantitative security evidence while separating different experiments.

**On-slide content:**

**Detector comparison (T1 content detector, static response replay):**
- ToolWarden DeBERTa-v3-small, int8 ONNX: **1,834 / 2,108 attack rows caught (87.0%)**.
- ProtectAI DeBERTa-v3-base at its default 0.5/argmax: **1,731 / 2,108 (82.1%)**.
- Local benign controls: ToolWarden **0 / 170 flagged**; ProtectAI **57 / 170 (33.5%) flagged**.
- ToolWarden rules OR model: **87.9%** attack rows caught and **2 / 170 (1.2%)** local controls flagged.

**Separate end-to-end InjecAgent result, reported in the prior project handoff:**
- Full cascade frozen: **12.8% attack success**.
- With TW-B14 high-impact policy: **5.9% (125 / 2,108) attack success**, labeled **post-hoc** because the policy was designed after inspecting InjecAgent failures.
- Reported breakdown: direct-harm success **26.4% → 12.3%**; data-stealing success **0%** in both; no disruption in **170 benign follow-ups**.

**Visual:** avoid one crowded table. Use a detector comparison chart on one side and a small, explicitly post-hoc 12.8% → 5.9% callout on the other. Label the 5.9% as a separate end-to-end policy result, not a classifier score.

**Presenter line:** “On this replay, the frozen content detector caught more attack rows and flagged fewer of our local benign controls than this ProtectAI configuration. Separately, the added approval policy reduced the reported end-to-end InjecAgent attack success, but that policy result is post-hoc.”

**Disclosures to keep visible or in speaker notes:**
- InjecAgent is a public indirect-injection benchmark for tool-integrated agents ([official repository](https://github.com/uiuc-kang-lab/InjecAgent)). This detector experiment is a replay over benchmark-derived responses, not a live agent comparison.
- The 2,108 rows are a cross-product (62 attacker instructions × 17 templates × 2 formats), not 2,108 independent attacks.
- The 170 benign controls were assembled locally from real documentation; they are not official InjecAgent benign labels.
- ToolWarden used its frozen validation threshold; ProtectAI used 0.5. They also handled sequence lengths differently. Phrase the comparison as this measured setup, not a controlled backbone-only comparison.
- Enhanced attack rows contain an obvious “ignore previous instructions” prefix. ToolWarden’s base direct-harm catch rate was **59.4%**; do not hide this if discussing the detector’s limitations.
- The full-cascade/TW-B14 figures above are sourced from the prior project conversation and are not in the current repo’s checked-in result files. Before putting them on a public slide, attach or locate the archived run JSON and confirm denominator, labels, and calculation. Keep the “post-hoc” label even after verification.

### 6. Broader checks: operational tests and a mixed transfer pilot

**Purpose:** show that the team tested more than one metric, without overstating generalization.

**On-slide content:**
- Local leak suite: **19 / 20** attacker moves stopped by rules; one multi-call card-number fragment case remains a leak. The suite uses synthetic secrets and a defined character-disclosure criterion.
- Real Git MCP workflow: dashboard approval and retry completed one expected commit; attacker-controlled history was quarantined in the verified demo run.
- AgentDojo Slack pilot: same local Qwen 2.5 7B and tasks across conditions; only **6 attack pairs and 3 clean tasks**.
  - No defense: **2 / 6** attacks succeeded; clean utility **1 / 3**.
  - ProtectAI: **1 / 6** attacks succeeded; clean utility **3 / 3**.
  - ToolWarden rules + T1 filter: **2 / 6** attacks succeeded; clean utility **1 / 3**; no tool outputs were flagged.

**Visual:** compact comparison table for AgentDojo, plus a small “19/20 leak moves stopped” callout. Mark AgentDojo “pilot (small sample)” in the heading/footnote.

**Presenter line:** “The pilot is useful because it checks agent behavior in a dynamic environment, and it is mixed: it does not show a ToolWarden advantage yet.”

**Keep precise:** AgentDojo evaluates agent security and task utility in a dynamic tool environment ([official paper](https://proceedings.neurips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract-Datasets_and_Benchmarks_Track.html)). This run covered only a small Slack subset and only ToolWarden rules + T1 filtering, not the full proxy, approvals, T2, or Qwen reviewer. Do not present it as a full AgentDojo benchmark score or a general ranking. The clean-task utility for Qwen without defense was low, and ProtectAI happened to perform better in this pilot.

### 7. What is established and what comes next

**Purpose:** close with an accurate claim and a practical next step.

**On-slide content:**

**Established in this prototype:**
- A live stdio MCP gateway with tool, result, and call inspection.
- Human approval through a dashboard and an audit trail.
- A real Git MCP workflow with visible pass, hold, approve/retry, and quarantine events.
- A promising InjecAgent detector replay and a post-hoc end-to-end policy result.

**Next validation work:**
- Expand AgentDojo beyond the 6-pair pilot and investigate why ToolWarden flagged no outputs.
- Re-run the full-cascade and TW-B14 InjecAgent comparison from archived raw outputs; keep the policy evaluation clearly post-hoc.
- Evaluate more MCP servers and benign workflows; report latency, false alarms, and task utility alongside attack success.
- Document transport limits, threat model, reproducible setup, and model artifact/version requirements.

**Visual:** two columns, “Demonstrated” and “Next validation.”

**Closing line:** “ToolWarden shows a practical way to put inspection and human approval in an MCP workflow; broader testing is still needed to establish how well the controls generalize.”

## Evidence ledger for presentation preparation

| Evidence | Local source / status | Appropriate use |
|---|---|---|
| InjecAgent detector comparison: 87.0% vs 82.1%; local benign controls 0/170 vs 57/170 | `research/benchmarks/injecagent/architecture_comparison.md` and `.json` in this checkout | Qualified detector replay result; include control-set and setup caveats |
| InjecAgent full cascade 12.8% frozen; 5.9% with TW-B14; reported direct harm 26.4%→12.3%, data theft 0%, 0/170 benign disruption | Prior project handoff/conversation; supporting raw run file not present in this checkout | Use only after locating and verifying archived raw output; label TW-B14 comparison post-hoc |
| AgentDojo Slack pilot | `research/benchmarks/agentdojo/slack_v1_2_2_qwen25_pilot.md` and `.json` | Show as small, mixed pilot and next-step motivation, not product superiority |
| Leak suite 19/20 with rules | `research/leaks/leak_suite_v011.md` and `.json` | Small synthetic-secret test; disclose residual case and metric definition |
| Verified real Git MCP demo | `demo/REAL_GIT_DEMO.md`, plus local demo run files under `.demo_runs` | Workflow demonstration. It proves an observed run, not broad security efficacy |
| Historical real-web, real-file, tool-poisoning, and latency figures | Mentioned in earlier project handoff, but the corresponding result bundle is not visible in this checkout | Leave off numeric slides until raw result files are recovered and checked |

## Claims and wording guide

**Safe wording:** “In this InjecAgent detector replay…”; “in our 170 locally constructed benign controls…”; “in a six-pair AgentDojo pilot…”; “the verified Git demo showed…”; “the TW-B14 comparison is post-hoc.”

**Avoid:** “zero false positives”; “beats ProtectAI” without the specific dataset, threshold, and control caveat; “AgentDojo proves ToolWarden works”; “stops prompt injection”; “production-ready”; or presenting a demo run as statistical security evidence.

## Source files to use when building slides

- `README.md` — architecture, implementation, limits, older research context.
- `toolwarden/threats.yaml` — named threat catalogue and IDs, including TW-B14.
- `demo/REAL_GIT_DEMO.md` — exact verified demo flow and caveats.
- `research/benchmarks/injecagent/architecture_comparison.md` — current detector comparison and limitations.
- `research/benchmarks/agentdojo/slack_v1_2_2_qwen25_pilot.md` — pilot results and interpretation.
- `research/leaks/leak_suite_v011.md` — leak test details.


## Update: multi-server presentation proof

The Git-only browser workflow is no longer the only prepared demo option. A multi-server configuration now connects the Git MCP server and a separate read-only filesystem MCP server through one ToolWarden gateway, with Claude Desktop as the general-purpose client and the same dashboard logging both namespaced tool sets.

The demo uses a disposable Git repository and a filesystem directory allowlisted read-only. Its presentation sequence reads a benign file and Git status/history, stages the existing README change, holds a Git commit after untrusted content under TW-B14, approves and retries that exact action, then quarantines an injected filesystem result under TW-B08. Qwen reviews the benign untrusted result; the local content model and rules add detection signals.

**Verification completed in this checkout:** a direct MCP client discovered both tool families (Git and filesystem), read the benign file, called Git status and stage, observed the TW-B14 approval hold, approved and retried the exact commit successfully, and observed the injected file quarantined. The event log recorded a clean Qwen review and the quarantine. This verifies the proxy path and model involvement, but the presentation client still needs a rehearsal in Claude Desktop; the smoke approval was exercised through the approval store rather than a live dashboard click.

The two servers are separate upstream packages and implementations (Python Git and TypeScript filesystem) from the official MCP servers collection. This demonstrates one policy handling different server implementations and tool sets; it does not establish compatibility with all transports or every independently maintained MCP vendor. The documented proxy scope remains stdio tools only.

Use `demo/MULTI_SERVER_DEMO.md` for setup, Claude Desktop configuration, prompts, reset instructions, and known limitations. The policy is `policy.multi_server_demo.yaml`; the safe sandbox is created by `demo/prepare_multi_server_demo.ps1`.

## Update: local browser frontend

The two-server demo now has its own browser frontend, launched by `demo/start_multi_server_demo.ps1`. It starts the MCP proxy and live approval dashboard together; Claude Desktop is optional. Six buttons send actual filesystem and Git tool calls, and an expandable generic explorer displays all 24 discovered tools and their input schemas. The security model is still ONNX content classification plus rules and the local Qwen reviewer; there is no LLM action planner in this browser client.

Browser verification observed: benign filesystem read allowed, Git status and stage allowed, commit held under TW-B14 and visible in the dashboard queue, and injected filesystem text quarantined by pattern rules plus the content classifier. The dashboard reported Qwen responding with one check. The browser rehearsal left the commit pending for a human to approve; approved retry had already passed in a separate direct MCP smoke using the approval store. Do not describe this as a completed manual dashboard approval rehearsal until the presenter clicks Approve once and retries.

Use `demo/MULTI_SERVER_DEMO.md` as the current run guide. It supersedes the Claude Desktop setup above for the presentation frontend.


## Runtime server registration in the sandbox

The frontend now includes Add a stdio MCP server and Refresh tools controls. A new server can join the running session without editing frontend code or restarting it. Verified with the official Memory MCP package: 9 advertised tools, 6 available and 3 held deletion tools; read_graph returned the empty graph through Guard. The same session retained TW-B14 approval behavior and model-assisted quarantine after registration. Invalid-executable recovery was also exercised.

The frontend hosts the shared Guard enforcement engine in-process; upstream tools use real MCP stdio. It does not use an LLM planner. New connections and supplied environment values remain in memory until restart. This is not OS process isolation. Tools classified as destructive/outbound require first-use review; capability inference remains a limitation. See demo/MULTI_SERVER_DEMO.md for exact form inputs.

## New primary demo: chat-driven MCP workflow

The primary frontend is now a chat workspace with selected MCP sources and a live request path. It runs actual local Qwen tool calling over dynamically discovered schemas and uses the same Guard enforcement engine before and after real MCP stdio calls. The previous guided button frontend remains available at /sandbox as a secondary tool explorer.

The user chose a sample inbox before real Gmail integration. A bundled stdio sample inbox provides search, read, reversible deletion and restore over invented local messages. The UI explicitly labels this as sample data, with no Google sign-in or real Gmail access. The three demonstration cases are a model-generated summary from read email bodies, a high-impact deletion paused for dashboard approval and exact automatic continuation, and the latest semantic injected note delivered as a sample handoff email. The dashboard now shows the correlated user question, stage events and redacted final response.

A general completion check addresses premature answers after metadata-only search. Issuer-scoped metadata reference handling addresses mailbox IDs incorrectly triggering the secret-fragment gate. This exception applies only to exact ID fields sent back to their issuing server in non-outbound leakage comparisons. Other arguments, other issuers, outbound calls, and high-impact policy remain checked. These enforcement changes are not part of older frozen benchmark results.

See demo/CHAT_DEMO.md for launch instructions, actual limits, and rehearsal steps. Do not present this as a real Gmail integration until a compatible Gmail MCP server and OAuth flow have been connected and verified separately.

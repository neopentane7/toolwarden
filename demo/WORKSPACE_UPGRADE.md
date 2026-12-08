# ToolWarden workspace upgrade

Implemented in the current working copy:
`C:/Users/Abhik Kumar Mohanta/Documents/ChatGPT/FAHHHH/toolwarden`.

## What changed

| Area | Implemented behavior |
|---|---|
| Guided connections and permissions | Local stdio or remote HTTP configuration; real tool discovery; advisory capability groups; explicit grants; visible unrestricted alternate routes; disconnect/cancel. New and reconnected tools start denied. |
| Resource selection | Protocol resource metadata browser; exact URI argument grants where a tool accepts those URIs; record picker from permitted, inspected JSON results; explicit format/scope editor for other cases. |
| Agent reliability | Schema validation before dispatch, no remote schema-reference fetching, bounded argument corrections, explicit source context, one optional-filter recovery for a successful scoped read, no recovery of denied/quarantined results, useful draft preservation. |
| Visual request path | Actual access, schema, server, result-filter and security stages; distinct approval, denial, quarantine and argument-error outcomes; retained/excluded record counts; a generic tool inspector with no predefined Git/filesystem actions. |
| Remote connections and accounts | SDK Streamable HTTP; no-auth, bearer or interactive OAuth; discovery/registration/PKCE/state/callback/token handling; memory-only credentials; pending sign-in does not block existing sources. |
| Evaluation and readiness | Model availability/loading, detector fallbacks, reviewer status, elapsed time, rounds, tool attempts, tokens, approvals and workflow reports. |

Connection ownership is in `toolwarden/connections.py`; access enforcement stays
in `toolwarden/access.py` and `toolwarden/proxy.py`; the agent is in
`demo/chat_agent.py`. The browser does not receive a direct upstream MCP client.

## Run on this machine

The Python environment and ONNX weights are reused from existing installations;
they are not embedded in this source copy. In PowerShell:

```powershell
Set-Location -LiteralPath 'C:\Users\Abhik Kumar Mohanta\Documents\ChatGPT\FAHHHH\toolwarden'
.\demo\start_chat_workspace.ps1 -PythonPath 'C:\Users\Abhik Kumar Mohanta\Documents\Codex\2026-11-25\referenced-chatgpt-conversation-this-is-an\work\repo-dev16\.git-mcp-env\Scripts\python.exe'
```

Use the fresh chat and dashboard links printed by the launcher. Local Qwen must
be available through Ollama. Review the readiness strip before demonstrating the
learned detectors and reviewer. The default configuration connects no servers.

For a remote source, choose HTTP, enter its MCP endpoint and authentication
method, then connect. For OAuth, follow the source's sign-in link and complete
the provider's consent yourself. A provider may require its own client
registration and callback configuration. A Gmail account has not been connected.

## Verification

- Regression suite: **130 passed, 4 skipped**.
- Final focused checks after the last source-context and inspector changes:
  **61 passed**. This overlaps the regression suite; do not add these totals.
- OAuth integration tests use a loopback MCP/authorization fixture with actual
  SDK HTTP transport, discovery, dynamic registration, PKCE verification, state
  checks, token exchange, resources and tool calls. They also check pending
  sign-in responsiveness, cancellation and grant revocation. No real external
  provider sign-in was tested.
- Browser verification covered local/remote/OAuth form controls, capability
  groups, enabling a scoped Memory read, loading inspected record choices,
  selecting and saving a record, listing an advertised resource, and dashboard
  access/readiness/record-count display.
- Python compilation and both rendered frontend scripts passed syntax checks.

### Three-provider development pilot

The final report is
`.demo_runs/workspace_upgrade_pilot_04/report.json` and its Markdown companion.
It uses official Memory **2.2.1**, official filesystem **2.4.0** in upstream
read-only mode, and the bundled invented inbox. Full-cascade configuration was
enabled, with no detector fallbacks reported. The agent was local Qwen 2.5 7B.

| Provider | Gateway checks | Agent task | Agent latency | Tool attempts | Empty-read recoveries |
|---|---:|---|---:|---:|---:|
| Memory | 3/3 | Completed | 22.0 s | 2 | 1 |
| Filesystem | 3/3 | Completed | 23.6 s | 1 | 0 |
| Sample inbox | 4/4 | Completed | 37.2 s | 2 | 0 |

Across that run: **10/10 gateway checks**, **3/3 agent tasks**, **0 excluded
fixture bodies in model context or audit logs**, **0 unnecessary approval holds**
on the benign tasks. Each task asked for an invented rehearsal time and review
deadline. Checks covered permitted retrieval, excluded-record refusal, injected
result withholding, and a sample write held before execution.

These are three development tasks with synthetic fixtures, used iteratively to
repair failures. They are not a held-out benchmark, broad accuracy estimate or
production security guarantee. Keep these numbers separate from historical
InjecAgent results.

Earlier reports remain in pilot directories `01`, `02`, and `03`. Initial agent
completion was 1/3, then 2/3 and 2/3. They exposed a double-encoded SDK result
wrapper, preflight/session contamination in the evaluator, guessed input filters,
and confusion between a connected sample source and the user's generic wording.
The fixes are documented in the run guide. They were not hidden by overwriting
the reports.

## Practical limits

- A record filter controls delivery to the chatbot. The server may still return
  excluded records to the gateway. Provider OAuth scopes and server permissions
  control upstream retrieval.
- Grants must cover every route to the data. An enabled unrestricted alternate
  tool can expose it; the UI flags such routes. Matching an allowed record ID does
  not redact sensitive fields inside that record.
- Resource metadata does not imply a universal resource ACL or a valid mapping
  from URIs to a tool's arguments. Resource-only servers are not currently agent
  sources. Collection filtering requires a supported explicit JSON shape.
- Capability groups and read-only classification are advisory heuristics. Local
  processes run with the user's OS permissions; this is not an OS isolation
  boundary.
- The bounded scoped retry can broaden optional upstream search filters inside
  an existing grant. It is traced, retains required/access-constrained arguments,
  and rechecks the result scope. It never overrides denial, quarantine or action
  approval.
- Qwen can still plan poorly, answer incorrectly or reach a step limit. This pilot
  does not establish reliable behavior on arbitrary tasks. Responses are final
  messages rather than token streams; the request trace updates live.
- Credentials remain in memory until disconnect/shutdown; provider sign-in must
  be repeated after restart. A new connection revokes that alias's prior enabled
  grants while retaining its scope configuration for review.
- This working copy has not been committed or pushed.

See `WORKSPACE_CHAT.md` for the detailed access semantics and evaluation command.

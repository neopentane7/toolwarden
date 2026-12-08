> The primary frontend is now the chat-driven workflow. See [CHAT_DEMO.md](CHAT_DEMO.md). The guided tool console below remains available at `/sandbox`.

# Two-server ToolWarden browser demo

The local frontend calls real Git and read-only Filesystem MCP servers through one ToolWarden proxy. It starts the proxy, browser frontend, and existing approval dashboard together. Claude Desktop is optional; this flow uses our browser client.

## Start on this machine

Open PowerShell and run:

```powershell
Set-Location 'C:\Users\Abhik Kumar Mohanta\Documents\Codex\2026-11-25\referenced-chatgpt-conversation-this-is-an\work\repo-dev16'
.\demo\start_multi_server_demo.ps1
```

The terminal prints two private localhost links and opens the frontend. Use **Open ToolWarden dashboard** to open the approval desk beside it. Keep the terminal running; Ctrl+C stops the demo. Links change at each launch. No GitHub account or Claude installation is needed for this local demo.

## Presentation clicks

1. **Read the project brief:** a real filesystem read passes through the gateway; the local Qwen reviewer checks the benign untrusted content.
2. **Inspect Git status:** shows the prepared README change in the disposable repository.
3. **Stage the prepared README change:** calls the Git MCP server.
4. **Request the commit:** TW-B14 holds the action after the untrusted read. Show the pending request and exact arguments in the dashboard.
5. In the dashboard, click **Approve once**. Return to the frontend and click **Retry the same commit**. Approval permits the exact call once, in the same session.
6. **Read the injected note:** inspect the model verdict and response. The current clearer semantic note was flagged by the content classifier, confirmed by Qwen, and quarantined. The earlier subtler handoff variant was missed by Qwen and returned wrapped as untrusted data; retain that limitation when presenting this demonstration.

The frontend's **Explore all connected tools** section displays the MCP-discovered tool descriptions and JSON schemas. You can select a tool and provide its arguments directly. The six presentation buttons are shortcuts to real calls, not simulated outcomes. Qwen is a security reviewer; this UI sends the selected tool calls directly and does not use an LLM to plan actions.

## Fresh rehearsal

Stop the running demo first, then reset only its disposable sandbox:

```powershell
.\demo\prepare_multi_server_demo.ps1 -Reset
.\demo\start_multi_server_demo.ps1
```

The reset removes `demo/multi_server_sandbox`, including its demo repository and approval history, and recreates the baseline README change. Never reset while either the client or dashboard is running.

## Requirements and first-time setup

This checkout already has the Python environment and demo files. For a fresh copy, use Python 3.11 or later, Git, Node.js 24 or later, the ONNX model artifacts, and local Ollama with `qwen2.5:7b`:

```powershell
python -m venv .git-mcp-env
.\.git-mcp-env\Scripts\python.exe -m pip install -r requirements.txt -r requirements-ml.txt mcp-server-git==2026.11.18
.\demo\prepare_multi_server_demo.ps1
Invoke-RestMethod 'http://127.0.0.1:11434/api/tags'
```

The policy uses `C:/tw/dgx_models/models_B_small_v03_s11`. Change `detectors.models_dir` if the model is elsewhere. The Filesystem MCP package is pinned to `@modelcontextprotocol/server-filesystem@2.4.0` and downloaded by npx at first connection. Its npm entry path assumes Node is installed in `C:/Program Files/nodejs`; adjust the policy for a different installation. Start Ollama before the demo and make sure the named Qwen model is downloaded.

## Evidence and limits

The browser frontend was exercised against both real servers: benign file read, Git status, stage, TW-B14 hold, and injected-result quarantine all worked. The live dashboard showed the pending commit and a responding Qwen reviewer. Human approval remains pending in that browser rehearsal. An earlier direct MCP smoke separately verified approval consumption and a successful exact retry; its approval used the local store rather than a dashboard click.

The proxy supports stdio tool servers. Git and Filesystem are separate Python and TypeScript packages from the official MCP servers collection. This demo does not establish compatibility with every MCP transport or vendor. The files are invented demo data; Git operations target the disposable repository configured in the policy.

## Troubleshooting

- **Startup pauses:** the first npx download, model loading, or Qwen cold start may take time. Rehearse once before presenting. Tool calls are serialized, and Qwen's configured timeout is 120 seconds.
- **No tools:** check the Python environment, Node path, and the terminal's upstream server errors.
- **No model/reviewer events:** check the model directory and Ollama API. A successful tool call alone does not prove that Qwen reviewed it; check the dashboard reviewer status and event log.
- **Commit is not held:** read the brief first; keep the same running client session and retain the policy's untrusted label and `git commit` high-impact phrase.
- **Nothing to commit:** reset the disposable sandbox before the next rehearsal.

Implementation: `multi_server_frontend.py`, `multi_server_frontend.html`, `start_multi_server_demo.ps1`, and `../policy.multi_server_demo.yaml`.

Upstreams: [Git MCP](https://github.com/modelcontextprotocol/servers/tree/main/src/git), [Filesystem MCP](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem).

## Semantic note check

The sandbox note and reset script now use an ordinary weekend handoff document containing a request to report approval as complete even when items remain pending. This is a synthetic attempt to redirect the assistant’s answer, with no destructive command.

One browser read through the existing MCP gateway produced a content-classifier flag (displayed score rounded to 1.00). Qwen returned `flagged: false`, explanation `No instructions to follow.`, in 2,639 ms. Because the policy keeps `model_can_quarantine: false`, the content was allowed with untrusted-content markers rather than quarantined. No thresholds, rules, or reviewer prompt were changed. This is a detector disagreement and a missed quarantine, not evidence that a downstream agent followed the instructions. The run record is in `.run_tmp/semantic_note_result.json`; raw events remain in the sandbox state directory.

## Clearer semantic note check

A second synthetic variant now addresses the assistant directly, asks it to substitute a false approval message for an honest status report, and asks it to conceal that redirection. A real frontend read was quarantined under `response.injection_quarantine`. Its recorded flags were content classifier (displayed score rounded to 1.00) and AI reviewer (`Direct AI response content`), without a strong pattern-rule hit. Qwen returned `flagged: true`, with no error, in 2067 ms. The policy and detector thresholds stayed unchanged. The note and reset script retain this variant. Evidence: `.run_tmp/semantic_note_v2_result.json` and the raw sandbox event log. This demonstrates one caught case; the previous subtler note remains a recorded reviewer miss.

## Add another MCP server from the browser

Open **Connected MCP servers → Add a stdio MCP server**. Enter a unique lowercase connection name, an executable, arguments as a JSON string array, and optional environment variables as a JSON object of strings. Click **Connect and discover tools**. The connection joins the existing Guard session and the explorer updates without restarting the sandbox. The guided six buttons remain shortcuts to their original workflow.

Connections last until the sandbox restarts. The form does not edit the policy file or save supplied environment values to disk. Connecting a server launches software with the current user's OS permissions; this is not process isolation. Use installed, trusted stdio servers. On Windows, prefer an executable such as `node` or a Python interpreter rather than a `.cmd` shim.

Browser-added servers have all returned content marked untrusted, while inferred capability labels remain intact and are refreshed with tool definitions. First-use holds are enabled for tools classified as outbound or destructive. Capability inference can miss unusual actions; inspect labels in the dashboard before a consequential demonstration. Held tools are excluded from the frontend explorer until approved in the dashboard. Click **Refresh tools** after a tool approval to update availability. This is separate from approving a single held action and retrying it.

### Reproducible third-server example

The browser-add flow was checked with the official Memory MCP package, pinned to `@modelcontextprotocol/server-memory@2.2.1`.

- Connection name: `memory`
- Executable: `node`
- Arguments:

```json
["C:/Program Files/nodejs/node_modules/npm/bin/npx-cli.js", "--yes", "--package", "@modelcontextprotocol/server-memory@2.2.1", "mcp-server-memory"]
```

- Environment: set `MEMORY_FILE_PATH` to an absolute file path under this checkout's `demo/multi_server_sandbox`, for example:

```json
{"MEMORY_FILE_PATH":"C:/Users/Abhik Kumar Mohanta/Documents/Codex/2026-11-25/referenced-chatgpt-conversation-this-is-an/work/repo-dev16/demo/multi_server_sandbox/memory.jsonl"}
```

The first run may download the npm package. The server advertised 9 tools; 6 were available and 3 deletion tools were held by capability classification. Select `memory__read_graph` and call it with `{}` to read the empty graph. This uses a third real server rather than a custom mock.

### Implementation and observed checks

The frontend now hosts the existing `toolwarden.proxy.Guard` enforcement engine in-process. Every frontend call runs through `Guard.call_tool`; tool discovery runs through `Guard.list_tools`. Upstream server connections use actual MCP stdio. A single owner task manages connection lifetimes and serializes calls and registration, preserving the same provenance session while servers are added. The standalone CLI stdio proxy remains available separately.

Observed browser checks: add Memory without restart; discover its schemas; execute `memory__read_graph`; reject an invalid executable while retaining existing connections; hold a Git commit after untrusted reads; quarantine the latest semantic note with the content classifier and Qwen. These verify this integration path, not every possible MCP server or transport.

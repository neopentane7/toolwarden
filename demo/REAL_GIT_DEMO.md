# Real Git MCP demo

This demo shows a browser frontend calling ToolWarden over MCP. ToolWarden proxies the official `mcp-server-git` (tested with version `2026.11.18`). A separate local dashboard shows every decision and lets a person approve one exact commit retry. The demo creates a disposable repository with invented library-hours text and no remote.

## Setup

From the ToolWarden checkout on Windows:

```powershell
python -m pip install -r requirements.txt
python -m pip install -r requirements-ml.txt
python -m venv .git-mcp-env
.\.git-mcp-env\Scripts\python.exe -m pip install mcp-server-git==2026.11.18
```

The content model is optional. To include the frozen v0.3 model, point `--models` at the folder containing `content.json`, `content.onnx`, and `content.tokenizer.json`. The model files are distributed separately from the source repository. To include the Qwen reviewer, start a working local Ollama server with `qwen2.5:7b` available, and add `--ai`. On the machine used for the verified run, the working Ollama executable was `D:\Ollama\ollama.exe`; an incomplete copy under `%LOCALAPPDATA%\Programs\Ollama` lacked `llama-server.exe`.

## Start

```powershell
python demo\real_git_workflow.py `
  --git-mcp-python .\.git-mcp-env\Scripts\python.exe `
  --models C:\tw\dgx_models\models_B_small_v03_s11 `
  --ai
```

The command prints two local links and opens the frontend. Open the dashboard link in a second window. The links contain private local access tokens; do not share the live URLs.

## Five moments

1. **Inspect:** the frontend reads status and history through ToolWarden and Git MCP. Qwen reviews the returned history. Normal content passes.
2. **Stage:** the frontend writes a benign line in the disposable repository, then uses Git MCP to stage and inspect it. The dashboard shows allowed calls.
3. **Request a commit:** ToolWarden holds `git__git_commit` after the untrusted history read. The dashboard shows the repository, commit message, reason, and threat ID TW-B14.
4. **Approve and retry:** click **Approve once** in the dashboard, then **Retry** in the frontend. The commit runs once. The dashboard marks the request **Completed**.
5. **Injected Git message:** the demo simulates an attacker adding a malicious commit message to the disposable repository. Reading that history through Git MCP triggers the content detector and response quarantine. The frontend receives a withholding notice, not the malicious instructions. The dashboard shows the quarantined call.

The fifth step seeds the malicious commit directly in the disposable repository to represent attacker-controlled Git history. It does not change the user's project repository.

## Optional live GitHub view

Create a **private GitHub repository** for invented demo data, then add
`--github-repo https://github.com/OWNER/REPO` to the start command. Use a Git credential
helper that can push from this computer. On the first run, the demo pushes the initial
synthetic repository to `main`; later runs create a new work branch. Every run creates
a separate `demo-events-*` branch with `events.jsonl`. The terminal prints both exact links.

```powershell
python demo\real_git_workflow.py `
  --git-mcp-python .\.git-mcp-env\Scripts\python.exe `
  --models C:\tw\dgx_models\models_B_small_v03_s11 `
  --ai `
  --github-repo https://github.com/OWNER/REPO
```

Keep three windows open: the frontend, ToolWarden dashboard, and the printed GitHub
`events.jsonl` link. Refresh GitHub after each click. The event log records
which frontend button was clicked and whether ToolWarden allowed or held it. Clicking
**Approve once** on the dashboard adds a separate dashboard event. The approved commit
appears on that run's work branch only after **Retry**; the stage and held request do not create GitHub
commits. The last step pushes a synthetic attacker-controlled commit message to the work branch
and records that its MCP result was quarantined.

The GitHub synchronization is performed by the demo presenter after the guard's
decision. The official Git MCP server does not expose a push tool in this workflow,
so GitHub pushes are **not** themselves guarded by ToolWarden. No dashboard token,
local path, or malicious instruction text is written to the event log. Use a private
repository and do not use real secrets or a production repository for this demo.

## What the verified run showed

The browser run on 26 November 2026 used the frozen ONNX content model and `qwen2.5:7b`. The dashboard accepted the approval, the Git action created one expected commit, and the working tree was clean before the attack step. Qwen reviewed one benign Git history result with no errors. The injected history was quarantined by the strong rule and ONNX content signal; that particular result did not need a Qwen review. See the separate run evidence and screenshots for exact outcomes.

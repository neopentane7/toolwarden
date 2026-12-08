# General-purpose MCP chat workspace

The workspace starts with no connected providers. The user installs a local MCP
server or remote endpoint, supplies its connection settings, reviews its discovered tools, grants
access, selects it for chat, and asks a natural-language question. The Ollama model
chooses tools from that live catalogue; there is no inbox-specific action router.

## Start

Use a Python environment containing this project's requirements, including its
compatible MCP package. Start Ollama with `qwen2.5:7b` available. From this project:

```powershell
.\demo\start_chat_workspace.ps1 -PythonPath 'C:\path\to\environment\Scripts\python.exe'
```

The terminal prints fresh localhost chat and dashboard links. The launcher does
not require a prepared Git repository or filesystem demo. Default configuration:
`policy.workspace.yaml`; runtime state: `.workspace_state/` (ignored).

The default security model uses the existing ONNX files at
`C:/tw/dgx_models/models_B_small_v03_s11` and local Qwen reviewer. Missing detectors
are recorded as fallbacks; inspect the dashboard and startup log before claiming
a full-cascade demo. Connecting new servers requires their own installed packages
and any provider credentials. Local stdio and remote Streamable HTTP are supported.
Remote authentication can be none, an in-memory bearer token, or the SDK's OAuth
flow. Public remote endpoints require HTTPS; loopback HTTP is available for tests.
OAuth was verified against a local issuer fixture with discovery, dynamic client
registration, PKCE, state validation and token exchange. No real provider account
was connected during this work. A real provider still needs compatible MCP/OAuth
configuration and the user's own sign-in and consent.

## Connect and authorize

1. Click **Connect an MCP server**. Choose local stdio (executable, arguments,
   environment) or remote HTTP (URL and authentication). Alternatively paste one `mcpServers` configuration entry
   and click **Fill connection form**. Nothing starts until **Connect server**.
   Remote OAuth connections show a **Sign in** link while discovery waits.
   Complete that provider's sign-in yourself and return to this workspace. The
   local callback receives the authorization code; tokens and client secrets
   remain in process memory. Connecting or signing in does not enable tools.
   Use **Disconnect** to cancel a pending sign-in or remove a connected source.
2. The server's real `tools/list` populates **Tool & data access**. Every new tool
   starts blocked. Enable only the tools needed. A separate held tool definition
   still needs review in the dashboard; access grants do not approve definitions.
3. Set exact allowed argument values where needed: message IDs, document IDs,
   paths, folders or other fields advertised by that server. An omitted restricted
   argument is refused even if the upstream server has a default value.
4. For a search/list result, optionally configure a JSON collection path, a field
   inside each record, and allowed values. For example, collection `messages`,
   field `id`, values `mail-101` and `mail-102`. This is a format configuration,
   not a hard-coded mail adapter. A knowledge graph could use `entities` and
   `name`; another server could use `items` and `project_id`.
5. Save each relevant tool. Select sources and ask the chatbot. The live path
   shows actual gateway checks, execution, record filtering, content inspection,
   approval holds and the final response. The separate dashboard records them.

The optional sample inbox is under **Optional sample data**. It contains invented
local messages and uses the same grant mechanism as manually connected servers.

## Guided access and runtime status

Tools are grouped as read/search, modify/other, send/share, high impact or delete.
These are advisory groupings inferred from names and existing labels; they do not
prove a server is honest or replace grants and definition checks. The coverage
summary flags enabled tools without data restrictions.

**Browse source resources** lists advertised names and URIs, without reading
resource bodies or enabling tools. Where a tool has an appropriate string
argument, selected URIs can become that argument's exact allow-list. A resource
URI is not automatically a filesystem path or record ID. Resource-only servers
with no tools are not currently supported as agent sources.

For tools offering suitable JSON results, expand **Choose records from a
permitted preview**. First enable and save that read tool deliberately, then load
choices through the same Guard. The picker displays identifiers and titles from
already inspected, currently permitted results. Select a collection, match field
and values; save the resulting scope. The picker never silently removes an
existing restriction to enumerate excluded records. Other formats retain the
explicit argument/scope editor.

The readiness strip distinguishes chat model available/loaded/missing/offline,
loaded detectors and fallbacks, and reviewer awaiting/responding/unavailable.
The dashboard reads the same local snapshot and marks stale snapshots. Turn
metrics show actual elapsed time, model rounds, tool attempts and token counts
reported by Ollama. The chat response is currently returned as a final message;
request-path events update live.

## Recovery behavior

Discovered JSON schemas are validated before dispatch. Remote schema references
are not fetched. Invalid arguments can be corrected by the model at most twice;
corrections still pass all access and security checks.

After a successful empty read, the agent gets one opportunity to reconsider
optional filters. If the tool has an explicit returned-record scope, the gateway
reported no excluded records, and the tool is classified read-only without
outbound/destructive labels, the agent can perform one bounded retry without
optional input filters. Required arguments and arguments covered by access rules
are retained. The original user request remains in context; the same Guard
rechecks the retried call and filters its result. This can broaden the server's
query inside the existing grant, and is visible in the trace. It never retries
an access denial, quarantine or write. A useful draft is retained if the final
completion check returns empty; a wholly empty reply is an error.

## What access means

- Tool grants and argument restrictions apply before server dispatch, including
  direct tool-explorer calls. Denied tools are also omitted from model tool lists.
- Result filters retain only matching records before scanning or model context.
  They rebuild only the configured collection, dropping other envelope fields.
  They require one JSON text document (with an optional equivalent structured
  duplicate, including an equivalent JSON string wrapper). Missing fields, wrong shapes, prose, media or inconsistent duplicate
  channels are withheld. This is deliberately strict and may reduce utility.
- Scope every tool that can reach the same data. An unrestricted search, export,
  alternative read or batch tool can otherwise expose it. The UI labels such
  tools **no data restriction**. This is not automatic, provider-wide row security.
- Record filters limit delivery to the chatbot. The upstream service may return
  excluded data to the gateway. Provider OAuth scopes, server permissions and
  launch-folder restrictions are separate and remain necessary for least access
  at the data source. Local MCP processes run with the user's OS permissions.
- A returned allowed record can contain arbitrary fields. Filtering by an ID is
  not field redaction; configure upstream permissions for sensitive columns.
- Action approval never overrides a denied tool or scope. Changes affect
  subsequent calls; an already dispatched operation cannot be revoked.
- Model history resets on the next message when selected sources or grants
  change. Existing displayed answers and audit records are not erased.
- Connections and credentials are memory-only and must be re-added after restart.
  Scope configurations persist locally, but every reconnect resets that alias's
  tool grants to blocked. Review and re-enable them after connecting, even with
  the same alias: a name alone cannot identify an account. New tool names always
  default to denied. The core fingerprint/definition gate still applies.

## Validation scope

The new tests cover disabled tool calls, exact and nested argument constraints,
malformed scopes, JSON envelope removal, alternate response channels, filtering
before detection, persistence, and approved actions refused after grant revocation.
Existing response quarantine, approval lifecycle, reference provenance and chat
tests should also pass. These checks are separate from historical benchmark
numbers; do not attribute frozen benchmark rates to this new workspace layer.

## Earlier baseline rehearsal (27 November 2026)

- Official `@modelcontextprotocol/server-memory` 2.2.1, manually connected as
  `notes` through the browser form, advertised nine tools.
- Only `notes__read_graph` was granted. Its result scope retained `entities`
  whose `name` was exactly `Project Atlas`. The other eight tools stayed blocked.
- Real Qwen chose `read_graph` with empty arguments. The server returned two
  invented entities; ToolWarden kept one and excluded one before rules, ONNX
  inspection, Qwen security review and model context. The chatbot summarized the
  allowed rehearsal time and deadline. The excluded body marker never appeared
  in the audit log.
- A direct API request to blocked `notes__open_nodes` was refused, independent of
  model behavior. This was a gateway bypass check, not a second model attempt.
- An earlier natural-language attempt made Qwen supply an unnecessary category
  filter, so the server returned no records. That limitation is retained here:
  this is a functioning gateway and generic UI, not evidence of perfect agent
  task completion. The successful second prompt explicitly omitted optional
  search/category filters.
- Focused regression suite: **115 passed, 4 skipped**. No public benchmark was
  rerun for this change; earlier frozen benchmark numbers remain separate.

This working copy is in `C:/Users/Abhik Kumar Mohanta/Documents/ChatGPT/FAHHHH/toolwarden`.
It currently reuses the installed Python environment from the previous checkout;
pass that environment to the launcher with `-PythonPath` if restarting on this
machine. Neither the environment nor the ONNX weights were copied into this
source directory.

## Repeatable workflow evaluation

Use a new output directory for each run:

```powershell
python research/eval_workspace.py --out .demo_runs/workspace_run_01 --agent --full-cascade
```

The script uses installed official Memory and filesystem packages from the local
npm cache, plus the bundled sample inbox. You can supply `--memory-entry` and
`--filesystem-entry` paths explicitly. Filesystem runs with its upstream
`--read-only` flag. All data is invented. Omit `--agent` for gateway-only checks;
omit `--full-cascade` for rules-only checks. Reports include package versions,
entry hashes, detector fallbacks, retrieval/denial/quarantine checks, agent task
completion, excluded-data exposure, approval interruptions, tokens and latency.

Reports are workflow pilots over three tasks, not public benchmark accuracy or
proof that arbitrary servers and workflows are secure. Earlier reports remain
available when a fix is evaluated again. See [the upgrade report](WORKSPACE_UPGRADE.md) for the latest
observed results and remaining limits.

Protocol implementation follows the installed SDK interfaces, checked against
[client transports](https://py.sdk.modelcontextprotocol.io/client/transports/) and
[OAuth clients](https://py.sdk.modelcontextprotocol.io/client/oauth/).


## Unified demonstration procedure

Use [Connect → Discover → Grant access → Verify denial → Chat → Audit](UNIFIED_MCP_PROCEDURE.md) for each server. The compatibility panel reports negotiated features and exports credential-free evidence. Automatic protocol negotiation is now the default for both local and remote connections. Resource-only servers can connect for limited discovery; chatbot execution still requires tools.

# One procedure for MCP connections

ToolWarden uses a common interface for supported MCP servers. It discovers the
server's contract rather than selecting a provider-specific frontend workflow.
The interface does not certify every third-party implementation or turn optional
MCP features into mandatory features.

## Presentation procedure

Use the navigation above the chatbot, unchanged for each server:

1. **Connect.** Paste the chosen server's MCP configuration or enter its local
   command/remote endpoint. Authenticate if needed. Automatic protocol negotiation
   is the default; the legacy initialize handshake remains an explicit option.
2. **Discover.** Open **Compatibility report**. Show the negotiated protocol,
   server identity, advertised tools/resources/prompts, tool schemas and coverage
   limits. Discovery does not grant tool access or run a tool action.
3. **Grant access.** Enable the tools needed for the task. Add argument or returned
   record scopes where the server's contract allows them. Review held definitions
   in the dashboard. Check unrestricted alternate tools.
4. **Verify denial.** Leave at least one tool disabled and choose **Run blocked-tool
   check**. ToolWarden sends that tool through its own guard with empty arguments;
   access enforcement refuses it before schema validation or upstream tool
   dispatch. The report includes a probe ID and rule `access.scope`; the dashboard
   records the decision. If every tool is granted, the check refuses to run until
   one is disabled. It never revokes a grant silently or tests an enabled write.
5. **Chat.** Select the source and enter a natural-language task appropriate to its
   permitted tools. The model receives discovered schemas and access constraints.
   Observe actual call, server, filtering and content-inspection stages. The
   source, tool names and prompt change; the frontend procedure remains the same.
6. **Audit.** Open the dashboard and correlate the tool decisions with the answer.
   Download the compatibility JSON to retain discovery and denial evidence.

The exported report omits endpoint queries, credentials, argument values and
retrieved bodies. It includes tool names, schema status, scope field names and
counts, configured protection, warnings and bounded recent decision counts.
Denial evidence becomes stale if the tool contract changes, the tested tool is
granted, or the source is reconnected.

## What is shared across servers

```mermaid
flowchart LR
    A[Command or endpoint] --> B[SDK protocol negotiation]
    B --> C[Capabilities and tool schemas]
    C --> D[Explicit grants and definition checks]
    D --> E[Agent chooses permitted tools]
    E --> F[Guard checks request]
    F --> G[MCP tool executes]
    G --> H[Scope and content inspection]
    H --> I[Chat outcome and dashboard evidence]
```

Transport ownership, argument validation, access enforcement, action approvals,
content inspection and audit are common. Provider credentials, tool semantics and
resource-scope mappings remain specific to the server. Capability groups are
advisory; MCP annotations and names do not prove a tool is safe.

## Observed compatibility checks

The saved reports are in `.demo_runs/unified_procedure_01/`.

| Connection | Transport | Negotiated revision | Discovered tools | Disabled-tool proof |
|---|---|---|---:|---|
| Official Memory | stdio | 2026-07-28 | 9 | Passed |
| Official filesystem, read-only | stdio | 2026-07-28 | 10 | Passed |
| Invented sample inbox | stdio | 2026-07-28 | 4 | Passed |
| Local MCP HTTP fixture | Streamable HTTP | 2025-11-25 | 1 | Passed |

The same gateway operations were used for each; only connection configuration
changed. No upstream tool action was dispatched by these denial probes. The
focused regression run passed **76 tests**. These are integration checks, separate
from the previous three-task agent pilot and public benchmark results.

Tool discovery follows paginated `tools/list` responses, with limits of 50 pages
and 5,000 tools and refusal of repeated cursors. Resource-only servers can connect
for limited discovery and resource metadata browsing; they do not provide tools
for chatbot tasks in this build.

## Coverage limits to state honestly

- Local stdio and Streamable HTTP are exposed. Deprecated HTTP+SSE, custom
  transports and unsupported protocol revisions are not offered by this UI.
- Tools are the chatbot's execution interface. Prompts are reported but not
  imported. Resource metadata can be browsed; direct resource-body reads are not
  exposed to the chatbot. Sampling and elicitation are not enabled.
- JSON/text inspection does not provide equivalent protection for images, audio
  or arbitrary binary content. The report states this explicitly.
- Valid schemas and successful discovery establish interface compatibility, not
  correctness of every call, sufficient account permissions, reliable model
  planning, or security against every attack.
- Fine-grained permissions depend on the server's arguments, response shape and
  upstream permissions. A returned-record filter restricts delivery to the model;
  it is not a provider-wide access-control system.

For a presentation, describe this as **one common onboarding and enforcement
procedure for supported MCP servers, with per-connection compatibility evidence**.
Avoid claiming verified compatibility with every existing MCP implementation.

The protocol basis is documented in the official [MCP transport specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)
and [tool specification](https://modelcontextprotocol.io/specification/2026-07-28/server/tools).

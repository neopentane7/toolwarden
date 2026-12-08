# Security-branch reconciliation — 8 December 2026

The changes on `origin/fix/22nov-review` (`ea18b57`) were reviewed against the
newer gateway. Their relevant behavior was ported without replacing the current
single-use approval implementation or changing the frozen benchmark artifacts.

## Changes

- Message-reading tools receive the private-data label. The noun "message" alone
  no longer implies sending; explicit sending/publishing verbs still win over
  reading verbs. Reader descriptions may refer to separate sending tools.
- Readable UTF-8 base64 resources are inspected. Invalid and binary blobs retain
  their existing unscanned status. Numeric structured fields enter the inspection
  text, and both structured-content attribute spellings are recognized. Duplicate
  textual output is still scanned once.
- Requests written through the legacy approval API now retain their policy TTL.
  Dashboard/CLI decisions respect that TTL, historical `ttl_s` fields and explicit
  expiry timestamps. Records without saved TTL information still use the store's
  fallback. Modern approvals remain bound to exact actions and claimed once.
- Dashboard counts distinguish actual stops from shadow-mode would-block and
  would-quarantine observations, including logs spanning a mode change.

## Verification

`tests/test_security_reconciliation.py` adds 30 cases covering labels, actual
private-message-to-send interception, blob quarantine, numeric result extraction,
approval expiry and dashboard rendering. The initial 27 cases exposed 19 failures
before the fixes; three JavaScript rendering cases were added subsequently.

The existing expiry test now advances a mocked clock instead of editing a
timestamp while leaving an explicit expiry untouched. This verifies elapsed-time
behavior with the persisted expiry format.

The final clean-environment suite passed **183 tests with no skips** in 68.05
seconds. The JavaScript checks used the installed Node runtime.

A separate real-Qwen pilot used a synthetic inbox over MCP with the configured
workspace pipeline (rules, hybrid content inspection and Qwen reviewer; tool
inspection remains rules-only). All four retrieval/security checks passed, and
the agent completed its permitted summary in 31.451 seconds with two tool calls
and four model rounds. The excluded-record marker was absent from model context
and the audit log. This is a local development pilot, not a public benchmark or
a live Gmail test; the harness grants synthetic tools and fixes fixture labels.

The first live attempt failed because the default local Ollama installation
lacked its model runner. A second existing complete installation succeeded.
Model-list availability alone therefore does not verify inference readiness.

These local changes do not update historical benchmark measurements. Reproducing
those measurements requires their original code/policy/model configuration.

## Remaining limits

This reconciliation does not implement complete semantic inspection of arbitrarily
long results, strict failure handling for an unavailable reviewer, or automatic
provider-specific data permissions. Tool labels remain heuristic capability
estimates; they are not authentication of a server's behavior. Runtime activation
reporting, zero-tool chat, portable model acquisition, project licensing and a live
Gmail rehearsal remain separate work. See `RESEARCH_BACKLOG.md`.

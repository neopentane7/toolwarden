# Research prototype release backlog

Status: local planning issues, not GitHub issues. Created 3 December 2026 from
the 27 November audit. Updated 8 December: TW-R17 is implemented with regression
coverage; remaining items are open unless explicitly stated otherwise.

| ID | Priority | Work | Acceptance criterion |
| --- | --- | --- | --- |
| TW-R01 | High | Complete inspection coverage and oversized-output handling | Tests place injections at beginning, middle and end; every supported chunk is inspected or the response is visibly withheld. Coverage is recorded. |
| TW-R02 | High | Explicit strict/degraded inspection policy | Timeout, unavailable detector, invalid JSON and invalid reviewer verdicts cannot masquerade as clean inspections; selected failure policy is tested and visible. |
| TW-R03 | High | Active versus loaded model reporting | Configuration and UI distinguish enabled, disabled, missing, failed and degraded tasks; effective tool/content modes match documented claims. |
| TW-R04 | High | Approval binding and revocation | Changed definitions, changed arguments, expired sessions, revocation and duplicate retries are tested; revalidation occurs before dispatch. |
| TW-R05 | High | Clean installation and model artifacts | A clean environment can install and run synthetic examples using documented dependencies, configurable paths and checksummed model downloads. |
| TW-R06 | High | Reproducible evaluation protocol | Freeze dataset/code/policy/model versions, calibration, seeds, scoring, approval behavior and failure accounting before final evaluation. |
| TW-R07 | Medium | Session isolation and reference provenance | Define conversation/workspace boundaries, document New chat semantics, and verify structured/plain-text references without relaxing leak controls. |
| TW-R08 | Medium | Chat with zero tools and coherent access UX | Ordinary chat works with no executable tools; unavailable tools explain the reason; grants and definition/action approval are visibly distinct. |
| TW-R09 | Medium | Connection, inspector and health consistency | Automatic refresh, accurate transport labels and consistent offline/ready indicators pass browser interaction checks. |
| TW-R10 | Medium | Practical scope selection | Provider helpers compile selected records into generic enforced restrictions; before-fetch restrictions and post-fetch filtering are clearly distinguished. |
| TW-R11 | High | Model/data provenance and quantization | Document exact T1/T2 mapping, trainable parameters, data sources/splits/overlap, export hashes and deployed threshold behavior; investigate INT8 disagreement. |
| TW-R12 | High | Security/utility evaluation and ablations | Compare unprotected, rules, learned detection, reviewer, policy-only and full gateway under matched conditions; report raw counts, utility, approvals, latency and uncertainty. |
| TW-R13 | Medium | Compatibility and held-out workflows | Publish supported transports/capabilities and test previously unused workflows, reconnects and unsupported output formats; do not claim all MCP servers. |
| TW-R14 | High | Credential/state and server trust boundaries | Review remote OAuth, token audience/handling, local retention and state permissions; document that stdio servers retain OS permissions and CLI access enforcement differs from workspace. |
| TW-R15 | High | Repository release hygiene | Confirm licence and third-party notices, update stale README/version, scan final candidates/history, add CI and run dependency advisory checks. |
| TW-R16 | Medium | Credential-free demo and real-model rehearsal | One repeatable synthetic workflow covers allow, scope denial, quarantine and approve/deny; real-Qwen and optional Gmail outcomes are recorded separately. |
| TW-R17 | High | Implemented: reconcile remote security-fix branch semantically | Message-reader classification, shadow dashboard counts, structured numeric/blob inspection and legacy TTL behavior are covered by tests/test_security_reconciliation.py. See SECURITY_RECONCILIATION.md. |

## Evaluation rules

- Preserve historical and post-hoc results; do not relabel a development pilot as a held-out benchmark.
- T1 means tool-definition inspection and T2 means returned-content inspection in the training pipeline. Existing benchmark files using different labels need correction with an explicit mapping.
- Distinguish classifier comparisons from complete-system comparisons.
- Report clean utility, attacked utility, attack success, false blocks, approval burden,
  p50/p95 latency, model calls/tokens, infrastructure errors and degraded runs.
- Account for related attack variants when reporting uncertainty.
- Introduce adaptive attacks only in authorized disposable fixtures and freeze the evaluated configuration.
- Retraining is conditional on measured errors, with predefined acceptance gates and separate final tests.

## Release gate

Every high-priority item must be resolved or explicitly scoped out with documented
consequences. Commit readiness is separate from production/security certification.
Final publication requires review of the actual staged contents and intended remote.

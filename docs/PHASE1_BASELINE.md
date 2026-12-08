# Phase 1 source baseline

Prepared 3 December 2026. This is the reconciled working copy for subsequent
research-prototype development, not a new published release.

- Existing Git history is preserved through commit `c801ca944ad1c63bcfb92b12d22e0a909471dd77`.
- Working branch: `codex/research-prototype-phase1`.
- Intended origin: `https://github.com/neopentane7/toolwarden.git`.
- Reconciliation preferred the latest demo/workspace source for 10 differing files,
  retained 24 newer files, and preserved six older test-data fixtures absent from
  the latest demo folder. Another 106 source files matched exactly.
- Original source folders remain untouched. Separate source-only recovery archives,
  comparison records and SHA-256 manifests are stored outside this repository.
- Local credentials, Gmail state, event logs, cached environments, generated
  workspaces and model weights were not imported.
- Line endings were normalized in the new copy and `.gitattributes` records the policy.
- No changes have been committed or pushed during phase 1.

## Remote history review

GitHub main at `fb3307f7b02f1c67030eeac696cb84bf5a464e3d` is an ancestor of
the local baseline (four local commits ahead, none behind). The separate
`origin/fix/22nov-review` branch at `ea18b57406e2d8cd6137d8c3b1f32f57dbbd2360`
contains one divergent commit. It is fetched and preserved, not silently merged.
Its message-reader classification and shadow dashboard-count fixes are absent in
the current build. Result-format and approval-TTL changes overlap newer code and
need semantic review. TW-R17 tracks reconciliation before release; do not blindly
replace newer modules with the older branch versions.

## Verification

The reconciled checkout passed 149 tests with four optional scikit-learn checks
skipped in 61.14 seconds, using isolated Git configuration. JUnit evidence is
stored in the external phase-1 evidence directory. Dependency/setup reproducibility
is not established by reusing the existing environment.

## Sensitive-data review

Selected secret patterns were scanned in candidate source and every unique blob in
the inherited local history. Three findings are the same standard AWS documentation
example access-key identifier in synthetic test fixtures, not discovered live keys.
The example values remain necessary for disclosure tests. Pattern scanning does not
prove absence of all secrets; final candidate/history review remains a release gate.

Ignore rules are not retroactive: files already committed can remain in history.
Synthetic disclosure fixtures, including `demo/testset/data/config.env`, are
intentionally retained. Do not replace these with real credentials.

## Baseline limitations

The inherited environment is used only to verify this reconciliation. Clean setup,
dependency locking and installation are subsequent work. Models are external local
artifacts; retaining their hashes does not make those artifacts redistributable.
No Gmail connection or personal message retrieval is required for phase 1.

The issue inventory is in [RESEARCH_BACKLOG.md](RESEARCH_BACKLOG.md).

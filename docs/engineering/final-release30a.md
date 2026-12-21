# AAP-30A — Final blocker closure

This is remediation, not a new feature phase. AAP-29 main ba1b3ec passed CI including candidate provenance. AAP-30 candidate ran 302 tests; 301 passed and the guide inventory failed because the new eighth guide was not registered. Fix the inventory and guide index; acceptance awaits the repaired exact commit.

## Distribution defects

The existing NOTICE was absent from wheel and source distribution. Both now include LICENSE and NOTICE, with explicit metadata and exact package inventory. The verifier checks full METADATA against the declared fixed header and source README, exact WHEEL tag and license/notice equality between packages. Negative tests recompute RECORD after substitution, so invalid metadata cannot pass by merely updating checksums. There are no published prereleases to migrate; new candidate releases must use the corrected package contract. Synthetic baseline builds use the current packaging backend and carry forward the original runtime baseline; they are not original beta artifacts.

## Dependency disposition

PRs #4 and #7 update only one half of CodeQL init/analyze, #8 updates SARIF, #5 updates attest, #6 updates checkout. Consolidate exact pins and policy in one candidate to avoid incompatible CodeQL versions or stale allowlist entries. Upstream commit metadata returned verified signatures and upstream LICENSE files showed MIT for checkout, attest and codeql-action. Compare results: checkout old to new diverged (34 commits/78 changed files), attest ahead (63/33), CodeQL ahead (111/35). Checkout target is already used by CodeQL and Scorecard. These are scoped observations, not complete review of upstream code or transitive dependencies. All five PRs remain open until the consolidated candidate passes CI, exact main attestations and maintainer disposition. Do not flip transitive_ci_review or advisory_status without real review. No additional paid service or runtime dependency is introduced.

## Independent review and release

[Volunteer invitation #42](https://github.com/Parsa-Emami/agent-action-proof/issues/42) requests a genuinely independent reviewer and three real consenting participants using synthetic fixtures. No sessions observed; no identity data, secrets or private review uploaded. Existing source gap report enumerates missing statements and branches; full gap disposition, independent audit and actual exact-main soak are still open. Retain all existing gates. Public source already exists; beta/RC/stable publication is separate. No tags or releases created. See [status](../../spec/aap30a/status.json).

## Portability evidence and the retained package

The original PR run [46847682882](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46847682882) had a cancelled macOS job. Its two successful platforms cannot close the matrix. CI still requires all three systems and verifies their reports before running the Linux suite. After building and checking the release candidate, it repeats verification against the actual retained distribution files.

```sh
python3 scripts/portability_acceptance.py --verify-root dist/portability26 \
  --match-directory dist/aap24 --output dist/qa24/portability.json
```

The final report records both Linux package digests only after validating package contents and matching the wheel and sdist to the Linux offline installations. Extra entries, links, incomplete reports and mismatched hashes fail the job. Windows and macOS must each pass their own offline installation and reader checks. Their support remains limited to packaging and formats. The check neither requires identical compression across platforms nor establishes independent provenance.

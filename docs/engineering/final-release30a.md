# AAP-30A — Final blocker closure

The original guide inventory omitted the eighth guide. The repaired [revision 2a32aad](https://github.com/Parsa-Emami/agent-action-proof/commit/2a32aadaf8093d6520c5361530ba72e735661c6a) passed [304 tests and package verification](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/50766713344/job/156659529240). Linux, macOS and Windows all completed their adapter format and portability jobs. The [main attestation job](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/50766713344/job/156660500659) verified the build provenance and the CycloneDX and SPDX attestations.

The [two-hour run](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/50766708228/job/156659114650) completed 7,169 cycles, 35,845 adapter operations and 143,380 inspections on synthetic fixtures. These measurements apply only to that commit. Repeat the assessment on a new release candidate before promotion.

## Distribution defects

The existing NOTICE was absent from wheel and source distribution. Both now include LICENSE and NOTICE, with explicit metadata and exact package inventory. The verifier checks full METADATA against the declared fixed header and source README, exact WHEEL tag and license/notice equality between packages. Negative tests recompute RECORD after substitution, so invalid metadata cannot pass by merely updating checksums. There are no published prereleases to migrate; new candidate releases must use the corrected package contract. Synthetic baseline builds use the current packaging backend and carry forward the original runtime baseline; they are not original beta artifacts.

## Dependency disposition

PRs #4 and #7 update only one half of CodeQL init/analyze, #8 updates SARIF, #5 updates attest, #6 updates checkout. Consolidate exact pins and policy in one candidate to avoid incompatible CodeQL versions or stale allowlist entries. Upstream commit metadata returned verified signatures and upstream LICENSE files showed MIT for checkout, attest and codeql-action. Compare results: checkout old to new diverged (34 commits/78 changed files), attest ahead (63/33), CodeQL ahead (111/35). Checkout target is already used by CodeQL and Scorecard. These are scoped observations, not complete review of upstream code or transitive dependencies. Check each outstanding dependency proposal against the pinned versions before changing or closing it. Do not flip transitive_ci_review or advisory_status without real review. No additional paid service or runtime dependency is introduced.

## Independent review and release

[Volunteer invitation #42](https://github.com/Parsa-Emami/agent-action-proof/issues/42) requests a genuinely independent reviewer and three real consenting participants using synthetic fixtures. No sessions observed; no identity data, secrets or private review uploaded. Existing source gap report enumerates missing statements and branches; full gap disposition and an independent audit are still open. Retain all existing gates. Public source already exists; beta/RC/stable publication is separate. No tags or releases created. See [status](../../spec/aap30a/status.json).

## Portability evidence and the retained package

The original PR run [46847682882](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46847682882) had a cancelled macOS job. Its two successful platforms cannot close the matrix. CI still requires all three systems and verifies their reports before running the Linux suite. After building and checking the release candidate, it repeats verification against the actual retained distribution files.

```sh
python3 scripts/portability_acceptance.py --verify-root dist/portability26 \
  --match-directory dist/aap24 --output dist/qa24/portability.json
```

The final report records both Linux package digests only after validating package contents and matching the wheel and sdist to the Linux offline installations. Extra entries, links, incomplete reports and mismatched hashes fail the job. Windows and macOS must each pass their own offline installation and reader checks. Their support remains limited to packaging and formats. The check neither requires identical compression across platforms nor establishes independent provenance.

## Retained installation evidence at promotion

Use the final `portability.json` from the CI job. The earlier
`portability-inputs.json` omits the link to the retained distributions and
cannot be submitted for promotion. Beta readiness checks the candidate
version, commit, three platform scopes and the digest of each platform
report. The Linux record must contain the SHA-256 values of both installed
packages. The beta and stable preflights compare those two values with the
verified release assets before recording success. Windows and macOS retain
their package and format scope.

The QA counters must be JSON integers. The beta, RC and stable checklists
must supply exactly the declared keys with JSON `true` for each approval.
If an older run lacks installation evidence, rerun CI and obtain a fresh
review of those exact artifacts. Never edit an approved evidence bundle.
The independent participant and review requirements in
[issue #42](https://github.com/Parsa-Emami/agent-action-proof/issues/42)
remain open.

## Coordinated workflow pins

Reviewed the individual proposals [#45](https://github.com/Parsa-Emami/agent-action-proof/pull/45),
[#46](https://github.com/Parsa-Emami/agent-action-proof/pull/46),
[#47](https://github.com/Parsa-Emami/agent-action-proof/pull/47) and
[#48](https://github.com/Parsa-Emami/agent-action-proof/pull/48) against
`a95f51d`. Apply the three CodeQL entry points and both download steps
together with the exact action inventory.

| Action | Reviewed release | Upstream comparison |
|---|---|---|
| CodeQL init, analyze, upload-sarif | [4.39.7](https://github.com/github/codeql-action/releases/tag/v4.39.7) | [158 commits ahead, 122 files](https://github.com/github/codeql-action/compare/915412ff23e8b7659517e607487dbeae018f2934...536ab0cf61cdc964bbc218ac93b5274e7c297b2c) |
| Download artifact | [8.0.2](https://github.com/actions/download-artifact/releases/tag/v8.0.2) | [5 commits ahead, 22 files](https://github.com/actions/download-artifact/compare/3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c...9000827ccba6bdab643e8b6fd33ac0654aef8333) |

GitHub reported verified signatures for both pinned commits. The CodeQL
annotated tag was unsigned and resolved to the pinned commit. The download
tag pointed directly at its commit. Both upstream project licenses are MIT
and all four action descriptors use Node 24. The review covered the proposed
diffs, release notes, commit and tag metadata, license files and entry points.
The CodeQL release includes an upstream security correction. The download
release updates retry handling and its artifact library. Workflow permissions,
triggers and inputs remain unchanged.

The comparison is a scoped review. Independent advisory disposition,
transitive dependencies and bundled code remain open. Keep both acceptance
flags unchanged. Verify the exact inventory using `python3 scripts/check_dependencies.py`
and `python3 -m unittest discover -s tests -p test_supply_chain.py`. Revert
the allowlist and workflow changes together if a compatibility failure requires
rollback.

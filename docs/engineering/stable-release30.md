# AAP-30 — Stable release and final engineering acceptance

The repository is public under Apache-2.0. No beta, RC or stable release existed when this work began. AAP-28A merged as d8eb13b. The active version remains 0.1.0.dev26; 1.0.0 is a reviewed packaging target, not a release. There is no zero-bug or production certification claim.

## Final gate

First complete real beta and RC publication and feedback, independent security/architecture review, defect closure, supply-chain and license disposition, actual prerelease upgrade/rollback checks and exact candidate CI, CodeQL, coverage, two-hour soak and attestation evidence. Keep the existing ruleset active. The signed reviewer enrollment and review from AAP-27A must refer to the exact promoted stable main revision. The authority also signs a separate stable approval containing schema_version aap-stable-acceptance/1, source_commit, version, prereleases (both published tag commits and verified asset SHA-256 maps), evidence_sha256 (the four AAP-27A reports plus rc-compatibility.json and coverage-gaps.json), artifact_sha256, review_sha256, checks (the exact CHECKS set in the script, all true) and UTC expires_at. Sign raw JSON prefixed with AAP/stable-acceptance/1 and a zero byte. Obtain the authority key fingerprint independently. The authority must actually verify all assertions; never use test fixtures as evidence.

Run from a clean full clone with fetched main and tags and a reviewed gh CLI. Use the same independent review files as the beta preflight plus --stable-approval and --stable-signature. Supply --ci-run, --assessment-run, --codeql-run and --root-pin. The script downloads and verifies published beta/RC assets, tags and main-workflow attestations, exact stable CI artifacts, source/package content, both SBOMs, coverage gap inventory, soak, compatibility and signed review. It does not mutate GitHub. A successful result permits manual draft review, not publication or certification. No input runs a status-only check; --require-ready without inputs exits nonzero.

The tag-triggered workflow is now read-only; it verifies a matching stable tag and builds packages, but cannot draft or publish. Only a maintainer with independently verified current preflight evidence may manually create a stable draft, upload the seven exact verified CI artifacts, download them and recheck hashes, tag, notes and provenance before separately deciding to publish. Do not upload private reviewer data. No automatic publish, no PyPI upload, no bypass. A failed preflight is a blocker.

## Open-source maintenance

See [support](../../.github/SUPPORT.md), [security](../../SECURITY.md), [contributing](../../CONTRIBUTING.md), [license](../../LICENSE), [notice](../../NOTICE) and [release checklist](../guides/release-checklist.md). The known limitations remain part of release notes. See [status](../../spec/aap30/status.json). Full independent code review, CI transitive advisory inventory, external evidence, actual release transitions and zero known unresolved critical/high findings are not established by this commit.

See [AAP-30A blocker ledger](final-release30a.md) for unresolved review and distribution remediation. Candidate builds use the updated NOTICE-bearing packaging contract.

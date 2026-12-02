# AAP-28 — Public beta release engineering

R15 requires a verified prerelease, green exact-candidate CI, active rules, verified signed assets and disclosed limitations. This implementation prepares the workflow without releasing anything. AAP-27 merged as [6076f52](https://github.com/Parsa-Emami/agent-action-proof/commit/6076f520ffee4cf09d85ed7c42debc4e19cd4f7d). AAP-27A's previous candidate source coverage passed (3031/3726 lines, 979/1342 branches); it does not apply to a new revision. The two-hour soak and external acceptance must be repeated on exact main.

## Candidate version and promotion

The reviewed beta target is 0.1.0b1 (tag v0.1.0b1), but the checkout remains 0.1.0.dev26. The deterministic backend and artifact verifier recognize the beta format; tests build and compare two beta wheel/sdist pairs from a temporary synthetic source copy. They do not publish the beta or prove beta runtime acceptance. After real AAP-27A acceptance, submit a separate version-promotion PR changing pyproject.toml, aap/__init__.py and the exact performance candidate pin plus its test. Re-run full CI, CodeQL and extended coverage/soak on exact promoted main. Do not carry forward a signed review from a different commit. Independently review dependency policy and record actual dispositions; never change open statuses merely to pass the gate.

## Verified draft path

Run on a clean Linux checkout of the promoted exact main, with reviewed GitHub CLI and a privately retained trust pin. Fetch main and tags before invocation. The operator must possess genuine AAP-27A authority enrollment, reviewer-signed document and authority approval binding the exact evidence files, not fixtures. Use the three successful main workflow run IDs:

```sh
python3 scripts/beta_release28.py --ci-run CI_ID --assessment-run ASSESSMENT_ID --codeql-run CODEQL_ID \
  --root-key /private/root.raw --root-pin SHA256 --enrollment /private/enrollment.json \
  --enrollment-signature /private/enrollment.sig --review /private/review.json \
  --review-signature /private/review.sig --approval /private/approval.json \
  --approval-signature /private/approval.sig --output dist/beta28/preflight.json
```

The default command downloads the exact successful main-run artifacts, rejects PR runs, stale commits, wrong workflow or fork, checks live branch/ruleset, verifies evidence and raw coverage hash, verifies every package member against Git source, validates integrity and both SBOM formats and verifies GitHub provenance and SBOM attestations from main CI. It refuses dev versions, missing external acceptance, unaccepted dependency reviews, absent artifacts and invalid signatures. It does not create a release by default. The operator pin is an out-of-band trust input, not a key automatically trusted by GitHub.

Only after a verified preflight, explicitly create the exact annotated or lightweight beta tag on accepted main using the authorized maintainer process. Re-run with --create-draft --confirm-tag v0.1.0b1 to recheck current main, tag, review and artifact hashes and create a **draft prerelease** with seven previously attested assets. It never publishes, overwrites or deletes an existing release and does not create tags. GitHub credentials are supplied by the operator; none are embedded. If the CLI errors, inspect the remote draft state before retrying. A failure is not proof of absence of a remote draft. Existing stable draft workflow does not handle beta tags.

Manually inspect the draft, downloadable asset checksums, prerelease flag, notes, signed evidence and support policy; publication is a separate authorized decision. Do not mark as latest stable release or publish to PyPI. The [release notes](beta-release-notes.md) declare runtime limits. See [policy](../../spec/aap28/release-policy.json) and [readiness](beta-readiness27a.md).

No public beta, real independent review or production certification has occurred. AAP-29 remains gated on actual beta feedback, defect disposition and exact RC acceptance.

AAP-28A adds a read-only --verify-draft mode, mandatory post-create download/hash checks and a source coverage gap ledger; see [final beta acceptance](final-beta28a.md).

# AAP-28A — Final beta acceptance and controlled publication

AAP-27A was merged into main as [6281e0c](https://github.com/Parsa-Emami/agent-action-proof/commit/6281e0c63d1b100b44eed16431b350930f4a28a7). AAP-28's initial dependency check rejected the internal scripts imports; the first-party package marker was committed as 90d1b87. The status record does not assert recovery CI success.

## Coverage and defect closure

The extended assessment now independently recomputes the coverage summary from raw coverage JSON and passing test evidence, retains exact missing line and branch inventories per module, and enforces minimum 80% line and 70% branch coverage (parent process and threads only). These conservative engineering floors are not proof of full coverage, and the authority still must review remaining gaps. The prior AAP-28 candidate measured 3031/3726 lines and 979/1342 branches with 288 tests; it cannot be reused for the promoted revision. The new report is bound by the raw coverage hash and is recomputed during beta preflight. The workflow also covers package version and backend changes.

Additional negative tests exercise coverage manipulation, insufficient coverage, archive duplicate members, bounded and symlink artifact reads, ruleset regressions, release metadata substitution and downloaded artifact tampering.

## Remote draft acceptance

The preflight from [AAP-28](public-beta28.md) remains mandatory, including authentic external acceptance and exact-main CI, two-hour soak, CodeQL, dependency policy, package integrity, SBOM and provenance attestations. It now also checks pull-request protections. Creation explicitly requires the matching tag and remains draft-only. After creation the CLI checks exact draft/prerelease status, title, notes, inventory and sizes, downloads all seven assets into a fresh temporary directory, compares each SHA-256 to the previously attested local bytes, checks metadata again and confirms main and tag. A separately invoked --verify-draft does the same read-only verification without creating a draft. An error after a write leaves remote state unconfirmed: manually inspect it before retrying. No delete, overwrite or publication operation is provided.

## Remaining real-world gates

The authority must enroll a genuinely independent reviewer and verify evidence of three real consenting participants, review all unresolved coverage gaps, adjudicate the known defects, and approve actual dependency/advisory dispositions. The source remains 0.1.0.dev26 until a separate authorized promotion PR. All acceptance and attestations must then be repeated for the exact beta main revision; no tag or public release was created. The two-hour hosted soak cannot be replaced with smoke tests or accelerated clocks. See [status](../../spec/aap28a/status.json). AAP-29 is contingent on actual public beta feedback.

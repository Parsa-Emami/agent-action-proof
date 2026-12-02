# AAP-26 — Deployment and portability candidate

Scope: R14/R16, supported-platform and packaging matrix. AAP-25 was merged as [043c649](https://github.com/Parsa-Emami/agent-action-proof/commit/043c64928948635c9d14126260cbdc5f1a5fb690) after [CI](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46832397603) and CodeQL passed. Independent discovery is still open.

| Platform | Proposed supported scope | Runtime limits |
|---|---|---|
| Ubuntu 24.04 Linux runner | Candidate full local synthetic runtime; wheel and sdist | Requires procfs, root-controlled /usr/bin/openssl, private SQLite, Linux worker restrictions |
| Windows hosted runner | Distribution build/install, CLI version, offline adapter normalization | Secure reader fails closed; no full gateway/API support |
| macOS hosted runner | Distribution build/install, CLI version, offline adapter normalization | Secure reader fails closed; no full gateway/API support |

Python 3.11+ is the declared minimum; observed runner Python versions are recorded rather than assuming every Python version or architecture has passed. The matrix does not certify all Linux distributions, versions, CPUs, WSL, network filesystems, or production deployments. Native Windows/macOS secure descriptor semantics and process containment need separate reviewed implementations; do not substitute an unsafe reader or relax permissions.

## Reproducible distribution gate

```sh
python3 scripts/portability_acceptance.py --target linux --output dist/portability26/report.json
python3 scripts/package_acceptance.py --retain
```

On Windows use the runner's python and target win32; on macOS use python3 and target darwin. The first command builds each distribution twice, validates the archive inventory/RECORD with the existing governance verifier, installs each in a separate fresh virtual environment outside the source checkout with no dependency resolution or package index, checks metadata and console entry point, verifies five installed adapter formats and confirms the installed reader boundary. Source fixtures remain unchanged. This is a no-index installation test, not OS-level network isolation or a cross-host byte reproducibility claim.

CI retains one source-commit-bound report per platform and fails the required Local tests job if any platform fails or any report is missing, duplicated, stale or overclaims support. Existing Linux signed SDK, installed loopback API, performance, synthetic safety and supply-chain regression remain mandatory. Main candidate attestations run only after the full matrix and existing required checks pass. An unsigned CI report is not an independent attestation.

## Deployment procedure

Use an unprivileged dedicated local Linux account with reviewed Python and system OpenSSL, procfs, private local filesystem and adequate resources. Verify source commit, distribution hashes, source-bound integrity manifest and signed provenance/SBOM from the exact candidate. See [supply chain](supply-chain.md), [installation](../guides/quickstart.md) and [operations](../guides/operations.md). Create a new private virtual environment for the candidate. Install the verified exact wheel path using pip install --no-index --no-deps; run aap --version and pip check in that environment. Keep trust and evidence outside the installation directory; use explicit private absolute paths. Never expose the optional API beyond IPv4 loopback. No system-wide installation or background service is required.

## Recovery and rollback

Retain verified previous artifacts and their independent anchors. Stop all writers and services before changing versions. Back up SQLite with an appropriate SQLite-aware method, preserve evidence and anchors independently, and test read-only verification from the new isolated environment before switching. On failure, stop the new version and return to the previously verified environment for read-only analysis; do not roll back approval state, restore stale stores, retry uncertain dispatch, or bypass anchor mismatches. Resume synthetic dispatch only after independent reconciliation of the active store and trust state. No automated state migration or rollback guarantee is asserted.

## Optional containers

Docker is not adopted: base-image dependency review, digest pinning, non-root UID mapping, procfs/OpenSSL trust semantics, no-new-privileges, private volume ownership, read-only filesystem, local network isolation, SBOM and independent runtime tests are not yet complete. A container is not a substitute for these controls. No Dockerfile or unreviewed image is introduced.

## Acceptance limits

The platform matrix is executable, not a claim that CI already passed. Linux full regression remains governed by AAP-24. Long-duration soak, independent security assessment, independent user evidence, full non-Linux runtime, ARM and additional Python-version coverage remain open. No stable release is authorized.

AAP-26 recovery: [initial CI](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46834445199) passed 271 tests and all three platform jobs but the performance gate still pinned the previous candidate version dev24. Update the exact candidate pin to dev26, retain the original dev23 baseline and all latency, memory and semantic budgets, and print comparison diagnostics even on failure. Recovery requires a fresh green run.

The first recovery run encountered a client-side BrokenPipe race in the saturated-connection test: admission rejection is sent immediately on connection, before reading any request body. The regression now reads that early HTTP 503 response directly, checks service_busy and false dispatch authorization, and retains the original four occupied worker slots. No server admission behavior or capacity limit is changed.

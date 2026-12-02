# Maintainer release checklist

- Confirm exact candidate main, protected branch, all required CI, CodeQL, source coverage and completed two-hour soak.
- Confirm actual published beta and RC feedback, independent security review, genuine consented sessions, defect triage and closed critical/high findings.
- Independently review build tools, action pins, transitive dependencies, licenses and advisories. Never set acceptance flags without evidence.
- Verify clean reproducible packages, no-index install, public contract compatibility, safe offline downgrade and independent journal reconciliation. Never downgrade live approval storage or retry unknown dispatch.
- Verify all seven distribution files and main CI provenance plus CycloneDX and SPDX attestations for both packages. Keep private approval material outside the repository.
- Run stable preflight with exact candidate and independent approval files. Create a draft only after success. Verify remote tag and asset hashes again before manually publishing.
- State supported runtime scope, prerequisites, limits, known defects and support policy. No production guarantee.
- Record release URL, source SHA, version, evidence and support dates. Monitor reports and advisories; suspend affected release recommendation if a serious issue emerges.

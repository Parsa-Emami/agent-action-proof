# Architecture acceptance and implementation gates

The following gates are planned, not runtime evidence. All requirements are mapped to architecture modules and AAP-03 acceptance IDs in the machine-readable model. Design tests validate consistency, not implementation security.

| Gate | Required evidence | Closure phase | Acceptance |
|---|---|---|---|
| AG-01 | Module dependency DAG and offline isolation | AAP-05 | AT-10,AT-13 |
| AG-02 | Strict schema, bounded parsing and deterministic policy | AAP-06 | AT-01,AT-02,AT-17,AT-18 |
| AG-03 | Identity/issuer/audience and delegation negative tests | AAP-07 | AT-03 |
| AG-04 | Approval binding and atomic consumption across workers/restart | AAP-08 | AT-04,AT-05,AT-23 |
| AG-05 | Inert gateway zero unauthorized effect and timeout tests | AAP-09 | AT-06,AT-12 |
| AG-06 | Durable evidence lifecycle, checkpoint scope and recovery | AAP-11 | AT-07,AT-08,AT-23 |
| AG-07 | Canonical cross-language vectors and vetted signing backend | AAP-12 | AT-09,AT-18 |
| AG-08 | Offline replay deterministic and zero dispatch | AAP-13 | AT-10 |
| AG-09 | Risk explanation, safe reporting, optional interface decision | AAP-19 | AT-11,AT-14,AT-15,AT-16 |
| AG-10 | Measured budgets and privacy, resource and recovery hardening | AAP-22 | AT-17,AT-19,AT-20,AT-23 |
| AG-11 | Reviewed dependencies and release provenance | AAP-23 | AT-21 |
| AG-12 | Portability and independent acceptance | AAP-27 | AT-22,AT-24,AT-25 |
| AG-13 | Exact release candidate and stable release gates | AAP-30 | AT-26 |

AAP-04 review checklist: (1) all 26 requirements mapped, (2) module DAG and no verifier dependency on dispatch, (3) ten boundaries and all six STRIDE categories covered, (4) 30 risks have explicit mitigations and closure tests, (5) ten proposed ADRs, (6) protocol/trust schema and canonicalization open items explicitly tracked, (7) transaction and recovery linearization reviewed, (8) current CI green, (9) three actual user sessions and AAP-02 scope disposition, (10) maintainer and independent design review. No runtime feature is accepted by document integrity tests. Reviewer decisions and residual risk must be recorded, no fabricated review.

Open contract decisions before implementation: full trust-config/proof/receipt schemas, signer key lifecycle and signature encoding, cross-language canonical vectors, policy merge semantics and finding registry, reference time/revocation freshness bounds, resource budgets and filesystem support, MCP exact profile and dependency review. AAP-05 may prepare isolated foundation as a draft only; architecture freeze requires review. No dependency or release changes in this phase.

# AAP-14 — Explainable offline risk assessment

Baseline [10c1e6e](https://github.com/Parsa-Emami/agent-action-proof/commit/10c1e6e70c5f84b2a050bb94a48d0176cc9092e8), PR #21 merged after 164 tests and all checks passed. Experimental advisory model, not an empirically calibrated probability, live authorization gate, CVSS score or production risk acceptance.

## Architecture and trust boundary

M09 reuses the same bounded five-file AAP-13 loader and performs fresh cryptographic validation and historical replay. No accepted input score, weights, severity, report, policy override or arbitrary context fields. No adapter/gateway/store imports or execution. Verified operation and delegation depth are collected internally only after identity, policy, tool/argument binding and human approval all match under independently pinned archives. Fixed synthetic target and capability, no real resource classification. Rejected or missing context is never converted to a verified read. Unknown model signal maps to a fixed high-priority factor and is not echoed. Direct Python callers are trusted code, not a sandbox. Operator controls scope, latest anchor, historic trust and reference time; an attacker controlling those independent inputs can undermine assessment.

## Model aap-risk-rules/1

Ten dimensions: identity, capability, operation, target, delegation, approval, evidence, replay, authorization, coverage. Fixed catalog in aap/verification.py. Each factor has code, dimension, integer score (0–100), fixed explanation. Dimension score is maximum of its factors; null means not assessed. Overall and attempt scores are maximum, never averages or reductions for extra benign events. Duplicate factors count once. Minimal 0–19, low 20–39, moderate 40–69, high 70–89, critical 90–100. No scores below 10 in a successful anchored replay. Read 10, write 40, verified delegation 25 (two links) / 45 (three or more). Unknown or missing historical material at least 70, unconfirmed outcome 80, contradiction or duplicate consumption 100. Denial disagreement 75, not an assertion that denial was malicious. A rejected identity or approval can indicate attempted risk even when no dispatch claim was recorded. Evidence integrity is not a proof of real effects.

Invalid or operational replay has null score/unassessed severity, urgent or high review priority and unavailable confidence. Otherwise confidence bounded_historical only when complete reconstructed scope has no findings, unknown contexts or limitations; limited otherwise. All reports explicitly note unproven capture completeness, absent independent effect proof and noncalibrated heuristic. Scores are prioritization ordinal, not likelihood or authorization. Replayed-consistent data may still have high risk. Unknown codes cannot lower score. No external runtime risk model or configurable weights.

## Contract and usage

aap-risk-assessment/1 returns model_version, source_status, exit_code (same as replay), status, confidence, score, severity, review_priority, dimensions, sorted fixed factors, per-attempt ordinal/summary, limitations and false dispatch_authorized/independent_effects_verified/score_is_probability. No raw request/actor/approval ID, digest, args, tokens or error detail. No score if replay invalid or provider unavailable. Advisory only; no exit 0. Source findings remain visible as codes in factors; operational/invalid reports remain unassessed rather than assigning arbitrary numeric risk.

    python3 -m aap assess-risk --bundle replay.json --scope independent-scope.json --attestation attestation.json --evidence-trust trust.json --anchor anchor.json

Golden vectors in spec/aap14/golden-vectors.json; tests cover real signed read/write/delegation, missing archive, tamper, replay, provider failure, expired approval, deterministic CLI, bounds and 250 seeded monotonic/permutation/duplicate invariance trials. All weights and thresholds are maintainer-proposed defaults subject to domain calibration, independent review and real user research. No new Python dependency. AAP-12/13 external anchor service, live restore fencing, signed historical capture and production gates remain open.

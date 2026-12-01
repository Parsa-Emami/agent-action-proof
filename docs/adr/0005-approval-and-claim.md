# ADR 0005 — Request-bound single-use approval

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

Distinct human approver, verified exact binding and atomic committed claim with grant consumption.

## Alternatives and trade-offs

Reusable approvals, optimistic dispatch-before-commit and trust in booleans rejected. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-08 concurrency, expiry/revocation race and restart tests. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

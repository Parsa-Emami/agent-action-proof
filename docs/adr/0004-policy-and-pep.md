# ADR 0004 — Pure PDP and independent PEP

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

Exact match, deny precedence, immutable digest binding; PEP checks at dispatch; OPA optional adapter only.

## Alternatives and trade-offs

Model-based authorization and mandatory OPA are rejected for core. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-06/09 deterministic tests and independent counters. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

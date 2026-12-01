# ADR 0009 — No retry of unknown effects

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

Durable intent before dispatch, terminal receipt separate, unknown outcome incomplete; offline replay no side effects.

## Alternatives and trade-offs

Exactly-once external effect claim and automatic retry rejected. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-11/13 recovery, deterministic replay and no dispatch tests. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

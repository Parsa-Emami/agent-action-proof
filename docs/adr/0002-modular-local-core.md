# ADR 0002 — Local-first modular monolith

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

Stdlib-first package, separate offline and synthetic compositions; dependency DAG; no service or cloud mandatory.

## Alternatives and trade-offs

Microservices increase operational complexity; single file retains coupling. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-05 import checks and legacy compatibility; user discovery may change optional interface scope. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

# ADR 0007 — SQLite local durable store

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

BEGIN IMMEDIATE, unique grant/claim, WAL/FULL candidate, foreign keys, bounded busy handling; offline verifier read-only.

## Alternatives and trade-offs

In-memory only loses consumption; distributed DB premature. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-08/11/22 crash and restore tests, local filesystem constraints. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

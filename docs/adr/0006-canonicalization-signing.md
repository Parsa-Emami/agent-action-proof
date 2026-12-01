# ADR 0006 — Canonical evidence and signed checkpoints

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

RFC 8785 restricted profile, SHA-256 domain separation, Ed25519 candidate via vetted provider, trusted external scope.

## Alternatives and trade-offs

Plain json.dumps sort order, homemade signatures and hash-only assurance rejected. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-12 cross-language golden vectors, proof format and dependency/license review. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

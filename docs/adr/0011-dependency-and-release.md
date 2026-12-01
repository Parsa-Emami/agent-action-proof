# ADR 0011 — Reviewed supply chain and release gates

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

Keep mandatory runtime minimal, review pinned dependency locks/advisories and licenses before adoption, signed verified SBOM/provenance.

## Alternatives and trade-offs

Unpinned dependencies, release without evidence rejected. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-23/27/30 evidence and independent acceptance; remaining competitor transitive review open. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

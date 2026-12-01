# ADR 0003 — Explicit trust roots and verified identity

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

Separate local operator trust and time; typed identity context, purpose-specific issuers, exact audience and delegation intersection.

## Alternatives and trade-offs

Self-asserted fixture flags or remote key discovery are not authority. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-07 proof schema, reviewed library and negative issuer/scope tests. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

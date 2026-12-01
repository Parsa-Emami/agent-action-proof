# ADR 0008 — Synthetic MCP enforcement boundary

Status: Proposed | Date: 2026-12-01 | Phase: AAP-04

## Context

AAP-03 draft requirements; current PoC does not implement this decision. Discovery and comparative scope review are open.

## Decision

One pinned protocol profile and inert allowlist, no token forwarding, no external side effects or public listener.

## Alternatives and trade-offs

General proxy and auto-discovery expand attack surface. Review usability, privacy and failure implications in linked architecture documents.

## Consequences and acceptance

AAP-09 revalidate supported spec/SDK, test version mismatch and zero unauthorized calls. No production claim or dependency adoption until actual review and implementation evidence. See [architecture](../engineering/architecture-v2.md) and [acceptance](../engineering/architecture-acceptance.md).

# Configuration, security and operations

## Configuration

Use the checked-in [foundation configuration](../../examples/foundation-config.json) only as a limit example. The [local API template](../../examples/local-api-config.json) contains placeholders and is not runnable as provided. Use absolute operator-controlled paths, private canonical directories (0700) and owner-only files (0600), no symlinks or hard links for protected configuration. Generate independent random 32-byte bearer tokens privately and configure only SHA-256 digests with exact job grants. Keep trust, historical scope, anchor and evidence under operator control. Never accept paths or credentials from untrusted clients.

## Deployment boundary

Linux local experiment only; no public binding, reverse proxy, port forwarding, TLS termination or multi-tenant deployment. Run as a dedicated unprivileged local account, restrict filesystem access and process lifetime, and do not assume kernel resource limits provide a full sandbox. See [hardening](../engineering/security-hardening.md), [local API](../engineering/local-api.md) and [threat model](../threat-model.md). No production deployment is approved.

## Runbook and troubleshooting

| Symptom | Action |
|---|---|
| Exit 3 | Read report limitations and missing evidence; do not convert to success |
| Exit 2 | Check schema, size, paths, permissions and required flags |
| Exit 4 or HTTP 503/504 | Stop the operation; inspect bounded diagnostics, availability and configuration; never retry uncertain dispatch |
| HTTP 401/403 | Check the private token and allowed job grant; rotate through trusted config and restart |
| HTTP 429 | Stop traffic until quota recovery; do not bypass rate limits |
| Pending/unknown claim | Quarantine; stop all gateway processes; preserve store and independent anchor; reconcile only after quiescence |
| Anchor mismatch or restore | Halt dispatch, preserve original artifacts and independently verify retained checkpoint |
| Missing OpenSSL or incompatible OS | Use supported Linux with reviewed system OpenSSL; never bypass signatures |

Before backup or restore, stop all writers and follow the [recovery design](../engineering/persistence-recovery.md). Use SQLite-aware backup and preserve external anchors separately. Do not delete the database, consumed grants or journal to make a retry work. Reconciliation requires explicit --confirm-quiescent. Monitor only redacted local telemetry; see [observability](../engineering/observability.md). Report suspected vulnerabilities privately via [SECURITY.md](../../SECURITY.md).

## Migration and compatibility

Keep old verified distributions and read-only evidence copies. Compare SDK API version 1 and schema versions before upgrading. Test a new candidate in a separate environment; run legacy and report commands independently because exit semantics differ. Validate archive/manifest/attestations and repeat the package acceptance suite. Do not silently rewrite evidence or trust roots. Do not downgrade a live store or claim full runtime portability. API configuration from before AAP-22 may need private directory/file permissions; journal anchor is optional in legacy synthetic mode, not a complete rollback defense. See [SDK compatibility](../engineering/public-sdk.md) and [release governance](../engineering/supply-chain.md).

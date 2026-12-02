# Identity, policy, evidence and risk

1. Establish operator-controlled trust roots and a separately retained policy revision/digest. Verify signed identity and delegated scope; a valid identity is not authorization. See [identity](../engineering/identity-engine.md) and [policy](../engineering/policy-engine.md).
2. Bind human approval to the precise signed request, tool/version, target, arguments digest and trust snapshot. Respect expiration and revocation. Approval verification is read-only; consumption and dispatch claims are separate operations. See [approval](../engineering/approval-engine.md).
3. A synthetic gateway commits the unique claim before invoking an inert tool. Preserve pending/unknown claims. Exported local journals are not independently verified. See [journal](../engineering/evidence-journal.md).
4. Verify signed checkpoints and manifests with independently retained trust and anchor; never accept an anchor merely because it accompanied the evidence. See [cryptographic evidence](../engineering/cryptographic-evidence.md).
5. Replay requires separately pinned historical scope and archive material. Missing evidence remains unknown, not clean. See [offline replay](../engineering/offline-replay.md).
6. Risk is advisory; scores depend on bounded verified evidence and explicitly represented uncertainty. Unified reports redact input material and do not grant dispatch authority. See [risk](../engineering/risk-engine.md) and [reporting](../engineering/audit-reporting.md).

```sh
python3 -m aap report inspect --input spec/aap03/examples/evidence-incomplete.json --format audit-json
python3 -m aap simulate --list
```

The inspection exits 3; simulation inventory is source-only. Do not confuse a report content digest with a signature or a clean outcome with independent production certification.

import hashlib
import json
from dataclasses import dataclass

from .canonical import canonical_bytes, digest, verify_ed25519, CryptoUnavailable
from .domain import (ActionScope, ApprovalAssessment, ApprovalReason, IdentityReason,
                     PolicyContext, TrustConfig, parse_approval, parse_identity_chain)
from .policy import evaluate
from .trust import verify as verify_identity

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-08"


def compatible(identity, human):
    return (identity.purpose == "identity" and human.purpose == "approval"
            and (identity.audience, identity.policy_revision, identity.policy_digest)
            == (human.audience, human.policy_revision, human.policy_digest)
            and not ({key.public_key for key in identity.keys} & {key.public_key for key in human.keys})
            and not ({key.key_id for key in identity.keys} & {key.key_id for key in human.keys})
            and not ({key.issuer for key in identity.keys} & {key.issuer for key in human.keys}))


@dataclass(frozen=True, slots=True)
class ApprovalInputs:
    context: PolicyContext
    identity: TrustConfig
    human: TrustConfig
    chain: tuple
    grant: object

    @classmethod
    def from_bytes(cls, bundle, identity, human, proof, grant):
        actor_config = TrustConfig.from_bytes(identity)
        human_config = TrustConfig.from_bytes(human, purpose="approval")
        context = PolicyContext.from_bytes(bundle, actor_config.policy_revision, actor_config.policy_digest)
        return cls(context, actor_config, human_config, parse_identity_chain(proof), parse_approval(grant))

    def assess(self, request_id, now):
        deny = ApprovalAssessment
        if not compatible(self.identity, self.human):
            return deny(ApprovalReason.CONFIG)
        selected = next(((index, r) for index, r in enumerate(self.context.requests) if r.request_id == request_id), None)
        if selected is None:
            return deny(ApprovalReason.REQUEST_NOT_FOUND)
        index, request = selected
        identity = verify_identity(self.context, request, self.identity, self.chain, now)
        if identity.reason is IdentityReason.PROVIDER:
            return deny(ApprovalReason.PROVIDER)
        if not identity.identity_verified:
            return deny(ApprovalReason.IDENTITY)
        decision = evaluate(self.context).decisions[index]
        if not decision.policy_match or not decision.approval_required:
            return deny(ApprovalReason.POLICY)
        g, h = self.grant, self.human
        try:
            if parse_approval(json.dumps({"payload":json.loads(g.payload_json),
                                         "signature":g.signature.hex()}).encode()) != g:
                return deny(ApprovalReason.SIGNATURE)
        except Exception:
            return deny(ApprovalReason.SIGNATURE)
        if (g.request_id, g.actor_id, g.request_digest, g.policy_digest, g.audience) != (
                request.request_id, request.actor_id, request.request_digest,
                request.policy_digest, h.audience):
            return deny(ApprovalReason.BINDING)
        if g.approver_id in {link.subject for link in self.chain}:
            return deny(ApprovalReason.SEPARATION)
        if not h.revocation_as_of <= now < h.revocation_expires_at:
            return deny(ApprovalReason.STALE)
        key = next((k for k in h.keys if k.key_id == g.key_id and k.issuer == g.issuer), None)
        if key is None or g.approver_id not in key.root_subjects:
            return deny(ApprovalReason.KEY)
        if g.key_id in h.revoked_keys or g.approval_id in h.revoked_proofs or g.approver_id in h.revoked_subjects:
            return deny(ApprovalReason.REVOKED)
        if not key.not_before <= g.issued_at <= now < g.expires_at <= key.expires_at:
            return deny(ApprovalReason.TIME)
        if ActionScope.from_request(request) not in key.scopes:
            return deny(ApprovalReason.SCOPE)
        try:
            if not verify_ed25519(key.public_key, canonical_bytes("approval", json.loads(g.payload_json)), g.signature):
                return deny(ApprovalReason.SIGNATURE)
        except CryptoUnavailable:
            return deny(ApprovalReason.PROVIDER)
        deadline = min(g.expires_at, h.revocation_expires_at, self.identity.revocation_expires_at,
                       *(link.expires_at for link in self.chain))
        return ApprovalAssessment(ApprovalReason.VERIFIED, deadline)

    def claim(self):
        g = self.grant
        return (g.approval_id, g.request_id, g.request_digest,
                digest("approval", json.loads(g.payload_json)))


def snapshot(identity_raw, human_raw):
    return hashlib.sha256(hashlib.sha256(identity_raw).digest() +
                          hashlib.sha256(human_raw).digest()).hexdigest()

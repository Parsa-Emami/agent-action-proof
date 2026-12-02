import json
from dataclasses import asdict

from .canonical import canonical_bytes, digest, verify_ed25519, CryptoUnavailable
from .domain import ActionScope, IdentityAssessment, IdentityReason, parse_identity_chain

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-07"


def policy_payload(policy):
    return {"policy_id": policy.policy_id, "revision": policy.revision,
            "rules": [{**asdict(rule), "actor_ids": list(rule.actor_ids)} for rule in policy.rules]}


def request_payload(request):
    return {key: value for key, value in asdict(request).items() if key != "request_digest"}


def verify(context, request, config, chain, reference_time):
    def deny(reason):
        return IdentityAssessment(reason)

    if config.purpose != "identity":
        return deny(IdentityReason.KEY)
    if not config.revocation_as_of <= reference_time < config.revocation_expires_at:
        return deny(IdentityReason.STALE_REVOCATION)
    if (context.policy.revision != config.policy_revision
            or context.policy.digest != config.policy_digest
            or digest("policy", policy_payload(context.policy)) != config.policy_digest
            or request.policy_digest != config.policy_digest):
        return deny(IdentityReason.POLICY_BINDING)
    if digest("request", request_payload(request)) != request.request_digest:
        return deny(IdentityReason.REQUEST_BINDING)
    if context.audience != config.audience or request.audience != config.audience:
        return deny(IdentityReason.AUDIENCE)
    try:
        if type(chain) is not tuple or not 1 <= len(chain) <= 8 or parse_identity_chain(json.dumps({
                "schema_version":"aap-identity-proof/1","chain":[{"payload":json.loads(link.payload_json),
                "signature":link.signature.hex()} for link in chain]}).encode()) != chain:
            return deny(IdentityReason.SIGNATURE)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return deny(IdentityReason.SIGNATURE)
    except Exception:
        return deny(IdentityReason.SIGNATURE)
    if not chain or chain[-1].subject != request.actor_id:
        return deny(IdentityReason.SUBJECT)
    keys = {key.key_id: key for key in config.keys}
    prior = None
    prior_payload = None
    effective = None
    root_issuer = chain[0].issuer
    for link in chain:
        key = keys.get(link.key_id)
        if key is None or key.issuer != link.issuer or link.issuer != root_issuer:
            return deny(IdentityReason.KEY)
        if (key.key_id in config.revoked_keys or link.proof_id in config.revoked_proofs
                or link.subject in config.revoked_subjects):
            return deny(IdentityReason.REVOKED)
        if not (key.not_before <= link.issued_at <= reference_time < link.expires_at <= key.expires_at):
            return deny(IdentityReason.TIME)
        if link.audience != config.audience:
            return deny(IdentityReason.AUDIENCE)
        if link.request_digest != request.request_digest or link.policy_digest != config.policy_digest:
            return deny(IdentityReason.REQUEST_BINDING)
        payload = json.loads(link.payload_json)
        try:
            if not verify_ed25519(key.public_key, canonical_bytes("identity", payload), link.signature):
                return deny(IdentityReason.SIGNATURE)
        except CryptoUnavailable:
            return deny(IdentityReason.PROVIDER)
        if prior is None:
            if link.parent_digest is not None or link.subject not in key.root_subjects:
                return deny(IdentityReason.DELEGATION)
            effective = key.scopes
        else:
            if (not prior.may_delegate or link.parent_digest != digest("identity", prior_payload)
                    or link.issued_at < prior.issued_at or link.expires_at > prior.expires_at):
                return deny(IdentityReason.DELEGATION)
        if not link.scopes <= effective or not link.scopes <= key.scopes:
            return deny(IdentityReason.SCOPE)
        effective = effective & link.scopes & key.scopes
        prior = link
        prior_payload = payload
    if ActionScope.from_request(request) not in effective:
        return deny(IdentityReason.SCOPE)
    return IdentityAssessment(IdentityReason.VERIFIED)

from .domain import PolicyAssessment, PolicyContext, PolicyDecision, PolicyReason

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-06"


def _matches(rule, request):
    return (
        request.actor_id in rule.actor_ids
        and rule.tool_id == request.tool_id
        and rule.tool_version == request.tool_version
        and rule.operation == request.operation
        and rule.target_id == request.target_id
    )


def evaluate(context: PolicyContext) -> PolicyAssessment:
    policy = context.policy
    decisions = []
    by_scope = {}
    for ordinal, request in enumerate(context.requests, 1):
        if policy.revision != context.expected_revision:
            reason, required, conflict, count = PolicyReason.REVISION_MISMATCH, False, False, 0
        elif policy.digest != context.expected_digest or request.policy_digest != policy.digest:
            reason, required, conflict, count = PolicyReason.DIGEST_MISMATCH, False, False, 0
        elif request.audience != context.audience:
            reason, required, conflict, count = PolicyReason.AUDIENCE_MISMATCH, False, False, 0
        else:
            scope = (request.actor_id, request.tool_id, request.tool_version, request.operation, request.target_id)
            if scope not in by_scope:
                matches = tuple(rule for rule in policy.rules if _matches(rule, request))
                allows = tuple(rule for rule in matches if rule.effect == "allow")
                denies = tuple(rule for rule in matches if rule.effect == "deny")
                required = any(rule.approval_required for rule in allows)
                conflict = bool(allows and denies) or len({rule.approval_required for rule in allows}) > 1
                count = len(matches)
                if denies:
                    reason = PolicyReason.EXPLICIT_DENY
                    required = False
                elif not allows:
                    reason = PolicyReason.NO_MATCH
                    required = False
                elif required:
                    reason = PolicyReason.APPROVAL_REQUIRED
                else:
                    reason = PolicyReason.CLAIM_MATCH
                by_scope[scope] = reason, required, conflict, count
            reason, required, conflict, count = by_scope[scope]
        decisions.append(PolicyDecision(ordinal, reason, required, conflict, count))
    return PolicyAssessment(tuple(decisions), context.missing_requests)

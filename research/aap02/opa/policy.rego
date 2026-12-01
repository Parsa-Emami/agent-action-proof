package aap02.reference

import rego.v1

default allow := false

allow if {
    is_string(input.tool)
    is_string(input.principal)
    is_boolean(input.actor_verified)
    input.actor_verified
    input.policy_revision == input.expected_revision
    is_string(input.policy_revision)
    rule := input.rules[input.tool]
    is_array(rule.principals)
    every principal in rule.principals {
        is_string(principal)
    }
    input.principal in rule.principals
    is_boolean(rule.approval)
    approval_ok(rule.approval)
}

approval_ok(required) if {
    required == false
}

approval_ok(required) if {
    required == true
    input.approval.verified == true
    input.approval.expired == false
    input.approval.revoked == false
    input.approval.consumed == false
    is_string(input.request_digest)
    input.request_digest != ""
    input.approval.request_digest == input.request_digest
}

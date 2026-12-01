package aap02.reference

import rego.v1

read_request := {
    "tool": "read", "principal": "reader", "actor_verified": true,
    "policy_revision": "p1", "expected_revision": "p1",
    "rules": {"read": {"principals": ["reader"], "approval": false}}
}

write_request := {
    "tool": "write", "principal": "reviewer", "actor_verified": true,
    "policy_revision": "p1", "expected_revision": "p1",
    "rules": {"write": {"principals": ["reviewer"], "approval": true}},
    "request_digest": "synthetic-digest-1",
    "approval": {"verified": true, "expired": false, "revoked": false,
                 "consumed": false, "request_digest": "synthetic-digest-1"}
}

test_read_allowed if { allow with input as read_request }
test_write_allowed if { allow with input as write_request }
test_unknown_denied if {
    not allow with input as object.union(read_request, {"tool": "unknown"})
}
test_actor_denied if {
    not allow with input as object.union(read_request, {"actor_verified": false})
}
test_wrong_scope_denied if {
    not allow with input as object.union(read_request, {"principal": "other"})
}
test_revision_denied if {
    not allow with input as object.union(read_request, {"policy_revision": "p0"})
}
test_wrong_binding_denied if {
    not allow with input as object.union(write_request, {"request_digest": "synthetic-digest-2"})
}
test_missing_approval_denied if {
    not allow with input as object.remove(write_request, ["approval"])
}
test_expiry_denied if {
    a := object.union(write_request.approval, {"expired": true})
    not allow with input as object.union(write_request, {"approval": a})
}
test_revoked_denied if {
    a := object.union(write_request.approval, {"revoked": true})
    not allow with input as object.union(write_request, {"approval": a})
}
test_consumed_denied if {
    a := object.union(write_request.approval, {"consumed": true})
    not allow with input as object.union(write_request, {"approval": a})
}
test_malformed_principals_denied if {
    r := {"read": {"principals": "reader", "approval": false}}
    not allow with input as object.union(read_request, {"rules": r})
}

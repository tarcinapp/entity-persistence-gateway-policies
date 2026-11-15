package policies.auth.routes.entities.calc.default.policy

import data.policies.util.common.test as test

# ============================================================================
# Input helpers
# ============================================================================

user_id := "ebe92b0c-bda2-49d0-99d0-feb538aa7db6"

produce_input(roles, email_verified, ownerUsers, ownerGroups, visibility, validFrom, validUntil, task_name) := {
	"appShortcode": "tarcinapp",
	"taskName": task_name,
	"taskFamily": "calc",
	"encodedJwt": test.produce_token({
		"sub": user_id,
		"email_verified": email_verified,
		"groups": ["my-group"],
		"roles": roles,
	}),
	"originalRecord": {
		"_id": "abc123",
		"_name": "some-entity",
		"_ownerUsers": ownerUsers,
		"_ownerGroups": ownerGroups,
		"_visibility": visibility,
		"_validFromDateTime": validFrom,
		"_validUntilDateTime": validUntil,
	},
}

produce_input_with_viewers(roles, email_verified, ownerUsers, ownerGroups, visibility, validFrom, validUntil, viewerUsers, viewerGroups, task_name) := {
	"appShortcode": "tarcinapp",
	"taskName": task_name,
	"taskFamily": "calc",
	"encodedJwt": test.produce_token({
		"sub": user_id,
		"email_verified": email_verified,
		"groups": ["my-group"],
		"roles": roles,
	}),
	"originalRecord": {
		"_id": "abc123",
		"_name": "some-entity",
		"_ownerUsers": ownerUsers,
		"_ownerGroups": ownerGroups,
		"_visibility": visibility,
		"_validFromDateTime": validFrom,
		"_validUntilDateTime": validUntil,
		"_viewerUsers": viewerUsers,
		"_viewerGroups": viewerGroups,
	},
}

produce_owned(roles, email_verified, visibility, validFrom, validUntil, task_name) := produce_input(
	roles, email_verified, [user_id], ["my-group"],
	visibility, validFrom, validUntil, task_name,
)

produce_unowned(roles, email_verified, visibility, validFrom, validUntil, task_name) := produce_input(
	roles, email_verified, ["other-user"], ["other-group"],
	visibility, validFrom, validUntil, task_name,
)

active_from := "2020-01-01T00:00:00Z"

active_until := null

expired_until := "2021-01-01T00:00:00Z"

pending_from := null

# ============================================================================
# Admin — allowed on any record state, any visibility, any task name
# ============================================================================

test_allow_admin_app_wide if {
	allow with input as produce_owned(["tarcinapp.admin"], true, "private", active_from, active_until, "average-amount")
}

test_allow_admin_global_calc if {
	allow with input as produce_owned(["tarcinapp.calc.admin"], true, "private", active_from, active_until, "average-amount")
}

test_allow_admin_entities_calc if {
	allow with input as produce_owned(["tarcinapp.entities.calc.admin"], true, "private", active_from, active_until, "average-amount")
}

test_allow_admin_task_specific if {
	allow with input as produce_owned(["tarcinapp.entities.calc.average-amount.admin"], true, "private", active_from, active_until, "average-amount")
}

# Admin can calc on a record they don't own
test_allow_admin_on_unowned_record if {
	allow with input as produce_unowned(["tarcinapp.entities.calc.admin"], true, "private", active_from, active_until, "average-amount")
}

# Admin can calc on an expired record
test_allow_admin_on_expired_record if {
	allow with input as produce_owned(["tarcinapp.entities.calc.admin"], true, "public", active_from, expired_until, "average-amount")
}

# Admin can calc on a pending record
test_allow_admin_on_pending_record if {
	allow with input as produce_owned(["tarcinapp.entities.calc.admin"], true, "public", pending_from, active_until, "average-amount")
}

# ============================================================================
# Editor — same reach as admin
# ============================================================================

test_allow_editor_entities_calc if {
	allow with input as produce_unowned(["tarcinapp.entities.calc.editor"], true, "private", active_from, active_until, "average-amount")
}

test_allow_editor_on_expired_record if {
	allow with input as produce_owned(["tarcinapp.entities.calc.editor"], true, "public", active_from, expired_until, "average-amount")
}

# ============================================================================
# Member — mirrors findEntityById visibility rules (can_user_see_this_record)
# ============================================================================

# Owns the record, record is active → allowed
test_allow_member_owns_active_record if {
	allow with input as produce_owned(["tarcinapp.entities.calc.member"], true, "public", active_from, active_until, "average-amount")
}

# Owns the record, record is pending → allowed (pending is not passive)
test_allow_member_owns_pending_record if {
	allow with input as produce_owned(["tarcinapp.entities.calc.member"], true, "private", pending_from, active_until, "average-amount")
}

# Owns the record but it is expired → denied
test_deny_member_owns_expired_record if {
	not allow with input as produce_owned(["tarcinapp.entities.calc.member"], true, "public", active_from, expired_until, "average-amount")
}

# Record belongs to user's group, protected, active → allowed
test_allow_member_group_owned_protected_active if {
	allow with input as produce_input(
		["tarcinapp.entities.calc.member"], true,
		["other-user"], ["my-group"],
		"protected", active_from, active_until,
		"average-amount",
	)
}

# Record belongs to user's group but is private → denied (is_private blocks group ownership)
test_deny_member_group_owned_private if {
	not allow with input as produce_input(
		["tarcinapp.entities.calc.member"], true,
		["other-user"], ["my-group"],
		"private", active_from, active_until,
		"average-amount",
	)
}

# Record is public + active, member doesn't own it → allowed
test_allow_member_public_active_unowned if {
	allow with input as produce_unowned(["tarcinapp.entities.calc.member"], true, "public", active_from, active_until, "average-amount")
}

# Record is public but expired → denied
test_deny_member_public_expired_unowned if {
	not allow with input as produce_unowned(["tarcinapp.entities.calc.member"], true, "public", active_from, expired_until, "average-amount")
}

# Record is protected, member doesn't own → denied
test_deny_member_protected_unowned if {
	not allow with input as produce_unowned(["tarcinapp.entities.calc.member"], true, "protected", active_from, active_until, "average-amount")
}

# Task-specific role for a DIFFERENT task → denied
test_deny_member_different_task_role if {
	not allow with input as produce_owned(["tarcinapp.entities.calc.average-price.member"], true, "public", active_from, active_until, "average-amount")
}

# Member in viewerUsers, record is active → allowed
test_allow_member_in_viewerUsers if {
	allow with input as produce_input_with_viewers(
		["tarcinapp.entities.calc.member"], true,
		["other-user"], ["other-group"],
		"private", active_from, active_until,
		[user_id], [],
		"average-amount",
	)
}

# Member in viewerUsers, record is expired → denied
test_deny_member_in_viewerUsers_expired if {
	not allow with input as produce_input_with_viewers(
		["tarcinapp.entities.calc.member"], true,
		["other-user"], ["other-group"],
		"private", active_from, expired_until,
		[user_id], [],
		"average-amount",
	)
}

# Member in viewerGroups, protected, active → allowed
test_allow_member_in_viewerGroups_protected_active if {
	allow with input as produce_input_with_viewers(
		["tarcinapp.entities.calc.member"], true,
		["other-user"], ["other-group"],
		"protected", active_from, active_until,
		[], ["my-group"],
		"average-amount",
	)
}

# Member in viewerGroups, private → denied (is_private)
test_deny_member_in_viewerGroups_private if {
	not allow with input as produce_input_with_viewers(
		["tarcinapp.entities.calc.member"], true,
		["other-user"], ["other-group"],
		"private", active_from, active_until,
		[], ["my-group"],
		"average-amount",
	)
}

# ============================================================================
# Visitor — only allowed on public + active records (email_verified required)
# ============================================================================

test_allow_visitor_public_active if {
	allow with input as produce_unowned(["tarcinapp.visitor"], true, "public", active_from, active_until, "average-amount")
}

test_allow_visitor_explicit_calc_visitor_role if {
	allow with input as produce_unowned(["tarcinapp.entities.calc.visitor"], true, "public", active_from, active_until, "average-amount")
}

test_allow_visitor_task_specific_visitor_role if {
	allow with input as produce_unowned(["tarcinapp.entities.calc.average-amount.visitor"], true, "public", active_from, active_until, "average-amount")
}

# Visitor, public but expired → denied
test_deny_visitor_public_expired if {
	not allow with input as produce_unowned(["tarcinapp.visitor"], true, "public", active_from, expired_until, "average-amount")
}

# Visitor, public but pending (no validFrom) → denied
test_deny_visitor_public_pending if {
	not allow with input as produce_unowned(["tarcinapp.visitor"], true, "public", pending_from, active_until, "average-amount")
}

# Visitor, protected + active → denied
test_deny_visitor_protected_active if {
	not allow with input as produce_unowned(["tarcinapp.visitor"], true, "protected", active_from, active_until, "average-amount")
}

# Visitor, private → denied
test_deny_visitor_private if {
	not allow with input as produce_unowned(["tarcinapp.visitor"], true, "private", active_from, active_until, "average-amount")
}

# ============================================================================
# email_verified guard — denied for all roles when unverified
# ============================================================================

test_deny_admin_unverified if {
	not allow with input as produce_owned(["tarcinapp.entities.calc.admin"], false, "public", active_from, active_until, "average-amount")
}

test_deny_editor_unverified if {
	not allow with input as produce_owned(["tarcinapp.entities.calc.editor"], false, "public", active_from, active_until, "average-amount")
}

test_deny_member_unverified if {
	not allow with input as produce_owned(["tarcinapp.entities.calc.member"], false, "public", active_from, active_until, "average-amount")
}

test_deny_visitor_unverified if {
	not allow with input as produce_unowned(["tarcinapp.visitor"], false, "public", active_from, active_until, "average-amount")
}

# ============================================================================
# Default deny — no roles at all
# ============================================================================

test_deny_no_roles if {
	not allow with input as produce_unowned([], true, "public", active_from, active_until, "average-amount")
}

package policies.auth.routes.entities.exec.default.policy

import data.policies.util.common.test as test

# ============================================================================
# Input helpers
# ============================================================================

# All exec inputs include taskName — the default policy reads input.taskName
# to pass to is_user_task_* helpers.

user_id := "ebe92b0c-bda2-49d0-99d0-feb538aa7db6"

produce_input(roles, email_verified, ownerUsers, ownerGroups, visibility, validFrom, validUntil, task_name) := {
	"appShortcode": "tarcinapp",
	"taskName": task_name,
	"taskFamily": "exec",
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

# Convenience: caller owns the record (ownerUsers contains user_id)
produce_owned(roles, email_verified, visibility, validFrom, validUntil, task_name) := produce_input(
	roles, email_verified,
	[user_id], ["my-group"],
	visibility, validFrom, validUntil,
	task_name,
)

# Convenience: caller does NOT own the record
produce_unowned(roles, email_verified, visibility, validFrom, validUntil, task_name) := produce_input(
	roles, email_verified,
	["other-user"], ["other-group"],
	visibility, validFrom, validUntil,
	task_name,
)

# Active record: validFrom in the past, no validUntil
active_from := "2020-01-01T00:00:00Z"

active_until := null

# Passive (expired) record: validUntil in the past
expired_until := "2021-01-01T00:00:00Z"

# Pending record: no validFrom yet
pending_from := null

# ============================================================================
# Admin — allowed on any record state, any visibility, any task name
# ============================================================================

test_allow_admin_app_wide if {
	allow with input as produce_owned(["tarcinapp.admin"], true, "private", active_from, active_until, "merge")
}

test_allow_admin_global_exec if {
	allow with input as produce_owned(["tarcinapp.exec.admin"], true, "private", active_from, active_until, "merge")
}

test_allow_admin_entities_exec if {
	allow with input as produce_owned(["tarcinapp.entities.exec.admin"], true, "private", active_from, active_until, "merge")
}

test_allow_admin_task_specific if {
	allow with input as produce_owned(["tarcinapp.entities.exec.merge.admin"], true, "private", active_from, active_until, "merge")
}

# Admin can exec on a record they don't own
test_allow_admin_on_unowned_record if {
	allow with input as produce_unowned(["tarcinapp.entities.exec.admin"], true, "public", active_from, active_until, "merge")
}

# Admin can exec on an expired record
test_allow_admin_on_expired_record if {
	allow with input as produce_owned(["tarcinapp.entities.exec.admin"], true, "public", active_from, expired_until, "merge")
}

# Admin can exec on a pending record
test_allow_admin_on_pending_record if {
	allow with input as produce_owned(["tarcinapp.entities.exec.admin"], true, "public", pending_from, active_until, "merge")
}

# ============================================================================
# Editor — same reach as admin, also task-specific role works
# ============================================================================

test_allow_editor_entities_exec if {
	allow with input as produce_owned(["tarcinapp.entities.exec.editor"], true, "public", active_from, active_until, "merge")
}

test_allow_editor_task_specific if {
	allow with input as produce_owned(["tarcinapp.entities.exec.merge.editor"], true, "public", active_from, active_until, "merge")
}

# Editor can exec on a record they don't own
test_allow_editor_on_unowned_record if {
	allow with input as produce_unowned(["tarcinapp.entities.exec.editor"], true, "public", active_from, active_until, "merge")
}

# Editor can exec on an expired record
test_allow_editor_on_expired_record if {
	allow with input as produce_owned(["tarcinapp.entities.exec.editor"], true, "public", active_from, expired_until, "merge")
}

# ============================================================================
# Member — must own the record AND record must not be passive (expired)
# ============================================================================

# Member, owns record, active → allowed
test_allow_member_owns_active_record if {
	allow with input as produce_owned(["tarcinapp.entities.exec.member"], true, "public", active_from, active_until, "merge")
}

# Member, owns record, pending → allowed (pending = no validFrom yet, not passive)
test_allow_member_owns_pending_record if {
	allow with input as produce_owned(["tarcinapp.entities.exec.member"], true, "public", pending_from, active_until, "merge")
}

# Member, owns record, task-specific role → allowed
test_allow_member_task_specific_role if {
	allow with input as produce_owned(["tarcinapp.entities.exec.merge.member"], true, "public", active_from, active_until, "merge")
}

# Member, does NOT own the record → denied
test_deny_member_unowned_record if {
	not allow with input as produce_unowned(["tarcinapp.entities.exec.member"], true, "public", active_from, active_until, "merge")
}

# Member, owns record but it is expired (passive) → denied
test_deny_member_expired_record if {
	not allow with input as produce_owned(["tarcinapp.entities.exec.member"], true, "public", active_from, expired_until, "merge")
}

# Member, task-specific role for a DIFFERENT task → denied
test_deny_member_different_task_role if {
	not allow with input as produce_owned(["tarcinapp.entities.exec.archive.member"], true, "public", active_from, active_until, "merge")
}

# ============================================================================
# Visitor — exec default policy has NO visitor allow rule → always denied
# ============================================================================

test_deny_visitor_on_public_active_record if {
	not allow with input as produce_unowned(["tarcinapp.visitor"], true, "public", active_from, active_until, "merge")
}

test_deny_visitor_with_explicit_visitor_role if {
	not allow with input as produce_unowned(["tarcinapp.entities.exec.visitor"], true, "public", active_from, active_until, "merge")
}

# ============================================================================
# email_verified guard — denied for all roles if email is not verified
# ============================================================================

test_deny_admin_unverified_email if {
	not allow with input as produce_owned(["tarcinapp.entities.exec.admin"], false, "public", active_from, active_until, "merge")
}

test_deny_editor_unverified_email if {
	not allow with input as produce_owned(["tarcinapp.entities.exec.editor"], false, "public", active_from, active_until, "merge")
}

test_deny_member_unverified_email if {
	not allow with input as produce_owned(["tarcinapp.entities.exec.member"], false, "public", active_from, active_until, "merge")
}

# ============================================================================
# Default deny — no roles at all
# ============================================================================

test_deny_no_roles if {
	not allow with input as produce_owned([], true, "public", active_from, active_until, "merge")
}

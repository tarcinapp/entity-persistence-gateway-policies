package policies.util.entities.roles

import data.policies.util.common.test as test

# ============================================================================
# Helpers shared by all tests
# ============================================================================

# Produce a minimal input that injects the given roles into the JWT and sets
# appShortcode to "tarcinapp". source_object is passed to the helper as the
# third argument (represents the original record, may carry _kind).
make_input(roles, source_object) := {
	"appShortcode": "tarcinapp",
	"encodedJwt": test.produce_token({
		"sub": "ebe92b0c-bda2-49d0-99d0-feb538aa7db6",
		"email_verified": true,
		"groups": [],
		"roles": roles,
	}),
	"originalRecord": source_object,
}

# A generic source object without a _kind (kind-independent check)
no_kind_obj := {"_name": "some-record"}

# A source object with _kind = "book"
book_obj := {"_name": "some-record", "_kind": "book"}

# ============================================================================
# §5.4 Regex walk-through — is_user_task_admin for family=exec, task=merge
# ============================================================================

# tarcinapp.admin → app-wide admin, outer group absent  ✓
test_task_admin_app_wide if {
	is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.admin"], no_kind_obj)
}

# tarcinapp.exec.admin → global exec admin (no resource scope)  ✓
test_task_admin_global_family if {
	is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.exec.admin"], no_kind_obj)
}

# tarcinapp.entities.exec.admin → resource-type exec, all tasks  ✓
test_task_admin_resource_type_family if {
	is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.admin"], no_kind_obj)
}

# tarcinapp.entities.exec.merge.admin → resource-type + task-specific  ✓
test_task_admin_resource_type_task_specific if {
	is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.merge.admin"], no_kind_obj)
}

# tarcinapp.entities.book.exec.admin → kind-scoped, all exec tasks  ✓
test_task_admin_kind_scoped_family if {
	is_user_task_admin("exec", "merge", book_obj) with input as make_input(["tarcinapp.entities.book.exec.admin"], book_obj)
}

# tarcinapp.entities.book.exec.merge.admin → most granular: kind + task  ✓
test_task_admin_kind_scoped_task_specific if {
	is_user_task_admin("exec", "merge", book_obj) with input as make_input(["tarcinapp.entities.book.exec.merge.admin"], book_obj)
}

# tarcinapp.records.exec.admin → alias "records" matches entities  ✓
test_task_admin_records_alias if {
	is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.records.exec.admin"], no_kind_obj)
}

# ── §5.4 negative cases ──────────────────────────────────────────────────────

# tarcinapp.entities.exec.archive.admin → different task name, must NOT match  ✗
test_task_admin_different_task_name_denied if {
	not is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.archive.admin"], no_kind_obj)
}

# tarcinapp.lists.exec.admin → lists scope, not entities  ✗
test_task_admin_wrong_resource_type_denied if {
	not is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.lists.exec.admin"], no_kind_obj)
}

# tarcinapp.entities.calc.merge.admin → wrong family (calc ≠ exec)  ✗
test_task_admin_wrong_family_denied if {
	not is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.merge.admin"], no_kind_obj)
}

# tarcinapp.entities.exec.merge.editor → lower level, not admin  ✗
test_task_admin_editor_role_not_sufficient if {
	not is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.merge.editor"], no_kind_obj)
}

# kind-scoped role does NOT match when record has no _kind
test_task_admin_kind_role_denied_on_nokind_record if {
	not is_user_task_admin("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.book.exec.admin"], no_kind_obj)
}

# kind-scoped role for a different kind does NOT match
test_task_admin_different_kind_denied if {
	not is_user_task_admin("exec", "merge", book_obj) with input as make_input(["tarcinapp.entities.article.exec.admin"], book_obj)
}

# ============================================================================
# is_user_task_editor — exclusion guard: admin role must not satisfy editor
# ============================================================================

test_task_editor_matches_editor_role if {
	is_user_task_editor("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.merge.editor"], no_kind_obj)
}

test_task_editor_matches_global_editor if {
	is_user_task_editor("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.editor"], no_kind_obj)
}

# admin role must NOT satisfy editor (exclusion guard)
test_task_editor_not_satisfied_by_admin_role if {
	not is_user_task_editor("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.merge.admin"], no_kind_obj)
}

# wrong task name denied for editor
test_task_editor_wrong_task_denied if {
	not is_user_task_editor("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.archive.editor"], no_kind_obj)
}

# ============================================================================
# is_user_task_member — exclusion guards: admin and editor must not satisfy member
# ============================================================================

test_task_member_matches_member_role if {
	is_user_task_member("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.merge.member"], no_kind_obj)
}

test_task_member_matches_global_member if {
	is_user_task_member("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.member"], no_kind_obj)
}

# admin must not satisfy member
test_task_member_not_satisfied_by_admin if {
	not is_user_task_member("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.merge.admin"], no_kind_obj)
}

# editor must not satisfy member
test_task_member_not_satisfied_by_editor if {
	not is_user_task_member("exec", "merge", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.merge.editor"], no_kind_obj)
}

# ============================================================================
# is_user_task_visitor — exclusion guards: admin/editor/member must not satisfy visitor
# ============================================================================

test_task_visitor_matches_visitor_role if {
	is_user_task_visitor("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.average-amount.visitor"], no_kind_obj)
}

test_task_visitor_matches_global_visitor if {
	is_user_task_visitor("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.visitor"], no_kind_obj)
}

# admin must not satisfy visitor
test_task_visitor_not_satisfied_by_admin if {
	not is_user_task_visitor("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.average-amount.admin"], no_kind_obj)
}

# member must not satisfy visitor
test_task_visitor_not_satisfied_by_member if {
	not is_user_task_visitor("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.average-amount.member"], no_kind_obj)
}

# ============================================================================
# calc family helpers — symmetric coverage for calc roles
# ============================================================================

test_task_admin_calc_app_wide if {
	is_user_task_admin("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.admin"], no_kind_obj)
}

test_task_admin_calc_resource_type if {
	is_user_task_admin("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.admin"], no_kind_obj)
}

test_task_admin_calc_task_specific if {
	is_user_task_admin("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.average-amount.admin"], no_kind_obj)
}

# exec role must not satisfy calc check
test_task_admin_exec_role_denied_for_calc if {
	not is_user_task_admin("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.exec.admin"], no_kind_obj)
}

# ============================================================================
# Multi-hyphen task names (e.g. "average-amount")
# ============================================================================

test_task_member_hyphenated_task_name if {
	is_user_task_member("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.average-amount.member"], no_kind_obj)
}

test_task_member_hyphenated_wrong_name_denied if {
	not is_user_task_member("calc", "average-amount", no_kind_obj) with input as make_input(["tarcinapp.entities.calc.average.member"], no_kind_obj)
}

# ============================================================================
# input.taskName is irrelevant to the helper — the caller passes task_name explicitly.
# This confirms the helper is purely based on role matching, not input.taskName.
# ============================================================================

test_task_admin_independent_of_input_taskName if {
	is_user_task_admin("exec", "merge", no_kind_obj) with input as object.union(
		make_input(["tarcinapp.entities.exec.merge.admin"], no_kind_obj),
		{"taskName": "archive"},
	)
}

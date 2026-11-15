package policies.auth.routes.entityReactions.calc.default.policy

import data.policies.util.common.originalRecord as original_record
import data.policies.util.common.verification as verification
import data.policies.util.entityReactions.roles as role_utils

# Framework default calc policy for entityReactions.
# Applied automatically when no task-specific policy exists (EPG fallback).
# Mirrors findEntityReactionById: admin/editor always allowed; members based on visibility;
# visitors allowed only on public + active records. email_verified required for all.

default allow := false

allow if {
	role_utils.is_user_task_admin("calc", input.taskName, input.originalRecord)
	verification.is_email_verified
}

allow if {
	role_utils.is_user_task_editor("calc", input.taskName, input.originalRecord)
	verification.is_email_verified
}

allow if {
	role_utils.is_user_task_member("calc", input.taskName, input.originalRecord)
	verification.is_email_verified
	can_user_see_this_record
}

allow if {
	role_utils.is_user_task_visitor("calc", input.taskName, input.originalRecord)
	verification.is_email_verified
	original_record.is_public
	original_record.is_active
}

can_user_see_this_record if {
	original_record.is_belong_to_user
	not original_record.is_passive
}

can_user_see_this_record if {
	original_record.is_belong_to_users_groups
	not original_record.is_passive
	not original_record.is_private
}

can_user_see_this_record if {
	original_record.is_public
	original_record.is_active
}

can_user_see_this_record if {
	original_record.is_user_in_viewerUsers
	original_record.is_active
}

can_user_see_this_record if {
	original_record.is_user_in_viewerGroups
	not original_record.is_private
	original_record.is_active
}

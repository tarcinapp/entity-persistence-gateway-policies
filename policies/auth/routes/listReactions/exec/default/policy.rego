package policies.auth.routes.listReactions.exec.default.policy

import data.policies.util.common.originalRecord as original_record
import data.policies.util.common.verification as verification
import data.policies.util.listReactions.roles as role_utils

# Framework default exec policy for listReactions.
# Applied automatically when no task-specific policy exists (EPG fallback).
# Mirrors updateListReactionById: admin/editor are always allowed (email_verified required);
# members must own the record and it must not be expired (is_passive).

default allow := false

allow if {
	role_utils.is_user_task_admin("exec", input.taskName, input.originalRecord)
	verification.is_email_verified
}

allow if {
	role_utils.is_user_task_editor("exec", input.taskName, input.originalRecord)
	verification.is_email_verified
}

allow if {
	role_utils.is_user_task_member("exec", input.taskName, input.originalRecord)
	verification.is_email_verified
	original_record.is_belong_to_user
	not original_record.is_passive
}

# Policy Skeleton — exec task on entities
#
# HOW TO USE THIS FILE
# --------------------
# 1. Copy this entire folder to a new folder named after your task:
#
#      cp -r extension/auth/routes/entities/exec/_skeleton \
#             extension/auth/routes/entities/exec/merge
#
# 2. Update the `package` declaration below — replace `_skeleton`
#    with your task name (use hyphens for multi-word names, e.g. `send-notification`):
#
#      package policies.auth.routes.entities.exec.merge.policy
#
# 3. Replace every occurrence of `_skeleton` with your task name in the
#    `task_name` constant below.
#
# 4. Uncomment and adjust the `allow` rules that apply to your task.
#    The default rules below mirror `updateEntityById`: admin/editor always
#    allowed; members must own the record and the record must not be expired.
#
# 5. Start OPA with both the framework and extension directories:
#
#      opa run --server ./policies ./extension
#
# No EPG route configuration change is ever needed. The exec/calc routes in
# application-routes.yml are shipped with a policyName that resolves
# to /policies/auth/routes/entities/exec/{taskName}/policy at request time.
# As long as this folder name matches the task name registered in EPG's
# allow-list (app.oas.controllers.entities.tasks.exec[*].name in app-oas.yml),
# the policy is automatically queried.
#
# DEFAULT FALLBACK NOTICE
# -----------------------
# This file has all `allow` rules commented out intentionally.
# In this state the package returns `undefined`, and EPG automatically
# falls back to the framework default exec policy:
#
#   policies/auth/routes/entities/exec/default/policy.rego
#
# That policy mirrors updateEntityById: admin/editor are always allowed
# (email_verified required); members must own the record and it must not
# be expired (is_passive). No field filtering is applied to the response.
#
# If you need to DENY a task until an explicit policy is written, do NOT
# create a skeleton copy at all — the absence of any extension file still
# triggers the same framework default fallback. To hard-deny regardless of
# the default, uncomment `default allow := false` below and add no further
# allow rules.

package policies.auth.routes.entities.exec._skeleton.policy

import data.policies.util.common.originalRecord as original_record
import data.policies.util.common.verification as verification
import data.policies.util.entities.roles as role_utils

# The canonical task name — matches the folder name and the app-oas.yml declaration.
# Update this constant when you copy this skeleton to a real task folder.
task_name := "_skeleton"

# Default deny — required in every policy file.
default allow := false

# ---------------------------------------------------------------------------
# DEFAULT ACCESS RULES — mirrors updateEntityById
#
# exec tasks are state-mutating; email_verified is required for all roles.
#
# Uncomment the rules below and adjust to your task's requirements.
# Common adjustments:
#   - Restrict members further (e.g., only allow on records with _kind == "book")
#   - Require admin for destructive tasks
#   - Allow editor without the ownership constraint if editors act on behalf of users
# ---------------------------------------------------------------------------

# allow if {
#     role_utils.is_user_task_admin("exec", task_name, input.originalRecord)
#     verification.is_email_verified
# }

# allow if {
#     role_utils.is_user_task_editor("exec", task_name, input.originalRecord)
#     verification.is_email_verified
# }

# allow if {
#     role_utils.is_user_task_member("exec", task_name, input.originalRecord)
#     verification.is_email_verified
#     original_record.is_belong_to_user   # caller must own the record
#     not original_record.is_passive      # deny on expired records
# }

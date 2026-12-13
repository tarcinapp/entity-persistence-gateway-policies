package policies.fields.data

import future.keywords.if

# Centralized forbidden fields definitions using STRICT Inheritance Model
# Layer 1: Global Defaults - Common rules for ALL record types (Admin, Editor, Visitor)
# Layer 2: Type-Specific Deltas - ONLY fields that DIFFER from global defaults
# Layer 3: Kind-Specific Overrides - Kind-level exceptions (future use)
#
# Override mechanism
# ------------------
# Place a JSON file at extension/data/policies/fields/data.json with keys
# "global_defaults" and "definitions" to replace the values below at runtime.
# OPA loads JSON base data documents AFTER rules, but this file uses
# object.get to prefer the base document when present, falling back to the
# built-in constants.
#
# How it works in OPA v1:
#   - _default_global_defaults and _default_definitions hold the built-in values.
#   - global_defaults and definitions read from the base data document
#     data.policies.fields.override when it exists, otherwise use the defaults.
#   - The extension JSON file must be placed at:
#       extension/data/policies/fields/override.json
#     with structure: { "global_defaults": [...], "definitions": {...} }

_default_global_defaults := [
	{
		"role": "admin",
		"operations": {
			"find": [],
			"create": ["_recordType", "_children", "_childrenCount", "_parentsCount", "_ownerUsersCount", "_ownerGroupsCount", "_viewerUsersCount", "_viewerGroupsCount"],
			"update": ["_recordType", "_children", "_childrenCount", "_parentsCount", "_ownerUsersCount", "_ownerGroupsCount", "_viewerUsersCount", "_viewerGroupsCount"],
		},
	},
	{
		"role": "editor",
		"operations": {
			"find": ["_recordType"],
			"create": ["_recordType", "_createdDateTime", "_lastUpdatedDateTime", "_lastUpdatedBy", "_createdBy", "_idempotencyKey", "_children", "_childrenCount", "_parentsCount", "_ownerUsersCount", "_ownerGroupsCount", "_viewerUsersCount", "_viewerGroupsCount"],
			"update": ["_recordType", "_kind", "_createdDateTime", "_lastUpdatedDateTime", "_lastUpdatedBy", "_createdBy", "_idempotencyKey", "_children", "_childrenCount", "_parentsCount", "_ownerUsersCount", "_ownerGroupsCount", "_viewerUsersCount", "_viewerGroupsCount"],
		},
	},
	{
		"role": "member",
		"operations": {
			"find": ["_recordType", "_version", "_idempotencyKey", "_application"],
			"create": ["_recordType", "_ownerUsers", "_createdDateTime", "_lastUpdatedDateTime", "_lastUpdatedBy", "_createdBy", "_validFromDateTime", "_validUntilDateTime", "_application", "_version", "_idempotencyKey", "_children", "_childrenCount", "_parentsCount", "_ownerUsersCount", "_ownerGroupsCount", "_viewerUsersCount", "_viewerGroupsCount"],
			"update": ["_recordType", "_kind", "_createdDateTime", "_lastUpdatedDateTime", "_lastUpdatedBy", "_createdBy", "_validFromDateTime", "_validUntilDateTime", "_application", "_version", "_idempotencyKey", "_children", "_childrenCount", "_parentsCount", "_ownerUsersCount", "_ownerGroupsCount", "_viewerUsersCount", "_viewerGroupsCount"], # valid until is added as it requires additional role to inactivate the record for members
		},
	},
	{
		"role": "visitor",
		"operations": {"find": ["_recordType", "_validFromDateTime", "_validUntilDateTime", "_visibility", "_version", "_lastUpdatedBy", "_lastUpdatedDateTime", "_idempotencyKey", "_viewerUsers", "_viewerGroups", "_application", "_idempotencyKey"]},
	},
]

_default_definitions := {
	"entities": {
		"default": [{
			"role": "member",
			"operations": {
				"create": ["_slug"],
				"update": ["_slug"],
			},
		}],
		"kinds": {},
	},
	"lists": {
		"default": [{
			"role": "member",
			"operations": {
				"create": ["_slug"],
				"update": ["_slug"],
			},
		}],
		"kinds": {},
	},
	"relations": {
		"default": [
			{
				"role": "admin",
				"operations": {"update": ["_fromMetadata", "_toMetadata"]},
			},
			{
				"role": "editor",
				"operations": {"update": ["_fromMetadata", "_toMetadata"]},
			},
			{
				"role": "member",
				"operations": {
					"update": ["_entityId", "_listId", "_fromMetadata", "_toMetadata"],
					"create": [],
				},
			},
		],
		"kinds": {},
	},
	"entityReactions": {
		"default": [{
			"role": "member",
			"operations": {"update": ["_entityId"]},
		}],
		"kinds": {},
	},
	"listReactions": {
		"default": [{
			"role": "member",
			"operations": {"update": ["_listId"]},
		}],
		"kinds": {},
	},
}

# global_defaults: built-in value, used when no override is present.
# When extension/data/policies/fields/override.json is loaded by OPA,
# that file's "global_defaults" key populates data.policies.fields.override.global_defaults
# and the rule below is replaced by the loaded base document value via
# the conditional rule that follows.
global_defaults := _default_global_defaults if {
	not data.policies.fields.override.global_defaults
}

global_defaults := data.policies.fields.override.global_defaults if {
	data.policies.fields.override.global_defaults
}

# definitions: built-in value, used when no override is present.
definitions := _default_definitions if {
	not data.policies.fields.override.definitions
}

definitions := data.policies.fields.override.definitions if {
	data.policies.fields.override.definitions
}

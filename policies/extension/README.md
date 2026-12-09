# Extension — OPA Extension Pattern

This directory is the designated root for all application-defined policies and data overrides. The framework directory (`policies/auth/`, `policies/fields/`, `policies/util/`) is never modified by application teams.

There are two independent extension mechanisms, each serving a different purpose:

| Mechanism | Directory | File type | What it overrides |
|:---|:---|:---|:---|
| Task policies | `auth/` | `.rego` | exec / calc route authorization |
| Data overrides | `data/` | `.json` | forbidden fields definitions |

Both directories are passed to OPA at startup:

```
opa run --server --ignore=*_test.rego /policies /extension/auth /extension/data
```

If either directory is empty (or absent), OPA starts cleanly and falls back to framework defaults.

---

## Mechanism 1 — Task policies (`auth/`)

### How it works

OPA merges all rules from every file that shares the same `package` declaration, regardless of which directory each file came from. An `auth/` file in this extension directory and a framework file in `policies/auth/` can both contribute rules to the same package.

If no `.rego` file exists for a task, OPA returns `undefined` → EPG returns `403 Forbidden`. This is the safe default.

### Directory structure

```
extension/
└── auth/
    └── routes/
        └── {resourceType}/
            ├── exec/
            │   └── {taskname}/
            │       ├── policy.rego        ← package policies.auth.routes.{resourceType}.exec.{taskname}.policy
            │       ├── policy_test.rego
            │       └── README.md
            └── calc/
                └── {taskname}/
                    ├── policy.rego        ← package policies.auth.routes.{resourceType}.calc.{taskname}.policy
                    ├── policy_test.rego
                    └── README.md
```

### How to create a new task policy

**Step 1 — Copy the skeleton** for the appropriate family:

```bash
# For an exec task on entities:
cp -r extension/auth/routes/entities/exec/_skeleton \
      extension/auth/routes/entities/exec/merge

# For a calc task on entities:
cp -r extension/auth/routes/entities/calc/_skeleton \
      extension/auth/routes/entities/calc/average-amount
```

**Step 2 — Update the `package` declaration** in `policy.rego`:

```rego
# exec task:
package policies.auth.routes.entities.exec.merge.policy

# calc task:
package policies.auth.routes.entities.calc.average-amount.policy
```

**Step 3 — Implement `allow` rules.** All framework utilities are available as imports:

```rego
import data.policies.util.entities.roles as role_utils
import data.policies.util.common.originalRecord as original_record
import data.policies.util.common.verification as verification
```

**Step 4 — Write tests** in `policy_test.rego`. Use `data.policies.util.common.test.produce_token()` to generate test JWTs. See any `policy_test.rego` in `policies/auth/routes/entities/` for examples.

> No EPG route configuration change is ever needed. The exec/calc routes resolve the policy name from the task name at request time — as long as the folder name matches the task name registered in EPG's allow-list, the policy is automatically queried.

### Safety properties

| Scenario | Outcome |
|:---|:---|
| Task registered in EPG, no policy file in `auth/` | OPA returns `undefined` → EPG returns `403` |
| Policy file exists with only `default allow := false` | All requests denied — safe placeholder |
| Product file and framework file share the same package | Rules merged; either file's `allow` rules can grant access |
| `auth/` is empty or not mounted | All task requests denied (safe default) |

### Skeleton files

- [`auth/routes/entities/exec/_skeleton/policy.rego`](./auth/routes/entities/exec/_skeleton/policy.rego)
- [`auth/routes/entities/calc/_skeleton/policy.rego`](./auth/routes/entities/calc/_skeleton/policy.rego)

---

## Mechanism 2 — Data overrides (`data/`)

### How it works

OPA loads any `data.json` file found under a directory as a **data document**, placing it into the `data` namespace according to its **directory path** (not its filename). A file at:

```
/extension/data/policies/fields/override/data.json
```

is loaded at the address `data.policies.fields.override`. The framework file [`policies/fields/data.rego`](../fields/data.rego) reads from this address with a conditional fallback to its built-in defaults:

```rego
# Returns override value when present, otherwise the built-in default.
global_defaults := data.policies.fields.override.global_defaults if {
    data.policies.fields.override.global_defaults
}
global_defaults := _default_global_defaults if {
    not data.policies.fields.override.global_defaults
}
```

> **Important (OPA v1):** In OPA v1, JSON base data documents cannot shadow Rego virtual documents (rules) at the same package address. The override file is therefore placed at a **different path** (`data.policies.fields.override`) and the framework rule explicitly reads from it. This is the correct OPA v1 override pattern.
>
> **Note on file naming:** OPA determines the data address from the **directory path**, not the filename. The override file must be named `data.json` and placed inside a directory named `override/`. A file named `override.json` would merge its top-level keys at `data.policies.fields` (conflicting with existing rules) rather than at `data.policies.fields.override`.

### What can be overridden

The file [`policies/fields/data.rego`](../fields/data.rego) defines two top-level keys that drive all forbidden-field logic:

| Key | Purpose |
|:---|:---|
| `global_defaults` | Forbidden fields that apply to **all** record types, per role and operation |
| `definitions` | Per-record-type deltas — fields that differ from the global defaults, with an optional per-kind sub-layer |

A `data.json` override must supply **both** keys as a complete replacement. Partial key merging is not supported — the JSON document replaces the entire `data.policies.fields.data` address.

### File path

```
extension/data/policies/fields/override/data.json
```

### Minimal example — adding a custom forbidden field for members

```json
{
  "global_defaults": [
    {
      "role": "admin",
      "operations": { "find": [], "create": [], "update": [] }
    },
    {
      "role": "editor",
      "operations": {
        "find": ["_recordType"],
        "create": ["_recordType", "_createdDateTime", "_lastUpdatedDateTime", "_lastUpdatedBy", "_createdBy", "_idempotencyKey"],
        "update": ["_recordType", "_kind", "_createdDateTime", "_lastUpdatedDateTime", "_lastUpdatedBy", "_createdBy", "_idempotencyKey"]
      }
    },
    {
      "role": "member",
      "operations": {
        "find": ["_recordType", "_version", "_idempotencyKey", "_application"],
        "create": ["_recordType", "_ownerUsers", "_createdDateTime", "_lastUpdatedDateTime", "_lastUpdatedBy", "_createdBy", "_validFromDateTime", "_validUntilDateTime", "_application", "_version", "_idempotencyKey"],
        "update": ["_recordType", "_kind", "_createdDateTime", "_lastUpdatedDateTime", "_lastUpdatedBy", "_createdBy", "_validFromDateTime", "_validUntilDateTime", "_application", "_version", "_idempotencyKey"]
      }
    },
    {
      "role": "visitor",
      "operations": {
        "find": ["_recordType", "_validFromDateTime", "_validUntilDateTime", "_visibility", "_version", "_lastUpdatedBy", "_lastUpdatedDateTime", "_idempotencyKey", "_viewerUsers", "_viewerGroups", "_application"]
      }
    }
  ],
  "definitions": {
    "entities": {
      "default": [
        {
          "role": "member",
          "operations": {
            "create": ["_slug", "_myAppField"],
            "update": ["_slug", "_myAppField"]
          }
        }
      ],
      "kinds": {}
    },
    "lists": {
      "default": [{ "role": "member", "operations": { "create": ["_slug"], "update": ["_slug"] } }],
      "kinds": {}
    },
    "relations": {
      "default": [
        { "role": "admin",  "operations": { "update": ["_fromMetadata", "_toMetadata"] } },
        { "role": "editor", "operations": { "update": ["_fromMetadata", "_toMetadata"] } },
        { "role": "member", "operations": { "update": ["_entityId", "_listId", "_fromMetadata", "_toMetadata"], "create": [] } }
      ],
      "kinds": {}
    },
    "entityReactions": {
      "default": [{ "role": "member", "operations": { "update": ["_entityId"] } }],
      "kinds": {}
    },
    "listReactions": {
      "default": [{ "role": "member", "operations": { "update": ["_listId"] } }],
      "kinds": {}
    }
  }
}
```

### Safety properties

| Scenario | Outcome |
|:---|:---|
| `data/` is empty or not mounted | Framework defaults from `data.rego` apply unchanged |
| `data.json` is present | Entirely replaces `global_defaults` and `definitions` |
| `data.json` is malformed JSON | OPA fails to start — validate before deploying |

> **Note:** If a field key in `data.json` has no entry in [`policies/fields/mapping.rego`](../fields/mapping.rego), the key itself is used as the JSON path. Explicit mapping entries are only needed when you want the key name in the data to differ from the actual field path (e.g. a short alias or a nested path like `"pricing.amount"`).

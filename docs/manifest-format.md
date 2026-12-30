# The UPDS manifest format

A manifest declares, for one cloud resource type, what a provider does on each lifecycle action:
the API operations, the permissions each one needs, and when it runs.

The rules of the format are in [document 1 of the specification](../spec/1-permission-manifest.md),
with [conformance vectors](../spec/conformance/README.md). This page is the short version, and
says how upds uses the format. The JSON Schema is
[`schema/upds-1.1.schema.json`](../schema/upds-1.1.schema.json). `upds validate <dir>` checks
manifests against the same rules.

```yaml
upds: "1.1"
resource: gcp/pubsub/topic            # <platform>/<service>/<type>, tool independent
platform: gcp                         # aws | gcp | azure | kubernetes | other
permission_model: gcp-iam             # aws-iam | gcp-iam | azure-rbac | kubernetes-rbac | other
aliases:                              # how each IaC tool names it
  terraform: [google_pubsub_topic]
  pulumi: ["gcp:pubsub/topic:Topic"]
provider: {name: hashicorp/google, iac: terraform, versions: v8.12.0}
lifecycle:
  update_strategy: conditional        # in-place | replace | conditional
  replace_triggers: [name, project]
  data_loss_on_replace: true
actions:
  create:
    operations:
      - call: pubsub.projects.topics.create
        permissions: [pubsub.topics.create]
        evidence: pubsub.resourcePubsubTopicCreate
        permission_source: documented
      - call: iam.serviceAccounts.actAs
        purpose: Attach the service account the resource runs as
        permissions: [iam.serviceAccounts.actAs]
        cross_service: true
        when: {attr: ingestion_data_source_settings.aws_kinesis.gcp_service_account, op: exists}
        permission_source: rule
  read:                               # refresh: every plan and apply reads every resource
    operations:
      - call: pubsub.projects.topics.get
        permissions: [pubsub.topics.get]
  update:
    operations:
      - call: pubsub.projects.topics.patch
        permissions: [pubsub.topics.update]
  delete:
    operations:
      - call: pubsub.projects.topics.delete
        permissions: [pubsub.topics.delete]
        destructive: true
risk:
  sensitive_permissions: [iam.serviceAccounts.actAs]
  destructive_actions: [delete]
provenance:
  method: generated                   # documentation | observed | hybrid | vendor-declared | generated
  generator: upds-gen gcp
  sources: ["terraform-provider-google v8.12.0 source (mmv1)", "..."]
  last_reviewed: "2026-12-16"
gaps: []                              # requests whose permissions are unknown
```

## What is refused

A manifest is read strictly, because a manifest that is half understood asks for the wrong
permissions:

* a member the format does not have, or one under another spelling (`Permissions`),
* a member that stands twice, and a second document in the same file,
* a member with no value. A `when:` with nothing after it would make a conditional call an
  unconditional one, so it is refused and not read as absent,
* a number or a truth value where the format has a text. `upds: 1.1` without quotes is a number,
* a text where the format has a truth value: `destructive: yes`. Write `true` or `false`,
* what YAML has and JSON has not: an anchor, an alias, a tag, a merge key (`<<`), a `%YAML`
  line. A manifest is written out in full,
* a word without quotes that readers of YAML do not all read alike: `no`, `010`, `2026-12-30`,
* a permission with white space of any kind in it.

## How the YAML is read

Readers of YAML differ on what a word without quotes is. To one, `no` is a truth value and
`010` is eight. To another, `no` is a text and `010` is ten. Inside a condition's `value` that
would change which permissions are derived. So a manifest holds only words that every reader
reads alike:

| Written without quotes | Is |
|---|---|
| `null`, `Null`, `NULL`, `~`, or nothing | null |
| `true`, `false` (also `True`, `TRUE`, `False`, `FALSE`) | a truth value |
| a whole number in base ten, or a number with digits on both sides of a point: `7`, `-12`, `3.5`, `1.0e+3` | a number |
| `no`, `yes`, `on`, `off`, `y`, `n` in any spelling, `tRUE` and `nULL`, a day (`2026-12-30`), a word that begins with a colon (`:create`), and whatever begins with a digit or a point and is none of the row above: `010`, `0x1f`, `1_000`, `1e3`, `+1`, `.5`, `1:30`, `8.12.0`, `.inf` | refused. In quotes it is a text |
| anything else | a text |

Whatever stands in quotes is a text. When in doubt, use quotes. The whole rule, with the
patterns, is in [document 1](../spec/1-permission-manifest.md), M-1.

## Operations

| Field | |
|---|---|
| `call` | the platform's name for the API call (`s3:CreateBucket`, `compute.instances.insert`), or for a check made inside another call (`iam:PassRole`) |
| `permissions` | what the caller must hold, in the platform's own vocabulary |
| `when` | the condition under which the operation runs; absent means always |
| `purpose` | one line for the reviewer |
| `cross_service` | the permission belongs to another service than the resource |
| `destructive` | the operation deletes or replaces data |
| `evidence` | where the operation was found |
| `permission_source` | `documented`, `convention`, `rule`, `curated`, `observed` or `none`. With `none` the operation lists no permissions: they are not known, and `gaps` says so |

On Kubernetes a permission is `group/resource:verb`, with `core` for the core group
(`core/secrets:get`, `apps/deployments:patch`). A manifest declares it without a place. For a
planned change upds adds the namespace and, where a rule can carry one, the object's name:
`apps/deployments:patch@shop#web`. [Kubernetes](kubernetes.md) has the rules.

## Conditions

Conditions are evaluated against the planned change at plan time and give one of three results:
the operation runs, it does not, or it cannot be decided before the apply. Undecidable operations
stay in the permission set and are listed separately in the report.

| Form | Holds when |
|---|---|
| `{attr: a, op: exists}` | the attribute is set (written in source, or has a non-empty planned value) |
| `{attr: a, op: absent}` | it is not |
| `{attr: a, op: truthy}` / `falsy` | its value is true, a non-empty string, map or list / the opposite |
| `{attr: a, op: eq, value: v}` | it equals `v` |
| `{attr: a, op: ne, value: v}` | it has a value, and that is not `v` |
| `{attr: a, op: in, value: [v1, v2]}` | it is one of the values of the list |
| `{attr: a, op: changed}` | its planned value differs from the prior one |
| `{all: [...]}`, `{any: [...]}`, `{not: {...}}` | combinations |

Attribute paths use dots and ignore list indices: `network_interface.access_config.nat_ip`. Only
`eq`, `ne` and `in` take a `value`. The specification has the exact order in which each operator
is judged, and when it cannot be decided.

## Risk

`risk.sensitive_permissions` is the author's word to the people who approve. upds shows these
permissions with the ones its own rules call risky, tagged `sensitive`, and the approval broker
counts them as risky: `approvals_risky` applies, `deny_risky` refuses them, and no rule grants
them without a person.

Two details make conditions reliable on real plans:

* Terraform marks every optional-and-computed attribute as known only after apply, whether or not
  the author set it. upds reads the plan's configuration block: an attribute nobody wrote in
  source never triggers an operation, and one that was written counts as set even if its value is
  a reference resolved during apply.
* A resource being destroyed has no planned configuration, so delete operations, and the refresh
  read before them, are evaluated against the prior state.

## Lifecycle actions and plan actions

| Plan action | Actions upds derives |
|---|---|
| create | create, read (providers read a new resource back) |
| update | read, update |
| delete | read, delete |
| replace (delete and create) | read, delete, create |
| no-op | read (refresh), unless `--changes-only` |
| a data source the plan leaves to the apply | read, like the managed resource of the same type name |

## Combining manifests

upds loads the generated catalog, then the curated manifests, then what providers ship in their
own binaries, then any `--manifests` directory. What a provider ships counts for the resources of
that provider only, by the provider address in the plan. A later manifest for the same type
refines the earlier one: it is authoritative for every
permission it mentions, with its conditions, and the earlier one still contributes the calls and
permissions the later one never mentions. Operations are matched by `call`; a curated manifest may
list one call several times, for the call itself and for checks made inside it.

# Upgrading

What changes for someone who runs upds when they move to a newer version. Each section names
what stops working as it did, why, and what to do.

## After v1.0.0

The reference implementation was held to the written specification ([`spec/`](../spec/README.md)).
Where it had been looser than the format's own schema, it is strict now.

### Manifests of your own are read strictly

This is about manifests you pass with `--manifests`, or list as a directory under
`declarations:` in the approval broker's configuration. One manifest that is refused stops the
run: `upds` exits with the file and the reason, and the line where the text itself is at fault,
and the broker does not start. A manifest that is silently not applied would be worse than one
that is refused aloud.

| A manifest is refused when | What to do |
|---|---|
| it has no `provider` with a `name` | add `provider: {name: <namespace>/<name>}` |
| it has no `actions` member, or an action without `operations` | write `actions: {}` beside `gaps`, and `operations: []` in an action |
| a member is written with nothing after it (`when:`, `gaps:`) | leave the member out, or give it a value |
| a text is written so that YAML reads a number or a truth value (`upds: 1.1`, `versions: 6.0`) | put it in quotes: `upds: "1.1"` |
| a name stands twice in one mapping, also in two spellings (`terraform`, `Terraform`) | keep one |
| a second document follows in the file, also an empty one after a last `---` | one manifest in one file, and no `---` at the end |
| `update_strategy`, `permission_source` or a destructive action is none of the format's values, or an empty text | use a value of the format, or leave the member out |
| `in` compares with one value, or `exists` carries a `value` | `in` takes a list. Only `eq`, `ne` and `in` take a `value` |
| a call lists permissions and says `permission_source: none` | `none` means that they are not known: list none, and name the gap in `gaps` |
| `last_reviewed` is no day | write it as `"2026-12-30"` |
| a permission holds white space of any kind | one permission in one entry |
| it is nested deeper than 100 levels | no manifest needs that |

All manifests that come with upds pass. Run the newer `upds validate <dir>` on yours first.

### A provider's bundle is packed again if it has a call with no known permissions

`upds bundle` of v1.0.0 wrote a list that was never set as `null`. A manifest with an operation
that has `permission_source: none` and no `permissions` member made such a bundle. The reader
refuses `null` now and says so: `upds` goes on without that provider's declarations, and the
broker does not start with that file under `declarations:`. Pack the bundle again with the newer
`upds bundle`. A bundle of a manifest without such an operation is unchanged, byte for byte.

### A provider's declarations count for its own resources only

Before, a provider's bundle was heard for every type name it listed. Now:

* With a plan, a bundle counts for the resources of the provider it belongs to, by the provider
  address in the plan.
* Which provider a bundle belongs to is read from where it is installed, not from the bundle.
  Under `.terraform/providers` that is the directory. A binary that says it is another provider
  is not used, and upds says so.
* `--providers DIR` takes a plugin directory, or a directory with provider binaries right in it.
  A directory one level above the plugin directory finds nothing now: name the plugin directory.
* In the broker, a provider binary listed under `declarations:` can be given its provider:
  `{path: ..., provider: registry.terraform.io/hashicorp/google}`. Without it, the broker reads
  the provider from the path where the path names one of the two public registries, and
  otherwise takes the file's own word and logs `declarations.unpinned`.
* Before a plan exists, a bundle counts for the type names that begin with its provider's own
  name, where no other provider of that name ships the type and the catalog does not say that
  the type is another provider's.

### More permissions count as risky

A permission that a manifest lists under `risk.sensitive_permissions` is now shown with the risky
ones, tagged `sensitive`, and counts as risky: `approvals_risky` applies, `deny_risky` and
`upds grant --deny-risky` refuse it, and neither the rule for a plan's reads nor the repeat rule
grants it without a person. The curated manifests mark some permissions that upds' own rules do
not name, so a change may need more approvals than it did.

### A data source that a plan leaves to the apply is read

Its read is part of the request now. Before, it was missing, and the apply was refused that call.
A data source type with no declaration is named in the report and asks for nothing.
`--fail-closed` does not stop on it.

### The digest of a request

The digest that approvers sign is taken over a plain text now (specification, document 2, R-14).
A request that was made before the upgrade keeps its digest and can still be approved. Nothing
that is stored has to be changed.

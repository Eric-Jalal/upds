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
| it uses an anchor (`&a`), an alias (`*a`), a merge key (`<<`) or a tag (`!!str`) | write the manifest out in full |
| a truth value is written `yes`, `on` or in quotes (`destructive: yes`) | write `true` or `false` |
| a word without quotes is one that readers of YAML do not all read alike: `no`, `on`, `2026-12-30`, `010`, `0x1f`, `1_000`, `1e3`, `1:30` (see below) | put it in quotes if it is a text: `"no"`, `last_reviewed: "2026-12-30"`. Write a number as a whole number in base ten or with digits on both sides of a point: `8`, `31`, `1000`, `0.5` |
| it begins with a byte order mark or a `%YAML` line, it is not UTF-8, or it holds one of Unicode's own line breaks (U+0085, U+2028, U+2029) | save it as UTF-8 with no mark, remove the line, and end lines with a line feed |

All manifests that come with upds pass. Run the newer `upds validate <dir>` on yours first.

### A word that readers of YAML read differently stands in quotes

What a word without quotes is in a manifest's YAML no longer depends on the YAML library upds
is built on. Readers of YAML differ on a good many words. Read on one machine by three common
libraries:

| Written | Python (PyYAML) | Ruby (Psych) | Go (yaml.v3) |
|---|---|---|---|
| `no`, `on` | a truth value | a truth value | a text |
| `010` | 8 | 8 | 8 |
| `0o17` | a text | a text | 15 |
| `1e3` | a text | a text | 1000 |
| `1:30` | 90 | 5400 | a text |
| `2026-12-30` | a date | a date | a time |
| `1_000`, `0b101` | 1000, 5 | 1000, 5 | 1000, 5 |
| `tRUE`, `nULL` | texts | true, null | texts |
| `:create` | a text | a symbol | a text |

YAML 1.2 itself says that `no`, `on`, `1:30`, `2026-12-30`, `1_000` and `0b101` are texts, and
that `010` is ten, `0o17` fifteen and `1e3` a thousand.
Inside the value a condition compares with, such a difference changes which permissions are
derived. So the specification refuses these words without quotes (document 1, M-1), wherever
they stand, and upds does too: it names the line and says to use quotes. A manifest that is
valid then reads the same to every one of these readers.

What was taken in v1.0.0 and is refused now, without quotes:

* `no`, `yes`, `on`, `off`, `y`, `n`, in any spelling, as a text or as a name, and `true`, `false`
  and `null` in a spelling that is none of their own three (`tRUE`),
* a word that begins with a colon (`:create`),
* a day: write `last_reviewed: "2026-12-30"`,
* a number in a condition's `value` that is not a whole number in base ten or a number with
  digits on both sides of a point: `010`, `0x1f`, `1_000`, `1e3`, `.5`. Write `8`, `31`, `1000`,
  `0.5`,
* whatever else begins like a number: `1:30`, a version such as `8.12.0`, an address such as
  `10.0.0.1`. Write `"8.12.0"`,
* `<<` and `=` as texts.

What is derived differently:

* **A number inside a list or a mapping** in a condition's `value` equals the same number in a
  plan. In v1.0.0 it did not: a condition such as `{attr: ports, op: eq, value: [80, 443]}` in a
  manifest written in YAML never held, and the call it guards was left out of every request.
  Under a `not` it always held, and its call was asked for where it should not have been. The
  same manifest written in JSON was read rightly. If you have such a condition, what is asked
  for changes with this version.

Nothing of this is about a manifest in JSON, and the manifests that come with upds read as
before. `upds explain <type> --format yaml` writes YAML that the reader takes.

### A text is whole characters

In YAML and in JSON, in a manifest, a bundle, an order, a receipt and a poll:

| A text is refused when | Before |
|---|---|
| it holds bytes that are not UTF-8 | in JSON, a replacement character was put there without a word |
| in JSON, an escape names half a character: `\ud800` with no partner after it | the same |
| in YAML, it holds a byte order mark, at its beginning or in its middle | it was taken |
| in YAML, it holds U+0085, U+2028 or U+2029 as such | the YAML library ended a line there, also inside a comment |

A provider's bundle whose manifest holds such an escape loaded under v1.0.0 and is refused
now. Pack it again from manifests that hold whole characters.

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

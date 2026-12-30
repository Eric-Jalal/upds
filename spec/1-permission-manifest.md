# 1. The permission manifest

A permission manifest declares, for one resource type of an infrastructure provider, what the
provider does on each lifecycle action: the API calls it makes, the permissions each call needs,
and the condition under which each call is made.

It is the declaration an app store asks of an app, made for infrastructure. The provider's author
knows which calls the code makes. Nobody else can know it as well, and without it everybody
downstream has to guess, which is why deployment identities are given far more than they need.

This document is normative. [`schema/upds-1.1.schema.json`](../schema/upds-1.1.schema.json) says
the same as a JSON Schema, for everything that is about a manifest's value and not about its
text. Rules are numbered `M-n` so that the [conformance vectors](conformance/) can name them.

## 1.1 An example

```yaml
upds: "1.1"
resource: gcp/pubsub/topic
platform: gcp
permission_model: gcp-iam
aliases:
  terraform: [google_pubsub_topic]
  opentofu: [google_pubsub_topic]
provider: {name: hashicorp/google, source: registry.terraform.io/hashicorp/google, versions: ">= 6.0.0"}
actions:
  create:
    operations:
      - call: pubsub.projects.topics.create
        purpose: create the topic
        permissions: [pubsub.topics.create]
      - call: iam.serviceAccounts.actAs
        purpose: attach the service account the topic's ingestion runs as
        permissions: [iam.serviceAccounts.actAs]
        cross_service: true
        when: {attr: ingestion_data_source_settings.aws_kinesis.gcp_service_account, op: exists}
  read:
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
  method: vendor-declared
  sources: [internal/services/pubsub/topic.go]
  last_reviewed: "2026-12-16"
```

## 1.2 The text

**M-1.** A manifest is one document in YAML 1.2 or in JSON, written in UTF-8 with no byte order
mark. In YAML it holds what JSON can hold and nothing else: mappings, lists, texts, numbers and
truth values. A reader MUST refuse a text in which:

* a second document follows the first,
* a name stands twice in one mapping, also in two spellings that differ only in the case of
  their letters, and also in a mapping whose names are free, as `aliases` is,
* a member has no value: it is null, or in YAML it is written with nothing after it. A member is
  left out or it has a value. The one place where null may stand is inside the value a condition
  compares with, where it is data,
* a text is written as something else, or a truth value as a text. `upds: 1.1` without quotes is
  a number, and the number 1.10 is the number 1.1. Where this format has a text, the manifest
  has a text. Where it has a truth value, the manifest has `true` or `false`, without quotes,
* mappings and lists are nested deeper than 100 levels, where the manifest itself is the first.
  No manifest needs that, and a text of nothing but opening brackets must not harm its reader,
* something stands that YAML has and JSON has not: an anchor (`&a`), an alias (`*a`), a tag
  (`!!str`, `!mine`, or `!` alone), a merge key (`<<` as a name), a directive (`%YAML`), or a
  name that is a list or a mapping. A manifest is written out in full. Readers differ on what a
  merge key brings in, and some do not know it at all. A few lines of aliases can stand for a
  document too large to read. A directive that names an older YAML makes some readers change
  how they read every word after it,
* one of three line breaks of Unicode's own stands, anywhere: U+0085, U+2028 or U+2029. YAML 1.1
  ends a line there and YAML 1.2 does not. After a `#` the rest of the line is a comment, so
  what follows such a character is content to one reader and a comment to the other, and a
  permission can stand there that only one of them sees. Inside double quotes the character is
  written as an escape,
* a byte order mark (U+FEFF) stands, at the beginning or anywhere else. In the middle of a text
  one reader takes it for a character of a word, another passes it over, and YAML 1.2 has no
  place for it. Before a `#` it decides whether a comment begins there,
* a word without quotes is one that readers of YAML do not all read alike (see below),
* a number is too large for 64-bit floating point,
* bytes stand that are not UTF-8, or in JSON an escape names half a character: a surrogate with
  no partner, as `\ud800` alone. One reader puts a replacement character there, another keeps
  the half, a third refuses.

**What a word without quotes is.** Readers of YAML differ here more than anywhere. To YAML 1.1
`no` is a truth value and `010` is eight. To YAML 1.2 `no` is a text and `010` is ten. Of three
common libraries, each reads `1:30` in a way of its own: as 90, as 5400, and as a text. One of
them takes `tRUE` for a truth value and `:create` for a name of a kind of its own. Inside the
value a condition compares with, each such difference changes which permissions are derived. So
a manifest holds only words that every reader reads alike:

| Written without quotes | Is |
|---|---|
| `null`, `Null`, `NULL`, `~`, or nothing at all | null |
| `true`, `True`, `TRUE`, `false`, `False`, `FALSE` | a truth value |
| a whole number in base ten with no leading zero (`7`, `-12`), or a number with digits on both sides of a point, whose exponent, if it has one, carries its sign (`3.5`, `1.0e+3`) | a number |
| a word of the next table | refused. In quotes it is a text |
| anything else | a text |

The words that are refused without quotes are those that some reader of YAML takes for
something else than a text, or may, and that are not in the first three rows:

| Refused without quotes | Some reader takes it for |
|---|---|
| `y`, `yes`, `n`, `no`, `on`, `off`, `true`, `false` and `null`, in any mix of capitals and small letters but for the nine spellings of the table above: `no`, `Yes`, `OFF`, `tRUE`, `nULL` | a truth value, or null. YAML 1.1 takes the first six in three spellings each, and one library takes all but `y` and `n` in any spelling |
| a word that begins with a colon: `:create`, `::1` | a name of a kind of its own (a symbol), in one library |
| a word that begins with a digit or a point, after a sign or without one, and holds nothing but digits, the letters `a` to `f`, `x` and `o`, in either case, and the marks `_ , . : + -`. So: `010`, `+1`, `0x1f`, `0o17`, `0b101`, `1_000`, `1,000`, `.5`, `1.`, `1e3`, `1.5e3`, `.e+5`, `1:30`, `8.12.0`, `10.0.0.1` | a number: in base eight or ten, sixteen, two or sixty, with a point or an exponent that others do not know. By the letter of YAML 1.1, a point and any run of digits and points after it is one |
| `.inf` and `.nan`, with a sign or without, in any mix of capitals and small letters | infinity, and not-a-number |
| a day, written as four digits, a dash, one or two digits, a dash, one or two digits, alone or with a `T`, a `t` or a blank and anything after it, and also with a minus sign before it: `2026-12-30`, `2001-12-14T21:59:43Z`, `2026-12-30 1:2:3` | a date, with or without a time |
| `<<` and `=` | a merge key, and a mark of YAML's own |

The second row is wide on purpose. It asks for quotes around a version such as `8.12.0`, an
address such as `10.0.0.1` and a word such as `.deb`, which most readers take for texts, so
that nobody has to know which reader takes which run of digits for which number.

As patterns, of which the first says what a number is and the other three what is refused.
The words of the first two rows of the table above are looked for first, so `true` and `null`
are not refused by the third pattern:

```
number          ^-?(0|[1-9][0-9]*)(\.[0-9]+([eE][-+][0-9]+)?)?$
refused number  ^([-+]?[0-9.][0-9a-fA-FxXoO_,.:+-]*|(?i:[-+]?\.(inf|nan)))$
refused word    ^((?i:y|yes|n|no|on|off|true|false|null)|:.*|<<|=)$
refused date    ^-?[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt \t].*)?$
```

A valid manifest therefore reads the same to a reader of YAML 1.1, to a reader of YAML 1.2
(the core schema, section 10.3.2 of YAML 1.2.2) and to the libraries that follow neither. The
reader that conforms to this document decides what a word is by these two tables itself. It
MUST NOT leave it to a YAML library, because the libraries are where the readings differ.
Whatever stands in quotes, or as a block of text, is a text. A name is read by the same tables,
and a name is a text: `on:` without quotes is refused.

A member's name is exact: `Permissions` is not `permissions`. These points matter because readers
differ on them when nobody says. One takes the last of two members and another the first. One
reads an empty `when:` as no condition, which turns a conditional call into an unconditional one
without a word. One reads `value: no` as a text and another as a truth value, and the two then
derive different permissions from one manifest.

A producer SHOULD write every text of a condition's `value` in quotes, also where this document
does not ask for it. It costs nothing.

## 1.3 The members

**M-2.** A manifest is a mapping with the members below. A member that is not listed here makes
the manifest invalid, at every level. A member that is not required is left out, or it has a
value of its kind: an empty text is none of the words that `update_strategy` and
`permission_source` take, and it is no day.

| Member | Required | Type | Meaning |
|---|---|---|---|
| `upds` | yes | text | the version of this format: `"1.1"`, or `"1.0"` |
| `resource` | yes | text | the name of the resource type, independent of any tool: `<platform>/<service>/<type>` |
| `platform` | yes | text | `aws`, `gcp`, `azure`, `kubernetes` or `other` |
| `permission_model` | yes | text | the vocabulary of the permissions: `aws-iam`, `gcp-iam`, `azure-rbac`, `kubernetes-rbac` or `other` |
| `aliases` | no | mapping | for each infrastructure tool, the list of names the tool gives this type |
| `provider` | yes | mapping | the provider the manifest is about: `name`, which is required and not blank, and optionally `iac`, `source`, `versions` |
| `lifecycle` | no | mapping | how the type is updated: `update_strategy`, `replace_triggers`, `data_loss_on_replace`, `notes` |
| `actions` | yes | mapping | for each lifecycle action, its operations. Empty where `gaps` say why there is no action |
| `risk` | no | mapping | `sensitive_permissions`, `destructive_actions`, `notes` |
| `provenance` | yes | mapping | how the manifest was made: `method`, which is required, and optionally `sources`, `generator`, `last_reviewed`, `reviewed_by`, `notes` |
| `gaps` | no | list of texts | what the manifest knows it does not know |

**M-3.** `upds` names a version the reader knows. A reader MUST refuse any other.

**M-4.** `resource` matches `^[a-z0-9]+(/[a-z0-9_.-]+)+$` and starts with the value of `platform`
and a slash.

**M-5.** `permission_model` is the model of the platform (`aws`: `aws-iam`, `gcp`: `gcp-iam`,
`azure`: `azure-rbac`, `kubernetes`: `kubernetes-rbac`, `other`: `other`), or `other`.

**M-6.** `actions` has at least one action, unless `gaps` says why there is none. The actions are
`create`, `read`, `update`, `delete` and `import`. Any other name makes the manifest invalid.
Each action has the member `operations`, a list, which may be empty.

**M-7.** `provenance.method` is one of:

| Method | The manifest was made |
|---|---|
| `vendor-declared` | by the provider's authors, and ships with the provider |
| `generated` | by a program that read the provider's source or the platform's model |
| `documentation` | by a person, from the platform's and the provider's documentation |
| `observed` | from the calls a provider was seen to make |
| `hybrid` | by more than one of these |

`provenance.last_reviewed` is a day that exists, written as `"2026-12-30"`: the day a person or a
program last held the manifest against what it was made from. In YAML it stands in quotes,
because older YAML reads a day without quotes as a date and not as a text (M-1). A producer
SHOULD give it, and SHOULD also give `sources`. A deriver SHOULD show the method with everything it derives, so that a reader can tell
a claim by the provider's authors from a guess.

## 1.4 Actions and operations

An action holds `operations`, a list, and optionally `notes`. The order of the operations is the
order in which the provider makes the calls, as far as the author knows it.

**M-8.** An operation is a mapping with these members and no others:

| Member | Required | Type | Meaning |
|---|---|---|---|
| `call` | yes | text, not blank | the platform's name for the API call, or for a check the platform makes inside another call |
| `permissions` | see M-10 | list of texts | what the caller must hold for this call |
| `when` | no | condition | when the call is made. Left out means always |
| `purpose` | no | text | one line for a person who reviews the permission |
| `cross_service` | no | true or false | the permission belongs to another service than the resource's own |
| `destructive` | no | true or false | the call deletes or replaces data |
| `evidence` | no | text | where the call was found: a function, a file, a test |
| `permission_source` | no | text | how the permissions of this call are known |

**M-9.** A permission is a text that is not empty and holds no white space, in the vocabulary of
`permission_model`, written as the platform writes it. White space is every character that
Unicode gives the property White_Space: the space, the tab, the line feed and the carriage
return, and also the ones that cannot be seen on a page, such as the no-break space (U+00A0).

**M-10.** An operation lists at least one permission, unless its `permission_source` is `none`.
Then it lists none: `permissions` is empty or left out. Such an operation says that the call is
made and that the manifest does not say what it needs. It is either a call that needs nothing,
or a gap. A gap MUST also be named in `gaps`.

**M-11.** `permission_source` is one of:

| Value | The permissions of the call are |
|---|---|
| `documented` | named for this call by the platform's reference |
| `convention` | worked out by a naming rule and found in the platform's list of permissions |
| `rule` | added by a rule about what the platform checks inside the call |
| `curated` | written by a person |
| `observed` | seen in a refusal or an audit log |
| `none` | not known, or none |

Checks the platform makes inside a call belong in a manifest as operations of their own:
`iam:PassRole` on AWS, `iam.serviceAccounts.actAs` on Google Cloud. No client log shows them, so
only a declaration can.

### Kubernetes

Kubernetes authorizes a verb on a resource and has no name for the pair. In a manifest the pair
is written `<group>/<resource>:<verb>`, with `core` for the core group, and a subresource after a
slash: `core/secrets:get`, `apps/deployments:patch`, `core/pods/exec:create`. A manifest declares
it without a place. Document 2 says how a deriver adds the namespace and the object's name.

## 1.5 Conditions

A provider makes some calls only for some configurations. A condition says for which. It is
judged against one planned change of one resource, before anything is applied.

**M-12.** A condition is a mapping of exactly one of these forms:

| Form | Meaning |
|---|---|
| `{attr: A, op: exists}` | the attribute is set |
| `{attr: A, op: absent}` | it is not set |
| `{attr: A, op: truthy}` | it has a value that counts as true |
| `{attr: A, op: falsy}` | it has no value that counts as true |
| `{attr: A, op: eq, value: V}` | it has a value equal to `V` |
| `{attr: A, op: ne, value: V}` | it has a value, and none of its values equals `V` |
| `{attr: A, op: in, value: [V1, V2]}` | it has a value equal to one of the listed |
| `{attr: A, op: changed}` | its values after the change differ from its values before it |
| `{all: [C1, C2]}` | every condition of the list holds |
| `{any: [C1, C2]}` | at least one does |
| `{not: C}` | `C` does not hold |

`attr` is not empty. `eq`, `ne` and `in` need a `value`, and for `in` it is a list. The other
operators take none: an `exists` with a value is most often an `eq` that was meant, so it is
invalid and not ignored. A `value` stands beside `attr` and `op` and nowhere else. The lists of
`all` and `any` are not empty, and a list that is written and empty is still written: `any: []`
beside `not` is two forms.

**M-13.** What the operators look at:

* **The attribute's values.** An attribute is named by its path with dots, and list indices are
  left out: `network_interface.access_config.nat_ip`. Where the path passes through a list, it
  names the attribute in every item, so an attribute has no value, one value or several. Null is
  no value.
* **Set.** An attribute is set when it has a value other than the empty text, an empty list and
  an empty mapping. `false` and `0` are values.
* **Counts as true.** The truth value true, a number other than 0, a text other than the empty
  text, `false` and `False`, and a list or a mapping that is not empty.
* **Equal.** Two values are equal when they are the same value: a number equals a number of the
  same amount, a text the same text, a list a list of equal items in the same order, a mapping a
  mapping with the same names and equal values. A number never equals a text, so `3` is not
  `"3"`. Numbers are compared as 64-bit floating point numbers (IEEE 754), which is how most
  readers of JSON hold them. So it does not matter how a number is written: `1000`, `1000.0`
  and `1.0e+3` are one number, in a manifest as in a plan.
* **Written.** The author wrote the attribute in the configuration: the attribute itself, a part
  of it, or a block it stands in. A value that a platform fills in by itself is not written.
* **Open.** The plan says that the attribute's value is known only after the apply. An attribute
  counts as open only if it is written, or if the plan does not say what was written. A value
  that nobody wrote and that the platform computes cannot make a provider do anything.

Document 2 says where a deriver finds these in a plan (R-6, R-7).

**M-14.** A condition has three outcomes: it holds, it does not hold, or it cannot be decided
before the apply. An operator is judged in the order of its row. The first step that applies
gives the outcome:

| Operator | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| `exists` | written: holds | set: holds | open: not decided | does not hold |
| `absent` | written: does not hold | set: does not hold | open: not decided | holds |
| `truthy` | a value counts as true: holds | open: not decided | does not hold | |
| `falsy` | it has values and none counts as true: holds | open: not decided | it has values: does not hold | holds |
| `eq` | a value equals `V`: holds | open: not decided | does not hold | |
| `in` | a value equals a listed one: holds | open: not decided | does not hold | |
| `ne` | it has values and none equals `V`: holds | open: not decided | does not hold | |
| `changed` | open: not decided | the values before and after differ: holds | does not hold | |

`all` does not hold when one of its conditions does not hold. Otherwise it is not decided when
one of them is not decided, and holds when all hold. `any` holds when one of its conditions
holds. Otherwise it is not decided when one of them is not decided, and does not hold when none
holds. `not` turns holds into does not hold and back, and leaves not decided as it is.

**M-15.** A deriver MUST treat an operation whose condition cannot be decided as one that is
made, and MUST say that it was not decided. It MUST NOT leave such an operation out: a permission
that is missing fails the change halfway.

## 1.6 Risk, lifecycle and gaps

**M-16.** `risk.sensitive_permissions` lists the permissions of the manifest that can widen
access, act as another identity, read secrets, or for another reason deserve a second look. They
are the author's word to the people who approve, and they count: a deriver marks them as
sensitive, and an approval service treats them as it treats what its own rules call risky
(document 2, R-11). `risk.destructive_actions` lists the actions that destroy data. Its items
are actions of M-6.

`lifecycle.update_strategy` is `in-place`, `replace` or `conditional`. `lifecycle.replace_triggers`
lists the attributes whose change replaces the resource instead of updating it. A deriver that
reads a plan learns a replacement from the plan. A provider that reports permissions while it
plans does not, and uses this list.

**M-17.** `gaps` names what the manifest does not know: a call whose permissions were not found,
a request whose address could not be read from the source. A manifest with gaps is valid and
incomplete. A deriver MUST report that a change touches a type whose manifest has gaps, and an
approval service MUST show it to the people who decide (document 2, R-18).

## 1.7 Several manifests for one type

A deriver often has more than one manifest for a type. They are combined in this order, each
layer refining the ones before it:

1. generated manifests: a catalog made by a program,
2. curated manifests: written or corrected by people,
3. the manifest the provider itself ships (1.8),
4. manifests the operator of the deriver supplies.

Two manifests are about the same type when they give it the same name for the same tool in
`aliases`. The names of Terraform and of OpenTofu are one set of names.

**M-18.** A later manifest refines an earlier one action by action. An action only one of them
has is taken as it is. For an action both have:

1. Every operation of the later manifest is kept as it is.
2. For each operation of the earlier manifest, take its permissions that the later manifest
   names nowhere in this action. Call them the rest.
3. If the later manifest has an operation with the same `call`, the rest is added to that
   operation: to the first one without a condition, or to the first one if all have conditions.
   The rest is then needed when the later manifest says the call is made.
4. Otherwise, if the rest is empty and the earlier operation had permissions, the earlier
   operation is dropped: for each of its permissions the later manifest says when it is needed.
5. Otherwise the earlier operation is kept with the rest as its permissions, under its own
   condition.

The kept operations of the earlier manifest come first, then those of the later one. So a
refinement can make a permission conditional and can add permissions and calls. It never drops a
permission that the earlier manifest asked for and the later one does not speak of.

Of the other members: `aliases` are the names of both. `risk` holds what either lists.
`lifecycle` is the later manifest's, or the earlier one's if the later has none. `gaps` are the
gaps of both, with one exception: when the earlier manifest is `generated` and the later one is
not, only the later one's gaps remain. A person looked at the whole type, and their manifest
settles what the generator could not resolve. `provenance.method` becomes `hybrid` when the two
methods differ.

**M-19.** A deriver SHOULD be able to say, for every permission it derives, which manifests it
came from and how they were made.

## 1.8 Shipping a manifest inside a provider

A provider's own manifests ship inside the provider's release, the way an app's manifest ships
inside the app. Then the declaration always matches the code of that release, and nothing has to
be published or kept in step beside it.

**M-20.** The bundle is a sequence of bytes that can stand anywhere in a provider's binary:

| Bytes | Content |
|---|---|
| 14 | the ASCII text `UPDS-BUNDLE/1` and a line feed |
| 4 | the length of the payload in bytes, as an unsigned integer, most significant byte first |
| that many | the payload: gzip (RFC 1952) of JSON lines, one manifest as one JSON object on each line |
| 32 | the SHA-256 of the payload |

A reader finds a bundle by looking for those 14 bytes in the file, without running the file. The
same bytes also stand in the program that wrote the bundle, so they can occur more than once. The
reader takes the first place where the length and the digest that follow are right and where
every manifest is valid by this document. One manifest that is not valid means that nothing of
that bundle is used. A reader SHOULD then say that the file carries a bundle it does not use,
and why: whoever shipped it meant it to be read. A manifest in JSON is read as strictly as one in
YAML (M-1). A writer writes an empty list as an empty list, never as null. A provider in any
language can write the same bytes. A reader MAY bound the sizes it is willing to read.

**M-21.** A manifest that ships in a bundle names the provider it ships in: `provider.source` is
the address under which the provider is installed, such as
`registry.terraform.io/hashicorp/google`. All manifests of one bundle name the same provider. A
bundle with a manifest that names none, or with manifests that name two, is not used.

What a bundle says of its provider is the bundle's own word. A deriver takes the provider a
bundle belongs to from where it found the bundle, wherever that says it: the directory under
which the tool installed the provider, or what the deriver's operator configured. Everything
below the directory a provider was installed into is that provider's, whatever a file or a
directory inside it is called. A bundle whose manifests name another provider than the one it
was found as MUST NOT be used. Otherwise a provider could ship a bundle in another provider's
name.

A manifest inside a provider speaks for that provider's resources and for no other's, whatever
type names it lists. A deriver that knows which provider a resource belongs to, as it does from
a plan, MUST use a shipped manifest only for resources of the provider it shipped in. Two
addresses name the same provider when they are equal without regard to case. The two public
registries, `registry.terraform.io` and `registry.opentofu.org`, name providers alike, and a
provider is built once for both tools. So for this rule an address at one of them is the same
provider as that namespace and name at the other. A provider at any other host is another
provider.

Where a deriver knows only a type name and not the provider, as before a plan exists
(document 2, R-5), a shipped manifest counts for that name only if all of this holds:

* the name begins with the provider's own name and an underscore, or is the provider's name:
  `google_storage_bucket` for a provider whose address ends in `/google`. The provider's name
  is the last part of its address, and case does not matter. This is how Terraform and OpenTofu
  find the provider of a resource that names none,
* no other provider that ships manifests has the same name and lists the type too. Two
  providers called `google`, of two namespaces, cannot both be meant, and nothing says which,
* no generated or curated manifest for the type is about another provider. A catalog that says
  `google_storage_bucket` is a type of `hashicorp/google` is not refined by `somebody/google`.

In each case of doubt the shipped manifest is not used. It is used where a plan names its
provider.

## 1.9 Security considerations

* **A manifest is a claim.** A provider's author can be wrong, and a generated manifest can miss
  a call. The claim can be tested: the calls a provider makes can be recorded and compared with
  what its manifest declares. A manifest that declares too little makes a change fail. It does
  not give the change more than was approved.
* **A manifest decides what is asked for.** Whoever can change the manifests a deriver reads can
  make every change ask for more. A deriver that works for an approval service MUST read
  manifests from where the pipeline cannot write: from the provider binaries the operator
  installed, never from the repository of the change.
* **A provider speaks for itself only** (M-21). Without that rule, one provider's bundle could
  change what is asked for another provider's resources. And which provider a bundle is, is not
  taken from the bundle where the place it was found in says it.
* **A bundle is found in a binary, not run.** A reader MUST NOT execute a provider to learn its
  manifest.
* **Strict reading** (M-1, M-2). A manifest that is only half understood is refused. A condition
  the reader cannot decide is not read as "does not hold" (M-15).
* **YAML is read one way** (M-1). YAML has more than a manifest needs, and its readers differ on
  much of it: what a merge key brings in, whether `no` is a truth value, whether `010` is eight.
  Each of these could make two readers derive different permissions from one manifest. So a
  manifest has nothing of the first kind, and a word of the second kind stands in quotes or is
  refused. A reader that is careless about its YAML library still reads a valid manifest as
  every other reader does. Aliases are refused before anything is made of them: thirty lines of
  them can stand for more items than a reader has memory for.
* **A mark of sensitivity can only add care** (M-16). A manifest cannot take a permission out of
  what a deriver's own rules call risky. It can only add to it.

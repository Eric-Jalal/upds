# 2. The permission request

A permission request says what one planned change needs: exactly these permissions, for this
identity, for this plan, for this long. It is what people approve. It is derived from the planned
change and from permission manifests, by a program called a deriver.

This document is normative. It has three parts: how the permissions are derived (2.2 to 2.5), the
request and its digest (2.6), and what an approval is (2.7 and 2.8). Rules are numbered `R-n`.

## 2.1 The shape of it

```
planned change ──┐
                 ├──▶ deriver ──▶ permission request ──▶ people ──▶ approval, bound to the digest
manifests ───────┘
```

A request has two phases, because an infrastructure tool reads before it writes:

| Phase | Asked | Holds |
|---|---|---|
| `plan` | before the plan is made | the reads of the resource types in the configuration, and nothing that writes |
| `apply` | when the plan exists | what this plan needs to be applied |

## 2.2 What a deriver reads

**R-1.** A deriver reads the planned change in the form the infrastructure tool prints, and the
manifests for the resource types in it. For each resource of the change it needs:

* the type of the resource, and the provider it belongs to,
* what is planned for it: created, updated, deleted, replaced, or left as it is,
* its attributes before the change and after it, and which of the values after it are known
  only after the apply,
* which attributes the author wrote in the configuration.

For Terraform and OpenTofu these are in the JSON form of a plan (`terraform show -json`). Each
entry of `resource_changes` gives `type`, `provider_name`, `change.actions`, `change.before`,
`change.after` and `change.after_unknown`. `configuration` gives what was written: for each
resource of the root module and of every module it calls, the `expressions` of its attributes
and blocks. A resource that stands for several instances has one entry there, found by the
instance's address without its index.

**R-2.** A deriver finds the manifest of a resource by the name the tool gives the type
(`aliases` in document 1). Where several manifests exist for the type, they are combined as
document 1 says (M-18). A manifest that ships inside a provider counts only for the resources of
that provider (M-21), by the provider address the plan gives the resource.

**R-3.** A resource type for which no manifest is found is reported, by type and by resource, as
one whose permissions are not known. A deriver MUST NOT pass over it without a word. The same
goes for a type whose manifest has `gaps` (M-17). An approval service SHOULD let its operator
have such a change refused.

## 2.3 From the plan's actions to the manifest's

**R-4.** The actions of the manifest that are derived for a resource follow from what is planned
for it:

| Planned | Actions derived, in this order |
|---|---|
| create | create, read |
| update | read, update |
| delete | read, delete |
| replace | read, delete, create |
| nothing | read |
| a data source that the apply reads | read |

A provider reads a resource back after it creates it, and reads every resource it manages when
it refreshes. So a resource that does not change still needs its reads. A deriver MAY offer to
leave the reads of unchanged resources out, for a caller that has turned the refresh off.

A data source stands among a plan's changes, with the action `read`, when the plan could not
read it yet because what it asks for is known only after the apply. The apply reads it then. It
is read like the managed resource of the same type name: the operations of `read` of that
type's manifest. A data source type with no manifest is reported apart from the resources of
R-3, and nothing is derived for it. Many data sources make no call at all, and one that does
fails for lack of a permission, so leaving it out never widens a grant.

**R-5.** For the `plan` phase there is no plan yet. The request is derived from the resource
types and the data source types of the configuration and its modules:

* for each type, the operations of `read`, and nothing of `create`, `update`, `delete` or
  `import`,
* no condition can be decided, so every conditional read is in the request, named as not
  decided (R-8),
* a type that is both a resource type and a data source type is read once,
* a resource type with no manifest is reported (R-3), and a data source type with no manifest is
  reported apart, as in R-4,
* nothing says which provider a type belongs to, so a manifest that ships inside a provider
  counts only for the type names that begin with its provider's name (document 1, M-21).

## 2.4 Conditions

**R-6.** The condition of an operation (`when`, M-12) is judged against the resource as the
change will leave it. What document 1 calls values, written and open (M-13) comes from the plan:

* the **values** of an attribute are those of `change.after`. For `changed`, the values before
  are those of `change.before`,
* an attribute is **written** when the configuration has an expression for it, for a part of
  it, or for a block it stands in. So an attribute counts as written also when its value is
  known only after the apply, and when the author wrote an empty list,
* an attribute is **open** when `change.after_unknown` marks it or a part of it, and it is
  written or the plan has no configuration for the resource. Where the plan does not say what was written, a value
  that is not known yet cannot be ruled out as the author's.

**R-7.** For a resource that is deleted there is nothing planned. The operations of `delete`, and
of the `read` before it, are judged against the resource as it is before the change: its values
are those of `change.before`, and nothing is written or open.

**R-8.** A condition that cannot be decided leaves its operation in (M-15). The request names
the permissions that are in it for that reason alone. A permission that one resource needs for
certain is not named so because another resource may need it too.

## 2.5 What comes out

**R-9.** For each platform the change touches, the deriver gives the set of permissions: every
permission of every operation that is derived, each once, sorted by code point.

**R-10.** For each permission it gives the reasons: which resource, which action, which call,
and the call's `purpose` where the manifest has one. A permission with no reason MUST NOT be in
a request, with one exception that an approval service may make: permissions its operator
configured to be part of every grant of a target, such as access to the state of the
infrastructure tool. Those are shown as such.

**R-11.** A permission is marked as sensitive when a manifest that asks for it lists it under
`risk.sensitive_permissions` (M-16), or when the deriver's own rules say so. A deriver's rules
cover at least: a permission that is a wildcard, changing who has access (setting an access
policy, attaching a policy to an identity), acting as another identity, starting code that runs
as another identity, and reading secret material. An approval service MUST treat a permission
that a manifest marks exactly as it treats one its own rules mark: where it asks for more
approvals, and where it decides without a person (R-24). A change that deletes or replaces a
resource is marked as destructive, with the resource.

### Kubernetes: a permission and its place

A permission that a manifest writes without a place reaches every object of its kind in the
cluster. A plan names every object it touches, so a deriver gives each permission the place the
plan names.

**R-12.** A permission with a place is written `<group>/<resource>:<verb>@<namespace>#<name>`.
`@<namespace>` is left out for what is in no namespace. `#<name>` is left out where an
authorization rule cannot carry a name:

| Verb | The name |
|---|---|
| `get`, `update`, `patch`, `delete` | is given |
| `create` on a resource | is left out: a new object's name is not known when the request is authorized |
| `create` on a subresource, such as `pods/exec` | is given: it names an object that exists |
| `list`, `watch`, `deletecollection` | is left out |

A deriver places the permissions of a change as follows:

* The object's place is read from the resource's values. For the Kubernetes provider of
  Terraform it is `metadata.namespace` and `metadata.name`. An object whose kind has a namespace
  and that names none is in `default`. A resource with no namespace member is in no namespace.
* A create is of the planned object, a delete of the one that exists. A read is of both where a
  change has both, which differ when a replacement moves or renames an object.
* The namespace and the name go onto the permissions for the resource the manifest is about:
  the one its first `read` operation reads, and its subresources. A permission on another
  resource in the same manifest gets the object's namespace, if that resource is known to live
  in one, and never the name.
* A name that is known only after the apply is left out. Where the namespace itself is known
  only after the apply, nothing is placed, and the permission stays as the manifest wrote it,
  which is wider. A deriver MUST NOT guess a place.

## 2.6 The request and its digest

**R-13.** A permission request has these members:

| Member | Type | Meaning |
|---|---|---|
| `id` | text | the request's name, unique at the approval service that holds it |
| `target` | text | what the grant is for, in the approval service's own words: one deploy identity in one account, project or cluster |
| `phase` | text | `plan` or `apply` |
| `platform` | text | the platform of the target |
| `grantee` | text | the identity that receives the grant, in the platform's own words |
| `plan_sha256` | text | the digest of the plan the permissions were derived from. Empty in the `plan` phase |
| `ttl_seconds` | whole number | how long the grant lasts |
| `stands_for_seconds` | whole number | how long an approval of this request stands for later requests, where the service lets one stand. Otherwise 0 |
| `permissions` | list of texts | the permissions of R-9 for the platform of the target, with what R-10 lets a service add, sorted, each once |

No text of a request holds a line feed or a carriage return. A request with one has no digest,
and cannot be approved.

**R-14.** The digest of a request is the SHA-256 of this text, in UTF-8, each line ended by one
line feed (U+000A), with nothing before the first line and nothing after the last line feed:

```
upds-request/v1
id:<id>
target:<target>
phase:<phase>
platform:<platform>
grantee:<grantee>
plan:<plan_sha256>
seconds:<ttl_seconds, in decimal digits>
stands:<stands_for_seconds, in decimal digits>
permissions:<the number of permissions, in decimal digits>
<the first permission>
<the second permission>
```

and so on, one permission on each line, in the order of R-9. The first line names the version of
this text. A reader MUST refuse a first line it does not know.

Every member stands on a line of its own and no member holds a line break, so no two requests
have the same text. The text is written the same way in every language, which a JSON document
is not.

The digest covers everything an approval is for. Whatever is not in it is not approved: an
approval service MUST NOT let anything that is outside the digest change what is granted.

**R-15.** A request does not change after it is made. An approval service that has to change one
of the members makes a new request.

## 2.7 What people are shown

An approval is worth what the approver could see. Before a person decides, an approval service
MUST show:

**R-16.** Every permission of the request, each with its reasons (R-10).

**R-17.** Which permissions are sensitive and which resources are destroyed (R-11). These SHOULD
come before the rest.

**R-18.** Which resource types have no manifest, and which have gaps (R-3), and which
permissions are in the request although their condition could not be decided (R-8).

**R-19.** The grantee, the target and how long the grant lasts.

**R-20.** What the service knows about the run only by the run's own word, marked as that. What
a token of the pipeline proves and what a runner merely reports are not the same, and a rule of
the service MUST NOT rest on what is merely reported.

**R-21.** If an approval of this request will stand for later requests, for how long
(`stands_for_seconds`). An approval MUST NOT come to stand for longer than the request said when
the approver decided.

## 2.8 Approval

**R-22.** An approval service derives the request itself. In the `apply` phase it derives it
from the planned change, and MUST NOT take the permissions, or anything they are derived from
but the planned change, from the pipeline. In the `plan` phase nothing exists yet but the
configuration, so the service takes the list of types from the run. That is the one thing a run
says about what it needs, and it is why a `plan` request holds reads only (R-5). The service
reads manifests from where the pipeline cannot write (document 1, security considerations).

**R-23.** An approval is a person's yes to one digest. The service records who approved, how
they proved who they are, and when. A decision that reaches the service for another digest than
the one the request has MUST be refused.

**R-24.** A rule of the service may decide a request without a person: for example that a plan's
reads are granted at once, or that a request is granted because people approved everything it
asks for a short while ago. Such a decision is recorded as made by a rule, with the rule's name.
It MUST NOT be recorded under a person's name, and a request MUST say that no person approved it.
A rule MUST NOT decide a request in which the change asks for a sensitive permission (R-11). The
permissions an operator configured to be part of every grant of a target (R-10) are not what
the change asks for: they are the operator's own decision, taken when the target was set up,
and a rule does not weigh them again.

**R-25.** A request that people denied is not granted. A service that lets approvals stand for
later requests MUST end what stands when a person denies a request of the same target.

## 2.9 Security considerations

* **The list is derived outside the run** (R-22). A pipeline runs code from pull requests. If it
  could say what it needs, it would say what the attacker needs.
* **Reads are not harmless.** A `plan` request holds reads only, and reading can still show
  things. Reading the value of a secret is sensitive, and a rule never grants a sensitive
  permission that a change asks for without a person (R-24).
* **What cannot be judged is said** (R-3, R-8, R-18). A request that looks complete and is not is
  worse than one that says what it does not know.
* **The digest is the approval** (R-14, R-23). A person approves a list for an identity, a plan
  and a length of time. A request for another list, another identity, another plan or a longer
  time has another digest.
* **A plan can be replaced between the request and the apply.** The digest holds the plan's
  digest. Whoever runs the apply SHOULD check that the plan it applies is the one that was
  approved.
* **The shown is the approved.** What a runner reports about itself is shown as reported (R-20).
  Values shown to people come from pull requests in the end: a service SHOULD take them in narrow
  shapes only, so that a value cannot carry a sentence or an address of its own.

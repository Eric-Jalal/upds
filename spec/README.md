# UPDS: the specification

**Draft 1, 2026-12-30.** This is a draft. It can still change in ways that break a reader or a
writer. Comments are welcome as issues in this repository. How it changes is in
[GOVERNANCE.md](../GOVERNANCE.md).

UPDS is three documents. Together they let a deployment pipeline hold no permissions between
runs, and hold exactly the permissions of one approved change while it runs.

| | Document | Written by | Read by | It says |
|---|---|---|---|---|
| 1 | [Permission manifest](1-permission-manifest.md) | the author of an infrastructure provider | a deriver | which API calls a resource type makes, and which permissions each call needs |
| 2 | [Permission request](2-permission-request.md) | a deriver, for one planned change | people who approve | exactly which permissions this change needs, and why each one |
| 3 | [Grant order](3-grant-order.md) | an approval service | a grantor beside the platform | grant exactly these permissions to this identity until this time, approved by these people |

The words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174: they
carry that meaning only where they are written in capitals.

## The parties

Four kinds of program take part. An implementation says which of them it is, and is held to the
rules of that part alone.

| Party | What it does | Conforms when |
|---|---|---|
| **Producer** | writes permission manifests, by hand or by a generator | every manifest it writes is valid by document 1 |
| **Deriver** | reads manifests and a planned change, and works out the permission request | it derives what the conformance vectors say, and reports what it could not judge |
| **Approval service** | puts a request before people, records what they decide, and signs grant orders | it shows what document 2 requires, binds each approval to the request's digest, and writes orders valid by document 3 |
| **Grantor** | carries out grant orders on one platform, for one deploy identity | it carries out every order of the vectors that document 3 accepts, and refuses every one it refuses |

One program may be several parties. The reference implementation in this repository is all four:
`upds-gen` is a producer, `upds` a deriver, `upds-broker` an approval service and `upds-grantor` a
grantor.

## What the documents share

* **Text.** Manifests are YAML 1.2 or JSON. Requests, orders, receipts and polls are JSON
  (RFC 8259). All of them are UTF-8 with no byte order mark.
* **Time.** A moment is written as a date and time of RFC 3339. A writer SHOULD write it in UTC
  with a `Z`: `2027-01-12T10:05:00Z`. A reader takes every RFC 3339 time, with an offset and
  with fractions of a second.
* **Digests.** A digest is SHA-256, written as 64 lower-case hexadecimal digits.
* **Platforms.** A platform is named `aws`, `gcp`, `azure`, `kubernetes` or `other`.
* **Permissions.** A permission is written in the platform's own vocabulary, as the platform's
  own documentation writes it: `s3:CreateBucket` on AWS, `pubsub.topics.create` on Google Cloud.
  UPDS adds no vocabulary of its own. Kubernetes has verbs on resources and no names for the
  pairs, so document 1 gives a form for them: `apps/deployments:patch`. A permission is never
  empty and holds no white space, of any kind that Unicode knows.
* **Order.** Where a list is sorted, it is sorted by code point.
* **Strictness.** Every one of these documents is read strictly. A reader MUST refuse a document
  that carries a member this specification does not define for the version the document names, a
  member under another spelling, a member twice, null where a value belongs, more than 100
  levels of nesting, or a text that is not whole characters of UTF-8. A manifest in YAML holds
  what JSON can hold and nothing else, in words that every reader of YAML reads alike. A document
  that is only half understood must not be acted on: it is about permissions.

## Versions

Each kind of document carries its own version.

| Document | Member | This draft |
|---|---|---|
| Permission manifest | `upds` | `"1.1"` (readers also take `"1.0"`) |
| Permission request | the first line of the text its digest is taken over | `upds-request/v1` |
| Grant order, receipt, poll | `upds_order`, `upds_receipt`, `upds_poll` | `"1"` |
| A bundle of manifests inside a provider | its first 14 bytes | `UPDS-BUNDLE/1` |

A reader MUST refuse a version it does not know. Within the manifest format, a version `1.y`
only adds optional members to `1.x` for `y > x`, so a writer can write the lowest version that
holds what it has to say. There are no extension members in this draft: a member that the named
version does not define makes the document invalid. Whether vendors need members of their own is
an open question, listed in [GOVERNANCE.md](../GOVERNANCE.md).

## What is not specified

* How people prove who they are when they approve. The reference uses passkeys and one-time
  codes. What is specified is what an approval has to be bound to.
* How a grantor writes a grant on its platform. The reference uses an inline policy on AWS, a
  custom role with a conditional binding on Google Cloud and roles with bindings on Kubernetes.
  What is specified is what a grantor has to check before it writes anything.
* The policy of an approval service: who may approve what, how many approvals a change needs,
  ceilings on what a target may ever be granted. These are an operator's choices. Document 3
  says where a ceiling has to hold.
* The plan. A deriver reads the planned change in the form its infrastructure tool prints.
  Document 2 says what a deriver needs to find in it, and gives the mapping for Terraform's and
  OpenTofu's JSON plan.
* How a request reaches an approval service, and how a run learns that its grant is there.

## Security, in one page

The three documents are built around four statements. Each document says in its own section how
it keeps them.

1. **The run does not say what it needs.** Code from a pull request runs inside the pipeline. So
   the permission list is derived outside the run, from the plan and from manifests the run
   cannot change. An approval service MUST NOT take a permission list from the pipeline.
2. **An approval is for one thing.** What people approve is bound to a digest of the request:
   these permissions, for this identity, for this plan, for this long. Nothing else can be
   granted on that approval.
3. **The one who approves cannot grant, and the one who grants cannot decide.** An approval
   service holds a signing key and no cloud credential. A grantor holds the right to write one
   kind of grant for one identity, and carries out only orders that pass its own checks.
4. **Above both stands a limit that neither can move.** A ceiling set by people on the platform
   itself bounds what any order can grant, also if the approval service and the grantor are
   both taken over.

What UPDS does not solve is said in the reference documentation: a manifest can be incomplete,
people can approve without reading, and a plan step runs code before anyone has approved it,
which is why a plan gets reads only.

## Conformance vectors

[`conformance/`](conformance/) holds documents with the outcome a conforming implementation has
to reach: manifests that are valid and manifests that are not, planned changes with the
permissions they need, requests with their digests, bundles, and signed orders, receipts and
polls that have to be taken or refused. The reference implementation is run against them on
every commit. They are plain files, so an implementation in any language can be run against the
same ones. [`conformance/README.md`](conformance/README.md) says how they are laid out and which
rules they do not reach yet.

## Reference and further reading

The reference implementation is the Go code of this repository. Where this specification and the
code disagree, that is a fault in one of them, and worth an issue. The documents under
[`docs/`](../docs/) describe the reference implementation and how to run it. They are not
normative.

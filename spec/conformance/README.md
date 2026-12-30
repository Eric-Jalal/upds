# Conformance vectors

These files hold an implementation of UPDS to the specification. Each one is a document, or a
small scene, with the outcome the specification asks for. They are plain files: an
implementation in any language reads the same ones.

The reference implementation is run against all of them by one test:

```sh
go test ./spec/conformance/
```

## What is here

| Directory | For | What a case is |
|---|---|---|
| [`manifest/`](manifest/) | a reader of manifests (document 1) | a manifest, and whether it is valid. A manifest to refuse names the rule it breaks |
| [`bundle/`](bundle/) | a reader of provider binaries (document 1, 1.8) | a file, and the manifests found in it |
| [`derive/`](derive/) | a deriver (document 2, 2.2 to 2.5) | a planned change, the manifests a deriver has, and what it derives |
| [`request/`](request/) | an approval service (document 2, 2.6) | a request, the text its digest is taken over, and the digest |
| [`order/`](order/) | a grantor and an approval service (document 3) | signed orders, receipts and polls, and what is done with each |

### manifest/

`cases.json` lists every file under `valid/` and `invalid/`:

```json
{"file": "invalid/condition-in-with-one-value.yaml", "valid": false, "rule": "M-12", "why": "in compares with a list"}
```

A reader takes every valid file and refuses every invalid one. The JSON Schema in
`schema/upds-1.1.schema.json` gives the same verdict on every case, except the ones marked
`"schema": false`. Those are about the text and not about the value: a member that stands twice,
a second document, what YAML has and JSON has not, and a text that is not whole characters.

A schema judges a value, and which value a text in YAML is depends on who reads it. The schema
agrees with the cases when the text is read as document 1 says (M-1): a date without quotes is a
text, and `yes` is a text and no truth value. A YAML library that reads such words its own way
hands the schema another value.

### bundle/

`cases.json` names each `.bin` file with the resources of the manifests a reader finds in it. An
empty list means that the reader uses no declarations from the file. Where `refused` is true, the
file carries a bundle that is whole by its length and its digest and is not used because of what
is in it, and a reader says so. Otherwise the file carries no bundle at all.

### derive/

One directory for each case:

| File | Content |
|---|---|
| `plan.json` | the planned change, as `terraform show -json` prints it |
| `types.json` | in place of a plan, for a request before a plan exists: the resource types and the data source types of the configuration |
| `manifests/generated/`, `curated/`, `shipped/`, `operator/` | the manifests the deriver has, by the layer they come in (document 1, 1.7). `shipped/` holds manifests as they stand in provider bundles |
| `expect.json` | what the deriver derives |

`expect.json`:

| Member | Meaning |
|---|---|
| `permissions` | for each platform, the permissions of the request, sorted |
| `undecided` | of those, the ones that are in the request only because a condition could not be decided |
| `without_manifest` | resource types with no manifest |
| `with_gaps` | resource types whose manifest has gaps |
| `destroyed` | the resources that are deleted or replaced |
| `data_sources_without_manifest` | data source types with no manifest. Only in some cases |
| `reasons` | for each permission, why it is in the request. Only in some cases |
| `sensitive` | permissions that have to be marked as sensitive. A deriver's own rules may mark more. Only in some cases |

In the cases `conditions` and `undecided` the name of a permission says what is expected of it:
one that ends in `.yes` is in the request, one that ends in `.no` is not, and one that ends in
`.maybe` belongs to an operation that cannot be decided for at least one resource.

### request/

`cases.json` holds requests with the text of document 2, R-14, and its SHA-256, and requests
that have no digest.

### order/

| File | For | Content |
|---|---|---|
| `keys.json` | everybody | the keys the vectors are signed with. They are published, so they protect nothing |
| `cases.json` | a grantor | orders in their envelopes. `accept` says whether the order passes the checks that look at the order alone (O-6 to O-10), at the moment `now`, for the grantor described at the top of the file |
| `scenarios.json` | a grantor | what a grantor does over time: each round sets the clock, hands the grantor some envelopes, and says exactly what the deploy identity holds afterwards |
| `receipts.json` | an approval service | receipts, each with the order it is held against (O-16, O-17) |
| `polls.json` | an approval service | polls (O-19) |

Every case carries the payload as text beside its envelope, so that it can be read without
decoding. A grantor is held to `cases.json` twice by the reference's test: by its check of the
order alone, and as a whole grantor that writes to a stand-in platform, where an order to take
ends in exactly its permissions and an order to refuse ends in nothing.

## Vectors that are written by a program

The signed vectors, the bundles and the request digests need signatures, digests and compressed
bytes. A program writes them:

```sh
go run ./spec/conformance/gen
```

It uses the Go standard library and nothing of the reference implementation, so the reference
is tested against vectors it did not make. The test fails when one of these files was changed by
hand.

## Rules no vector reaches

A vector can hold a reader to a document. It cannot hold a service to what it shows a person, or
to what it does over days. These rules have no vector in this draft:

| Rule | Why |
|---|---|
| M-19 | what a deriver can say about where a permission came from is its report, which no vector reads |
| R-15 | that a request does not change is a property of an approval service over time |
| R-16 to R-21 | what people are shown is a page of the approval service, not a document |
| R-22 | where an approval service takes its permissions from is how it is built |
| R-23 | how a decision reaches the service is its own protocol with its approvers |
| R-25 | a denial ends what stands: that needs a running service and several requests |
| O-18 | what a service tells a run, and what it does when it gives up waiting, needs a running service |
| O-21, O-22 | the ceiling above both, and what a grantor is able to do, are set on the platform by people |

Also not in the vectors: that an approval service answers each poll's nonce once (O-19), which
needs two requests to one service, and that a bundle is held to the provider it was found as
(M-21), which needs an installed provider.

The test of the reference fails when a rule of the documents has neither a vector nor a line in
this table, and when a vector names a rule the documents do not have.

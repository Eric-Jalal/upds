# How UPDS is run

This file says how the specification and its reference implementation are changed today, and
which questions are open. It is short on purpose: the project has one maintainer, and rules for
a larger group are written when there is one.

## What is here

| Part | Where | Status |
|---|---|---|
| The specification | [`spec/`](spec/README.md) | Draft 1 |
| The conformance vectors | [`spec/conformance/`](spec/conformance/README.md) | grow with the specification |
| The JSON Schema of a manifest | [`schema/`](schema/) | says what document 1 says |
| The reference implementation | the Go code of this repository | released as `v1.x` |

The specification and the reference implementation are versioned apart. A release of the code
names the draft of the specification it implements.

## How the specification changes

* Every change comes as a pull request, and is discussed there or in an issue.
* A change to a rule comes with three things in the same pull request: the text, the conformance
  vectors that hold an implementation to it, and a reference implementation that passes them. A
  rule that no vector can reach says so in `spec/conformance/README.md`.
* While the specification is a draft, a change may break readers and writers. Each such change
  is named in the pull request, and the draft's number goes up.
* After a version 1.0 of a document, a change that an existing reader would refuse or read
  another way needs a new version of that document (the manifest's `upds`, the first line of the
  request's digest text, `upds_order`). Readers refuse a version they do not know, so a new
  version is never read as an old one.
* The maintainer of this repository decides what is merged.

## Who may implement it

Anybody, in any product, open or closed. The specification, the schema and the vectors are under
the licence of this repository, [Apache 2.0](LICENSE), which also grants the patent rights of
those who contributed. There is no certification and no fee. An implementation says which party
it is (producer, deriver, approval service, grantor) and may say that it conforms when it passes
the vectors for that party.

A provider that ships its own permission manifests is a producer. That needs no code of this
project: the bundle format is in document 1, and any language can write it.

## Open questions

These are not decided. Views are welcome in issues.

1. **Members of a vendor's own.** The formats are strict: a member the specification does not
   define makes a document invalid. Whether a namespace for extension members is needed, and how
   a reader that must not half understand a document would treat them.
2. **More than one maintainer.** How decisions are made then, and how a maintainer is added.
3. **The licence of the text.** The text is under Apache 2.0 with everything else. Specifications
   are often published under a licence made for documents as well.
4. **Azure and other platforms.** The formats name Azure, and the reference implementation has
   no grantor for it.
5. **An approval service's conformance.** Most of what document 2 asks of an approval service is
   about what people are shown and what a service does over time. No vector reaches that yet.
6. **Its home.** Today this is one repository with one maintainer. The project's site says that the
   specification moves to a vendor-neutral home once a second implementation exists. Where that
   would be, and how the move would be made, is not decided.

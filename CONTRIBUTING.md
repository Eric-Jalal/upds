# Contributing

Thank you for looking at this. Issues and pull requests are welcome, for the specification as
much as for the code.

## A question, a doubt, a fault in the specification

Open an issue. A rule that can be read two ways is a fault, and so is a place where the
specification and the reference implementation disagree. Say which rule (`M-12`, `R-14`, `O-9`),
and if you can, give the smallest document that shows it.

A security problem is not an issue: see [SECURITY.md](SECURITY.md).

## A change to the code

```sh
go vet ./...
go test ./...
```

Both pass before a pull request is merged. A fix comes with a test that fails without it.

## A change to the specification

A change to a rule comes with three things in the same pull request (see
[GOVERNANCE.md](GOVERNANCE.md)):

1. the text, in `spec/`,
2. the conformance vectors that hold an implementation to it, in `spec/conformance/`,
3. the reference implementation passing them.

Vectors are plain files. The signed ones, the bundles and the request digests are written by a
program, because they need signatures and digests:

```sh
go run ./spec/conformance/gen
go test ./spec/...
```

The test fails when a generated vector was changed by hand, when a vector names a rule the
documents do not have, and when a rule has neither a vector nor a stated reason for having none.

## A manifest for a resource type

A corrected or a new manifest goes under `manifests/`, validated with:

```sh
go run ./cmd/upds validate manifests/
```

Say in `provenance` where the calls and permissions come from. A manifest that is guessed is
worth less than a gap that is named.

## How the text is written

Plain sentences, one statement in each. Every number comes from the code, a test or a named
source. No claims about what the project will do.

## Licence

A contribution is made under the licence of this repository, [Apache 2.0](LICENSE), as its
section 5 says.

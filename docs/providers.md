# UPDS for provider authors

A mobile app declares the permissions it needs in a manifest that ships inside the app, and the
system shows them before anything runs. UPDS does the same for infrastructure providers. A
provider declares, next to its code, which API calls each resource makes and which permissions
each call needs. The declaration ships inside the provider binary. Then:

* `terraform plan` (or `tofu plan`) says, under every resource block, what applying it needs,
  why, and whether the identity running the plan holds it, so an apply that would fail for lack of
  permissions is caught before anything is touched;
* `upds` reads the declaration from the installed provider and turns the plan into the exact
  permission set for a pull-request review, a least-privilege role, or a grant that exists only
  for one approved run ([zero standing rights](zero-standing.md)).

This is what it looks like with the [demo provider](../examples/provider-demo), whose
identity holds nothing yet:

```text
Warning: UPDS: applying this updsdemo_topic needs 4 permissions; this identity lacks 4

  with updsdemo_topic.events,
  on main.tf line 9, in resource "updsdemo_topic" "events":
   9: resource "updsdemo_topic" "events" {

✗ demo.topics.setIamPolicy [permission-management]
      create PUT /v1/topics/{name}/iam: say who may publish
✗ demo.topics.create
      create POST /v1/topics: create the topic
✗ demo.topics.get
      read GET /v1/topics/{name}: refresh the topic
✗ demo.topics.update
      create POST /v1/topics (labels): the service checks label rights when a topic is created with labels

The apply will fail unless these are granted first (upds request asks an
approver for exactly this set).
```

Change only the labels later and the plan asks for `demo.topics.update` alone: declarations carry
conditions on the configuration, so the set follows the change, not the resource type.

## 1. Declare

One YAML file per resource type, in the [UPDS format](manifest-format.md), kept in the provider's
repository next to the resource code:

```yaml
upds: "1.1"
resource: gcp/pubsub/topic
platform: gcp                      # gcp, aws, azure, kubernetes or other
permission_model: gcp-iam
aliases:
  terraform: [example_pubsub_topic]
  opentofu: [example_pubsub_topic]
provider:
  name: example
  source: registry.terraform.io/example/example   # required in a provider's own declaration
  versions: ">= 2.4.0"
actions:
  create:
    operations:
      - call: pubsub.projects.topics.create
        purpose: create the topic
        permissions: [pubsub.topics.create]
      - call: pubsub.projects.topics.setIamPolicy
        purpose: who may publish
        permissions: [pubsub.topics.setIamPolicy]
        when: {attr: publishers, op: exists}
  read:
    operations:
      - call: pubsub.projects.topics.get
        permissions: [pubsub.topics.get]
  update:
    operations:
      - call: pubsub.projects.topics.patch
        permissions: [pubsub.topics.update]
        when: {attr: labels, op: changed}
  delete:
    operations:
      - call: pubsub.projects.topics.delete
        permissions: [pubsub.topics.delete]
provenance:
  method: vendor-declared
  sources: [internal/services/pubsub/topic.go]
```

What makes a declaration good:

* **Every call, in order**, including the read after create and the calls that run only for some
  configurations. Put those under `when`, on the attribute that decides it: `exists`, `absent`,
  `truthy`, `falsy`, `eq`, `ne`, `in`, `changed`, combined with `all`, `any`, `not`.
* **Checks the service makes inside a call.** Google checks `iam.serviceAccounts.actAs` when a
  resource runs as a service account; AWS checks `iam:PassRole`. No client log shows them, so
  only the declaration can.
* **A purpose for every call a reviewer would ask about.** It is printed in the plan and on the
  approver's phone.
* **Sensitive permissions** under `risk.sensitive_permissions`, so reviewers see them first.
* **Replace triggers** under `lifecycle.replace_triggers`: the attributes whose change replaces
  the resource. terraform-plugin-framework calls a resource's `ModifyPlan` without telling it
  that an attribute's plan modifier forces a replacement, so the plan-time check learns it from
  the declaration and asks for delete and create rather than update.

To start from what upds already knows about a type, `upds explain <type>` prints the generated or
curated declaration in this format. Edit it, set `provenance.method: vendor-declared`, and it
becomes yours.

## 2. Ship it in the binary

Add the two Go packages to the provider:

```bash
go get github.com/Eric-Jalal/upds/sdk github.com/Eric-Jalal/upds/sdk/tfframework
```

`sdk` loads the declarations and holds the identity checks. `sdk/tfframework` connects them to
terraform-plugin-framework. It is a module of its own, so `sdk` alone does not bring the
framework into a provider that does not use it.

```bash
upds validate upds/                                   # check every file
upds bundle upds/ -o internal/provider/upds.bundle    # pack (go generate this)
```

```go
//go:generate upds bundle ../../upds -o upds.bundle
//go:embed upds.bundle
var bundle []byte

var permissions = &tfframework.Plan{Declarations: sdk.MustLoad(bundle)}
```

The bundle is a small binary blob: the 14 bytes `UPDS-BUNDLE/1\n`, the payload length (4 bytes,
big endian), the payload (gzip of JSON lines, one manifest per line) and the payload's SHA-256.
Tools find it by scanning the provider binary, without running it. A provider written in another
language can produce the same blob: [document 1 of the specification](../spec/1-permission-manifest.md)
has the format, and [`spec/conformance/bundle/`](../spec/conformance/bundle/) has files to test a
reader with.

Because the declaration is compiled into the release, it always matches the code of that
release. There is nothing to publish separately and nothing to keep in sync.

## 3. Report it during plan

With [terraform-plugin-framework](https://developer.hashicorp.com/terraform/plugin/framework),
one line per resource:

```go
import "github.com/Eric-Jalal/upds/sdk/tfframework"

func (r *topicResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	permissions.Modify(ctx, "example_pubsub_topic", req, resp)
}
```

and, in the provider's `Configure`, the check of the identity, with the provider's own
credentials:

```go
permissions.SetChecker(sdk.GCPChecker(httpClient, project))      // testIamPermissions
permissions.SetChecker(sdk.AWSChecker(iamClient, roleARN))       // iam:SimulatePrincipalPolicy
```

Any type with a `Missing(ctx, permissions) ([]string, error)` method works as a checker. Answers
are cached for the life of the provider process, so a plan of 500 resources asks about each
permission once. Google's `testIamPermissions` needs no permission itself; AWS's simulation needs
`iam:SimulatePrincipalPolicy` on the planning identity.

What the person running the plan sees is set by `UPDS_CHECK`:

| `UPDS_CHECK` | During plan |
|---|---|
| `warn` (default) | a warning under each block whose apply would fail, listing every permission and why |
| `report` | a warning under every changing block with what it needs, without checking the identity |
| `enforce` | an error instead of the warning: the plan fails, and nothing is applied |
| `off` | nothing |

Providers built on the older SDKv2 can do the same in `CustomizeDiff` with `sdk.Check`. SDKv2 can
only return errors there, not warnings, so only `enforce` is possible. Resources served through
terraform-plugin-mux can move one at a time.

## 4. Keep it true

A declaration is a claim about code, so test it like code. Run the provider's acceptance tests
with debug logging and compare:

```bash
TF_LOG=DEBUG TF_LOG_PATH=acc.log go test ./... -run TestAcc
upds verify plan.json acc.log --fail-on-missing
```

`upds verify` reads the API calls from the log and fails when a call needed a permission the
declaration does not list. This is how the generated catalogs are checked, too.

## How upds uses a provider's declaration

* `upds permissions`, `role` and `grant` read the declarations of the providers in
  `.terraform/providers` (or `--providers DIR`). A provider's own declaration takes precedence
  over the catalogs upds generates from provider source, and a directory passed with
  `--manifests` refines both. Where Terraform or OpenTofu linked a provider from a plugin cache
  or a mirror in place of copying it, upds follows the link. Both tools make that link at the
  provider's platform directory (`<host>/<namespace>/<name>/<version>/<os>_<arch>`). When they
  search a plugin directory themselves, they follow a link in two places, the directory itself
  and a platform directory, and upds does the same. It also follows a link to a single provider
  binary. The provider is still the one the place of the link names, not the place the link
  leads to. upds writes a line on standard error for a platform directory or a provider binary
  that is a link to nowhere, and for a link to a directory above a platform directory, which
  it does not follow. Links that lead to far more than a plugin directory holds end the command
  with an error.
* A declaration speaks for its own provider's resources and for no other's. upds matches the
  `provider.source` of the declaration with the provider address the plan gives each resource.
  `registry.terraform.io` and `registry.opentofu.org` name the same providers, and case does not
  matter. So one provider cannot change what is asked for another provider's resources, whatever
  type names it lists.
* Which provider a file is comes from where it is installed, not from what its bundle says.
  Under `.terraform/providers` the directories name the provider, everything below a provider's
  directory is that provider's, and a bundle that says it ships in another one is not used. A
  file there that is not inside a provider's directory is not used either. A directory you name
  yourself with `--providers` is read the same way if it is a plugin directory. A binary that
  lies right in it is taken by its own word, and upds says so. Anything further down that is in
  no provider's directory is not used: name the plugin directory itself. The approval broker
  takes the provider from its configuration, or from the path where that names one of the two
  public registries:

  ```yaml
  declarations:
    - /etc/upds/manifests                      # the operator's own manifests
    - {path: /opt/providers/terraform-provider-google, provider: registry.terraform.io/hashicorp/google}
  ```

  A file with no provider given, in a place that names none, is taken by its own word, and the
  broker's log says so (`declarations.unpinned`).
* Before a plan exists, nothing says which provider a resource belongs to. A provider's
  declaration then counts for the type names that begin with the provider's own name, as
  `google_storage_bucket` does for the provider `google`. That is the rule Terraform and
  OpenTofu use for a resource that names no provider. It does not count where another
  provider of the same name ships the type too, or where the catalog says the type is another
  provider's. With a plan, the plan names the provider and none of this is needed.
* A binary whose bundle is whole and is not used, because a manifest in it is not valid, is
  named with the reason. upds goes on without it, and the broker does not start.
* The [approval broker](zero-standing.md) derives permissions itself and never takes a list from
  the pipeline. Give it the provider binaries or bundles under `declarations:` in its
  configuration.
* For providers that have not adopted UPDS, upds falls back to its generated catalogs
  (`hashicorp/google` from the provider's source, `hashicorp/aws` from AWS's model of its
  provider), and every report says where each declaration came from and what is incomplete.

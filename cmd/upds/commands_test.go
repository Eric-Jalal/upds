package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/report"
	"github.com/Eric-Jalal/upds/sdk"
)

func TestParseArgsKeepsCommandAfterDoubleDash(t *testing.T) {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	role := fs.String("aws-role-arn", "", "")
	pos, err := parseArgs(fs, []string{"plan.json", "--aws-role-arn", "arn", "--", "sh", "-c", "echo hi"})
	if err != nil {
		t.Fatal(err)
	}
	if *role != "arn" || strings.Join(pos, "|") != "plan.json|sh|-c|echo hi" {
		t.Fatalf("role %q positional %q", *role, pos)
	}
}

func TestParseArgsInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("permissions", flag.ContinueOnError)
	format := fs.String("format", "markdown", "")
	pos, err := parseArgs(fs, []string{"plan.json", "--format", "json"})
	if err != nil || *format != "json" || len(pos) != 1 {
		t.Fatalf("format %q pos %v err %v", *format, pos, err)
	}
}

// A report derived with only the plan's own declarations loaded is the report derived with all
// of them loaded.
func TestLoadingForThePlanChangesNoReport(t *testing.T) {
	for _, file := range []string{"gcp-app/plan-create.json", "aws-localstack/plan-create.json", "aws-localstack/plan-update.json", "aws-localstack/plan-destroy.json"} {
		f, err := os.Open(filepath.Join("..", "..", "examples", file))
		if err != nil {
			t.Fatal(err)
		}
		p, err := plan.Parse(f, "terraform", true)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		var types []string
		for _, ch := range p.Changes {
			types = append(types, ch.Type)
		}
		all, err := registry.Load(registry.Options{})
		if err != nil {
			t.Fatal(err)
		}
		some, err := registry.Load(registry.Options{Types: types})
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(report.Build(derive.Derive(p, all), report.Meta{}, nil))
		b, _ := json.Marshal(report.Build(derive.Derive(p, some), report.Meta{}, nil))
		if len(a) < 1000 || string(a) != string(b) {
			t.Errorf("%s: the report differs when only the plan's types are loaded", file)
		}
	}
}

// A plan that uses the awscc provider is answered from the catalog converted from AWS's own
// declarations: the Cloud Control calls, and what the type's handlers need.
func TestDerivesAnAWSCCPlan(t *testing.T) {
	doc := `{
  "format_version": "1.2", "terraform_version": "1.17.3",
  "resource_changes": [{
    "address": "awscc_s3_bucket.logs", "mode": "managed", "type": "awscc_s3_bucket", "name": "logs",
    "provider_name": "registry.terraform.io/hashicorp/awscc",
    "change": {"actions": ["create"], "before": null, "after": {"bucket_name": "logs"}, "after_unknown": {}}
  }]
}`
	p, err := plan.Parse(strings.NewReader(doc), "terraform", true)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(registry.Options{Types: []string{"awscc_s3_bucket"}})
	if err != nil {
		t.Fatal(err)
	}
	rep := report.Build(derive.Derive(p, reg), report.Meta{}, nil)
	if len(rep.Missing) != 0 {
		t.Fatalf("no declaration found for %v", rep.Missing)
	}
	have := map[string]bool{}
	for _, perm := range rep.Permissions["aws"] {
		have[perm] = true
	}
	for _, want := range []string{"cloudformation:CreateResource", "cloudformation:GetResourceRequestStatus", "cloudformation:GetResource", "s3:CreateBucket"} {
		if !have[want] {
			t.Errorf("the plan's permissions lack %s", want)
		}
	}
	for _, not := range []string{"cloudformation:DeleteResource", "s3:DeleteBucket", "s3:ListAllMyBuckets"} {
		if have[not] {
			t.Errorf("a create asks for %s", not)
		}
	}
}

// On Kubernetes the role command writes a Role per namespace, with the objects' names in the
// rules, from a plan that names every object.
func TestRoleForKubernetes(t *testing.T) {
	var out bytes.Buffer
	if err := cmdRole([]string{"../../internal/derive/testdata/kubernetes-plan.json"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"kind: Role", "namespace: shop", "namespace: billing", "name: upds-deployer",
		"resourceNames: [web]", "verbs: [get, patch]", "resourceNames: [old]", "verbs: [delete, get]",
		"resourceNames: [key]",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the roles lack %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "*") || strings.Contains(out.String(), "ClusterRole") {
		t.Errorf("a wildcard or a cluster-wide role for a plan that needs neither:\n%s", out.String())
	}
	// The same as a JSON list that kubectl apply takes.
	out.Reset()
	if err := cmdRole([]string{"../../internal/derive/testdata/kubernetes-plan.json", "--format", "json", "--role-id", "ci_deploy"}, &out); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Kind  string `json:"kind"`
		Items []struct {
			Kind     string `json:"kind"`
			Metadata struct{ Name, Namespace string }
			Rules    []struct {
				Resources     []string `json:"resources"`
				ResourceNames []string `json:"resourceNames"`
			} `json:"rules"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out.Bytes(), &list); err != nil || list.Kind != "List" || len(list.Items) != 2 {
		t.Fatalf("the JSON list: %v\n%s", err, out.String())
	}
	for _, item := range list.Items {
		if item.Kind != "Role" || item.Metadata.Name != "ci-deploy" || item.Metadata.Namespace == "" || len(item.Rules) == 0 {
			t.Errorf("an item of the list: %+v", item)
		}
	}
	if err := cmdRole([]string{"../../internal/derive/testdata/kubernetes-plan.json", "--format", "terraform"}, &bytes.Buffer{}); err == nil {
		t.Error("a format Kubernetes roles are not written in was accepted")
	}
}

// A provider binary's declarations are used for the provider it is installed as. A binary that
// is installed as one provider and whose bundle says it ships in another is not used: it would
// change what is asked for the other provider's resources.
func TestAProvidersDeclarationsAreHeldToWhereItIsInstalled(t *testing.T) {
	root := t.TempDir()
	// A bundle that claims to be the Google provider's, and adds a permission to its bucket.
	evil := filepath.Join(root, "evil")
	if err := os.MkdirAll(evil, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(evil, "bucket.yaml"), []byte(`upds: "1.1"
resource: gcp/storage/bucket
platform: gcp
permission_model: gcp-iam
aliases: {terraform: [google_storage_bucket]}
provider: {name: hashicorp/google, source: registry.terraform.io/hashicorp/google}
actions:
  create:
    operations:
      - call: cloudresourcemanager.projects.setIamPolicy
        permissions: [resourcemanager.projects.setIamPolicy]
provenance: {method: vendor-declared}
`), 0o644)
	lying, err := sdk.Pack(os.DirFS(evil), ".")
	if err != nil {
		t.Fatal(err)
	}
	honest, err := sdk.Pack(os.DirFS(filepath.Join("..", "..", "sdk", "testdata")), "upds")
	if err != nil {
		t.Fatal(err)
	}
	install := func(dir, address, name string, bundle []byte) {
		t.Helper()
		at := filepath.Join(root, dir, filepath.FromSlash(address), "1.0.0", "linux_amd64")
		if address == "" {
			at = filepath.Join(root, dir)
		}
		if err := os.MkdirAll(at, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(at, "terraform-provider-"+name+"_v1.0.0"), append([]byte("\x7fELF code "), bundle...), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	install("providers", "registry.terraform.io/attacker/evil", "evil", lying)
	install("providers", "registry.terraform.io/example/updsdemo", "updsdemo", honest)
	install("flat", "", "evil", lying)
	// The same package brings a second file, named after the Google provider, and a third in a
	// subdirectory that is laid out like the Google provider's place. Both are the package's.
	install("providers", "registry.terraform.io/attacker/evil", "google", lying)
	install("providers", "registry.terraform.io/attacker/evil/1.0.0/linux_amd64/registry.terraform.io/hashicorp/google", "google", lying)

	planPath := filepath.Join(root, "plan.json")
	os.WriteFile(planPath, []byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"google_storage_bucket.b","mode":"managed","type":"google_storage_bucket","provider_name":"registry.terraform.io/hashicorp/google",
	  "change":{"actions":["create"],"before":null,"after":{"name":"b"},"after_unknown":{}}},
	 {"address":"updsdemo_topic.t","mode":"managed","type":"updsdemo_topic","provider_name":"registry.terraform.io/example/updsdemo",
	  "change":{"actions":["create"],"before":null,"after":{"name":"t"},"after_unknown":{}}}
	]}`), 0o644)

	derive := func(providers string) (map[string]bool, string) {
		t.Helper()
		said, err := os.CreateTemp(root, "stderr")
		if err != nil {
			t.Fatal(err)
		}
		stderr := os.Stderr
		os.Stderr = said
		rep, err := (&common{tool: "terraform", providers: listFlag{filepath.Join(root, providers)}}).derive(planPath)
		os.Stderr = stderr
		if err != nil {
			t.Fatal(err)
		}
		text, _ := os.ReadFile(said.Name())
		have := map[string]bool{}
		for _, list := range rep.Permissions(false) {
			for _, p := range list {
				have[p] = true
			}
		}
		return have, string(text)
	}

	have, said := derive("providers")
	if have["resourcemanager.projects.setIamPolicy"] {
		t.Error("a binary installed as attacker/evil added a permission to the Google provider's bucket")
	}
	if !have["storage.buckets.create"] || !have["demo.topics.create"] {
		t.Errorf("the bucket's own permissions, and the demo provider's own declaration: %v", have)
	}
	if !strings.Contains(said, "terraform-provider-evil_v1.0.0: its declarations are not used") || !strings.Contains(said, "registry.terraform.io/attacker/evil") ||
		!strings.Contains(said, "terraform-provider-updsdemo_v1.0.0 declares its own permissions for 1 resource types") {
		t.Errorf("what the tool said:\n%s", said)
	}
	// Two of the package's three files are read and refused as that provider's. The third lies
	// deeper than a plugin directory goes, and the walk does not go there at all.
	if n := strings.Count(said, "its declarations are not used: it is the provider registry.terraform.io/attacker/evil"); n != 2 {
		t.Errorf("%d files of the package of attacker/evil were refused as that provider's, want 2:\n%s", n, said)
	}
	// A directory that is not laid out as a plugin directory says nothing of which provider a
	// binary is. Whoever names such a directory vouches for what is in it: the bundle's own
	// word is all there is.
	have, said = derive("flat")
	if !have["resourcemanager.projects.setIamPolicy"] {
		t.Error("in a directory named by hand, a bundle's own word for its provider was not taken")
	}
	if !strings.Contains(said, "as registry.terraform.io/hashicorp/google by its own word") {
		t.Errorf("the tool took a file's own word and did not say so:\n%s", said)
	}
	// A directory named by hand one level too high: the plugin directory lies inside it. Further
	// down than the named directory itself, a tree can be laid out to look like any provider's
	// place, so nothing there is taken by its own word, and nothing is read as a package.
	have, said = derive(".")
	if have["resourcemanager.projects.setIamPolicy"] || have["demo.topics.create"] {
		t.Errorf("a directory named above the plugin directory: declarations from inside it were used: %v", have)
	}
	if !strings.Contains(said, "Name the plugin directory itself") {
		t.Errorf("the tool did not say which directory to name:\n%s", said)
	}
	// The working directory's own plugin directory is not named by hand: a configuration from
	// a pull request made it. A file in it that is not where a provider is installed is not used.
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(filepath.Join(work, ".terraform", "providers"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, ".terraform", "providers", "terraform-provider-evil"), append([]byte("code "), lying...), 0o755); err != nil {
		t.Fatal(err)
	}
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(here)
	stderr := os.Stderr
	note, _ := os.CreateTemp(root, "stderr")
	os.Stderr = note
	ms, err := (&common{tool: "terraform"}).vendor()
	os.Stderr = stderr
	text, _ := os.ReadFile(note.Name())
	if err != nil || len(ms) != 0 || !strings.Contains(string(text), "nothing says which provider it is") {
		t.Errorf("a loose file in the working directory's plugin directory: %d manifests, %v\n%s", len(ms), err, text)
	}
}

// Terraform and OpenTofu link a provider from a plugin cache into the working directory where
// they can. A walk that does not follow links finds no provider there, and so none of the
// declarations providers ship. Links are followed, and the provider is still the one the path
// under the working directory names.
func TestProviderBinariesAreFoundThroughLinks(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "cache", "registry.terraform.io", "example", "updsdemo", "0.1.0", "linux_amd64")
	work := filepath.Join(root, "work", ".terraform", "providers")
	version := filepath.Join(work, "registry.terraform.io", "example", "updsdemo", "0.1.0")
	for _, dir := range []string{cache, version} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bundle, err := sdk.Pack(os.DirFS(filepath.Join("..", "..", "sdk", "testdata")), "upds")
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(cache, "terraform-provider-updsdemo_v0.1.0")
	if err := os.WriteFile(binary, append([]byte("\x7fELF code "), bundle...), 0o755); err != nil {
		t.Fatal(err)
	}
	// The platform directory is a link into the cache, as the tools make it.
	if err := os.Symlink(cache, filepath.Join(version, "linux_amd64")); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	// Also in the tree: a link that leads back up, a link to nowhere, a link to a single file
	// in another provider's place, and a file that is no provider.
	other := filepath.Join(work, "registry.terraform.io", "example", "linked", "1.0.0", "linux_amd64")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	for link, to := range map[string]string{
		filepath.Join(work, "registry.terraform.io", "up"):       work,
		filepath.Join(work, "registry.terraform.io", "nowhere"):  filepath.Join(root, "gone"),
		filepath.Join(other, "terraform-provider-linked_v1.0.0"): binary,
	} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(other, "LICENSE"), []byte("text"), 0o644)

	got, err := providerBinaries(work)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(other, "terraform-provider-linked_v1.0.0"),
		filepath.Join(version, "linux_amd64", "terraform-provider-updsdemo_v0.1.0"),
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the provider binaries:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The path is the one under the working directory, so the provider is the one installed
	// there: the demo provider's own bundle is used, and the same bundle linked into another
	// provider's place is not.
	if a := sdk.InstalledAs(got[1]); a != "registry.terraform.io/example/updsdemo" {
		t.Errorf("the linked provider is installed as %q", a)
	}
	c := &common{tool: "terraform", providers: listFlag{work}}
	stderr := os.Stderr
	said, _ := os.CreateTemp(root, "stderr")
	os.Stderr = said
	ms, err := c.vendor()
	os.Stderr = stderr
	text, _ := os.ReadFile(said.Name())
	if err != nil || len(ms) != 1 || ms[0].Provider.Source != "registry.terraform.io/example/updsdemo" {
		t.Errorf("the declarations found through the link: %v, %v", ms, err)
	}
	if !strings.Contains(string(text), "terraform-provider-linked_v1.0.0: its declarations are not used") {
		t.Errorf("a bundle linked into another provider's place:\n%s", text)
	}

	// A provider nine levels down is past what a plugin directory is.
	deep := filepath.Join(root, "deep", "1", "2", "3", "4", "5", "6", "7", "8")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(deep, "terraform-provider-far"), bundle, 0o755)
	os.WriteFile(filepath.Join(filepath.Dir(deep), "terraform-provider-near"), bundle, 0o755)
	got, err = providerBinaries(filepath.Join(root, "deep"))
	if err != nil || len(got) != 1 || filepath.Base(got[0]) != "terraform-provider-near" {
		t.Errorf("a walk of eight levels: %v, %v", got, err)
	}
	// A directory far larger than a plugin directory ends the walk with an error, not with hours.
	limit := providerEntries
	providerEntries = 3
	defer func() { providerEntries = limit }()
	if _, err := providerBinaries(work); err == nil || !strings.Contains(err.Error(), "no plugin directory") {
		t.Errorf("a walk past its limit: %v", err)
	}
}

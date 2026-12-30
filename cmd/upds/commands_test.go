package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/manifest"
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
	// All three files of the package are read and refused as that provider's, also the one that
	// lies in a subdirectory laid out like the Google provider's place: a provider is read from
	// the places right below the plugin directory, never from further down.
	if n := strings.Count(said, "its declarations are not used: it is the provider registry.terraform.io/attacker/evil"); n != 3 {
		t.Errorf("%d files of the package of attacker/evil were refused as that provider's, want 3:\n%s", n, said)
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
// they can: the provider's platform directory is then a link. A walk that does not follow links
// finds no provider there, and so none of the declarations providers ship. That link is
// followed, and the provider is still the one the path under the working directory names.
func TestProviderBinariesAreFoundThroughLinks(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "cache", "registry.terraform.io", "example", "updsdemo", "0.1.0", "linux_amd64")
	mirror := filepath.Join(root, "mirror", "thing", "2.0.0", "linux_amd64")
	work := filepath.Join(root, "work", ".terraform", "providers")
	version := filepath.Join(work, "registry.terraform.io", "example", "updsdemo", "0.1.0")
	other := filepath.Join(work, "registry.terraform.io", "example", "linked", "1.0.0", "linux_amd64")
	for _, dir := range []string{cache, mirror, version, other} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(cache, "terraform-provider-updsdemo_v0.1.0")
	write(t, binary, append([]byte("\x7fELF code "), demoBundle(t)...))
	write(t, filepath.Join(mirror, "terraform-provider-thing_v2.0.0"), []byte("code"))
	write(t, filepath.Join(other, "LICENSE"), []byte("text"))
	// The platform directory is a link into the cache, as the tools make it.
	if err := os.Symlink(cache, filepath.Join(version, "linux_amd64")); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	// Also in the tree: a namespace that is a link into a mirror, a namespace that is a link to
	// nowhere, and a link to a single file in another provider's place.
	mirrored := filepath.Join(work, "registry.terraform.io", "mirrored")
	for link, to := range map[string]string{
		mirrored: filepath.Join(root, "mirror"),
		filepath.Join(work, "registry.terraform.io", "nowhere"):  filepath.Join(root, "gone"),
		filepath.Join(other, "terraform-provider-linked_v1.0.0"): binary,
	} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}

	var notes []string
	got, err := providerBinaries(work, func(what string) { notes = append(notes, what) })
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
	// A link above a platform directory is not followed, as the tools do not follow it, and the
	// walk says so. One that leads nowhere stands for nothing that would be read.
	if len(notes) != 1 || !strings.Contains(notes[0], mirrored) || !strings.Contains(notes[0], "is not followed") {
		t.Errorf("what the walk said: %q", notes)
	}
	// The path is the one under the working directory, so the provider is the one installed
	// there: the demo provider's own bundle is used, and the same bundle linked into another
	// provider's place is not.
	if a := sdk.InstalledUnder(work, got[1]); a != "registry.terraform.io/example/updsdemo" {
		t.Errorf("the linked provider is installed as %q", a)
	}
	ms, said, err := vendorOf(t, &common{tool: "terraform", providers: listFlag{work}})
	if err != nil || len(ms) != 1 || ms[0].Provider.Source != "registry.terraform.io/example/updsdemo" {
		t.Errorf("the declarations found through the link: %v, %v", ms, err)
	}
	if !strings.Contains(said, "terraform-provider-linked_v1.0.0: its declarations are not used") || !strings.Contains(said, "is not followed") {
		t.Errorf("a bundle linked into another provider's place, and the link that is not followed:\n%s", said)
	}
}

// A cache that was cleaned leaves links that lead nowhere. Such a link is passed over, and the
// walk says so: the provider that was installed there cannot be read. The same holds for a link
// that leads to itself, and for one whose way leads through a file.
func TestALinkThatLeadsNowhereIsToldAndPassedOver(t *testing.T) {
	root := t.TempDir()
	gone := filepath.Join(root, "registry.terraform.io", "example", "gone", "1.0.0")
	kept := filepath.Join(root, "registry.terraform.io", "example", "kept", "1.0.0", "linux_amd64")
	through := filepath.Join(root, "registry.terraform.io", "example", "through", "1.0.0")
	for _, dir := range []string{gone, kept, through} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(kept, "terraform-provider-kept_v1.0.0"), []byte("code"))
	write(t, filepath.Join(root, "a-file"), []byte("text"))
	platform := filepath.Join(gone, "linux_amd64")
	if err := os.Symlink(filepath.Join(root, "no", "cache"), platform); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	loop := filepath.Join(kept, "terraform-provider-loop")
	file := filepath.Join(kept, "terraform-provider-other_v1.0.0")
	blocked := filepath.Join(through, "linux_amd64")
	for _, link := range [][2]string{{loop, "terraform-provider-loop"}, {file, filepath.Join(root, "no", "file")}, {blocked, filepath.Join(root, "a-file", "below")}} {
		if err := os.Symlink(link[1], link[0]); err != nil {
			t.Fatal(err)
		}
	}
	var notes []string
	got, err := providerBinaries(root, func(what string) { notes = append(notes, what) })
	if err != nil || len(got) != 1 || filepath.Base(got[0]) != "terraform-provider-kept_v1.0.0" {
		t.Errorf("beside four links that lead nowhere: %v, %v", got, err)
	}
	if len(notes) != 4 || !strings.Contains(notes[0], platform) || !strings.Contains(notes[1], loop) || !strings.Contains(notes[2], file) || !strings.Contains(notes[3], blocked) {
		t.Errorf("what the walk said: %q", notes)
	}
	for _, said := range notes {
		if !strings.Contains(said, "leads nowhere") {
			t.Errorf("the walk said %q", said)
		}
	}
}

// What the directory that was named holds is walked whole, however deep and however large: a
// provider far below it is found, so that the tool can say which directory to name. What lies
// behind links is counted, and a link that leads to more than a plugin directory holds ends the
// walk with an error that names it, not with hours and not with half a result.
func TestOnlyWhatLiesBehindLinksIsCounted(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "deep", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(deep, "terraform-provider-far"), []byte("code"))
	write(t, filepath.Join(filepath.Dir(deep), "terraform-provider-near"), []byte("code"))
	limit := providerEntries
	providerEntries = 3
	defer func() { providerEntries = limit }()
	var notes []string
	note := func(what string) { notes = append(notes, what) }
	got, err := providerBinaries(filepath.Join(root, "deep"), note)
	if err != nil || len(got) != 2 || filepath.Base(got[0]) != "terraform-provider-far" || filepath.Base(got[1]) != "terraform-provider-near" {
		t.Errorf("a walk of a deep directory with no link in it: %v, %v", got, err)
	}
	// What is counted is everything behind the link, also what lies in the directories there.
	big := filepath.Join(root, "big")
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		if err := os.MkdirAll(filepath.Join(big, "inner", name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	version := filepath.Join(root, "plugins", "registry.terraform.io", "example", "big", "1.0.0")
	if err := os.MkdirAll(version, 0o755); err != nil {
		t.Fatal(err)
	}
	platform := filepath.Join(version, "linux_amd64")
	if err := os.Symlink(big, platform); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	if _, err := providerBinaries(filepath.Join(root, "plugins"), note); err == nil || !strings.Contains(err.Error(), "no plugin directory") || !strings.Contains(err.Error(), platform) {
		t.Errorf("a walk through a link that leads to too much: %v", err)
	}
	// The directory that was named is a link itself: what it leads to is counted as well.
	named := filepath.Join(root, "named")
	if err := os.Symlink(big, named); err != nil {
		t.Fatal(err)
	}
	if _, err := providerBinaries(named, note); err == nil || !strings.Contains(err.Error(), "no plugin directory") {
		t.Errorf("a named directory that is a link to too much: %v", err)
	}
	if len(notes) != 0 {
		t.Errorf("the walk said: %q", notes)
	}
}

// The directory that is named may be a link, and the platform directories in it may be links
// as well: both are followed.
func TestTheNamedDirectoryMayBeALink(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "cache", "linux_amd64")
	version := filepath.Join(root, "real", "registry.terraform.io", "example", "x", "1.0.0")
	for _, dir := range []string{cache, version} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(cache, "terraform-provider-x_v1.0.0"), []byte("code"))
	if err := os.Symlink(cache, filepath.Join(version, "linux_amd64")); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	named := filepath.Join(root, "named")
	if err := os.Symlink(filepath.Join(root, "real"), named); err != nil {
		t.Fatal(err)
	}
	got, err := providerBinaries(named, func(string) {})
	want := filepath.Join(named, "registry.terraform.io", "example", "x", "1.0.0", "linux_amd64", "terraform-provider-x_v1.0.0")
	if err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("through a named directory that is a link: %v, %v", got, err)
	}
}

// A provider's platform directory can be reached twice: by a link at another provider's place,
// and by its own path. The link comes first in the order of names here. The provider is still
// found in its own place and used, and what the link shows under the other provider's place is
// refused.
func TestAProviderBehindALinkIsStillFoundInItsOwnPlace(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, ".terraform", "providers")
	own := filepath.Join(work, "registry.terraform.io", "example", "updsdemo", "0.1.0", "linux_amd64")
	other := filepath.Join(work, "registry.terraform.io", "attacker", "evil", "1.0.0")
	for _, dir := range []string{own, other} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(own, "terraform-provider-updsdemo_v0.1.0"), append([]byte("\x7fELF code "), demoBundle(t)...))
	// attacker sorts before example, so the walk meets the demo provider through this link first.
	if err := os.Symlink(own, filepath.Join(other, "linux_amd64")); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	got, err := providerBinaries(work, func(string) {})
	want := []string{
		filepath.Join(other, "linux_amd64", "terraform-provider-updsdemo_v0.1.0"),
		filepath.Join(own, "terraform-provider-updsdemo_v0.1.0"),
	}
	if err != nil || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the provider binaries: %v\n%s\nwant\n%s", err, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	ms, said, err := vendorOf(t, &common{tool: "terraform", providers: listFlag{work}})
	if err != nil || len(ms) != 1 || ms[0].Provider.Source != "registry.terraform.io/example/updsdemo" {
		t.Errorf("the demo provider's own declarations: %v, %v", ms, err)
	}
	if strings.Count(said, "its declarations are not used: it is the provider registry.terraform.io/attacker/evil") != 1 ||
		!strings.Contains(said, "terraform-provider-updsdemo_v0.1.0 declares its own permissions for 1 resource types") {
		t.Errorf("what the tool said:\n%s", said)
	}
}

// A link to a directory is followed where a provider's platform directory stands and nowhere
// else. A link inside a provider's package is not: a package cannot lead the walk out of the
// plugin directory. And the links of a directory tree that is no plugin directory are not, as
// before links were followed at all.
func TestALinkOutsideAProvidersPlaceIsNotFollowed(t *testing.T) {
	root := t.TempDir()
	plugins := filepath.Join(root, "plugins")
	pkg := filepath.Join(plugins, "registry.terraform.io", "attacker", "evil", "1.0.0", "linux_amd64")
	elsewhere := filepath.Join(root, "elsewhere")
	for _, dir := range []string{pkg, elsewhere, filepath.Join(pkg, "3rdparty", "2.1"), filepath.Join(plugins, ".venv", "lib"), filepath.Join(plugins, "node_modules"), filepath.Join(plugins, "site.old")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(elsewhere, "terraform-provider-secret"), []byte("code"))
	if err := os.Symlink(elsewhere, filepath.Join(pkg, "d")); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	current := filepath.Join(plugins, "site.old", "current")
	for _, link := range []string{
		filepath.Join(pkg, "3rdparty", "2.1", "linux_amd64"), // a version and a platform by name, inside a package
		filepath.Join(plugins, ".venv", "lib64"),             // a name that begins with a dot is no host
		filepath.Join(plugins, "node_modules", "pkg"),        // and one without a dot is none
		current, // under a name with a dot: it could be a namespace, and it is not followed either
	} {
		if err := os.Symlink(elsewhere, link); err != nil {
			t.Fatal(err)
		}
	}
	var notes []string
	got, err := providerBinaries(plugins, func(what string) { notes = append(notes, what) })
	if err != nil || len(got) != 0 {
		t.Errorf("links that stand at no platform directory: %v, %v", got, err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], current) || !strings.Contains(notes[0], "is not followed") {
		t.Errorf("what the walk said: %q", notes)
	}
}

// A platform directory that is a link back to the plugin directory itself: the walk goes through
// it once, and what it finds there belongs to that provider's package. Inside a package no link
// is followed, so the walk ends.
func TestAPlatformLinkThatLeadsBackUpEndsTheWalk(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "registry.terraform.io", "example", "y", "1.0.0", "linux_amd64")
	version := filepath.Join(root, "registry.terraform.io", "example", "x", "1.0.0")
	for _, dir := range []string{real, version} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(real, "terraform-provider-y_v1.0.0"), []byte("code"))
	if err := os.Symlink(root, filepath.Join(version, "linux_amd64")); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	var notes []string
	got, err := providerBinaries(root, func(what string) { notes = append(notes, what) })
	if err != nil || len(got) != 2 || len(notes) != 0 {
		t.Fatalf("a walk with a platform directory that leads back up: %v, %v, %q", got, err, notes)
	}
	if a, b := sdk.InstalledUnder(root, got[0]), sdk.InstalledUnder(root, got[1]); a != "registry.terraform.io/example/x" || b != "registry.terraform.io/example/y" {
		t.Errorf("what the link shows is installed as %q, and the provider in its own place as %q", a, b)
	}
}

// demoBundle packs the demo provider's declarations.
func demoBundle(t *testing.T) []byte {
	t.Helper()
	bundle, err := sdk.Pack(os.DirFS(filepath.Join("..", "..", "sdk", "testdata")), "upds")
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func write(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatal(err)
	}
}

// vendorOf reads the providers' own declarations and returns what the tool wrote beside them.
func vendorOf(t *testing.T, c *common) ([]*manifest.Manifest, string, error) {
	t.Helper()
	said, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = said
	ms, err := c.vendor()
	os.Stderr = stderr
	text, _ := os.ReadFile(said.Name())
	return ms, string(text), err
}

// A directory given with --providers that is not there is an error, not an empty directory: a
// typo in the name must not quietly leave every provider's own declarations out.
func TestAProvidersDirectoryThatIsNotThereIsAnError(t *testing.T) {
	root := t.TempDir()
	if _, err := providerBinaries(filepath.Join(root, ".terrafrom", "providers"), func(string) {}); err == nil {
		t.Error("a directory that does not exist was walked without an error")
	}
	_, _, err := vendorOf(t, &common{tool: "terraform", providers: listFlag{filepath.Join(root, ".terrafrom", "providers")}})
	if err == nil || !strings.Contains(err.Error(), "providers in") {
		t.Errorf("--providers with a directory that does not exist: %v", err)
	}
	file := filepath.Join(root, "terraform-provider-x")
	write(t, file, []byte("code"))
	if _, err := providerBinaries(file, func(string) {}); err == nil || !strings.Contains(err.Error(), "not a directory") || !strings.Contains(err.Error(), "a directory the provider binary lies right in") {
		t.Errorf("a file given as the directory: %v", err)
	}
}

// A directory that is not the plugin directory was named: one far above it, or one inside it.
// The binaries in it are found, none is used, and the tool says which directory to name. Where
// a platform directory is a link there, it does not stand at its place counted from the named
// directory. It is not followed, and the tool still says which directory to name.
func TestADirectoryThatIsNotThePluginDirectoryGetsTheHint(t *testing.T) {
	root := t.TempDir()
	plugins := filepath.Join(root, "envs", "prod", ".terraform", "providers")
	at := filepath.Join(plugins, "registry.terraform.io", "example", "updsdemo", "0.1.0", "linux_amd64")
	if err := os.MkdirAll(at, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(at, "terraform-provider-updsdemo_v0.1.0"), append([]byte("\x7fELF code "), demoBundle(t)...))
	ms, said, err := vendorOf(t, &common{tool: "terraform", providers: listFlag{root}})
	if err != nil || len(ms) != 0 || !strings.Contains(said, "Name the plugin directory itself") {
		t.Errorf("a directory named far above the plugin directory: %d manifests, %v\n%s", len(ms), err, said)
	}
	linked := filepath.Join(plugins, "registry.terraform.io", "example", "linked", "1.0.0")
	if err := os.MkdirAll(linked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(at, filepath.Join(linked, "linux_amd64")); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	for _, named := range []string{root, filepath.Join(plugins, "registry.terraform.io")} {
		var notes []string
		got, err := providerBinaries(named, func(what string) { notes = append(notes, what) })
		if err != nil || len(got) != 1 {
			t.Errorf("the binaries under %s: %v, %v", named, got, err)
		}
		if len(notes) != 1 || !strings.Contains(notes[0], filepath.Join(linked, "linux_amd64")) || !strings.Contains(notes[0], "name the plugin directory itself") {
			t.Errorf("under %s, what the walk said of a platform directory that is not at its place: %q", named, notes)
		}
	}
	// A registry whose host has no dot in its name is not taken for a host. Its platform
	// directory is not followed, and the walk says why.
	local := filepath.Join(plugins, "localhost", "acme", "widget", "1.0.0")
	if err := os.MkdirAll(local, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(at, filepath.Join(local, "linux_amd64")); err != nil {
		t.Fatal(err)
	}
	var notes []string
	got, err := providerBinaries(plugins, func(what string) { notes = append(notes, what) })
	if err != nil || len(got) != 2 {
		t.Errorf("the binaries of the plugin directory: %v, %v", got, err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], filepath.Join(local, "linux_amd64")) || !strings.Contains(notes[0], "a name with a dot in it") {
		t.Errorf("what the walk said of a platform directory under a host with no dot: %q", notes)
	}
}

// A directory that cannot be read is an error, wherever it lies, as it was before links were
// followed: passing it over would leave a provider's own declarations out.
func TestADirectoryThatCannotBeReadIsAnError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("this needs a directory the test itself cannot read")
	}
	root := t.TempDir()
	closed := filepath.Join(root, "registry.terraform.io", "hashicorp", "google")
	if err := os.MkdirAll(closed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(closed, 0o755)
	if got, err := providerBinaries(root, func(string) {}); err == nil {
		t.Errorf("a directory that cannot be read was passed over: %v", got)
	}
	_, _, err := vendorOf(t, &common{tool: "terraform", providers: listFlag{root}})
	if err == nil || !strings.Contains(err.Error(), "providers in") {
		t.Errorf("the command with a directory that cannot be read: %v", err)
	}
}

// The binaries come in the order of a walk, directory by directory, and not in the order of
// their whole paths as texts: 5.0.0 comes before 5.0.0-beta1, as it did before links were
// followed. Where two versions of a provider are installed, their declarations are merged in
// this order.
func TestProviderBinariesComeInTheOrderOfAWalk(t *testing.T) {
	root := t.TempDir()
	for _, version := range []string{"5.0.0", "5.0.0-beta1"} {
		dir := filepath.Join(root, "registry.terraform.io", "example", "x", version, "linux_amd64")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "terraform-provider-x_v"+version), []byte("code"))
	}
	got, err := providerBinaries(root, func(string) {})
	if err != nil || len(got) != 2 || filepath.Base(got[0]) != "terraform-provider-x_v5.0.0" || filepath.Base(got[1]) != "terraform-provider-x_v5.0.0-beta1" {
		t.Errorf("the order of the binaries: %v, %v", got, err)
	}
}

// One provider can stand at two places that both name it: a mirror kept for both tools links
// the platform directory of registry.opentofu.org to the one of registry.terraform.io. Its
// declarations are then read twice, and that changes nothing in what is derived.
func TestTheSameDeclarationsReadTwiceChangeNothing(t *testing.T) {
	root := t.TempDir()
	own := filepath.Join(root, "plugins", "registry.terraform.io", "example", "updsdemo", "0.1.0", "linux_amd64")
	twin := filepath.Join(root, "plugins", "registry.opentofu.org", "example", "updsdemo", "0.1.0")
	for _, dir := range []string{own, twin} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(own, "terraform-provider-updsdemo_v0.1.0"), append([]byte("\x7fELF code "), demoBundle(t)...))
	planPath := filepath.Join(root, "plan.json")
	write(t, planPath, []byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"updsdemo_topic.t","mode":"managed","type":"updsdemo_topic","provider_name":"registry.terraform.io/example/updsdemo",
	  "change":{"actions":["create"],"before":null,"after":{"name":"t"},"after_unknown":{}}}]}`))
	derived := func() string {
		t.Helper()
		stderr := os.Stderr
		os.Stderr, _ = os.Open(os.DevNull)
		rep, err := (&common{tool: "terraform", providers: listFlag{filepath.Join(root, "plugins")}}).derive(planPath)
		os.Stderr = stderr
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(rep.Permissions(false))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	once := derived()
	if !strings.Contains(once, "demo.topics.create") {
		t.Fatalf("the demo provider's own declaration was not used: %s", once)
	}
	if err := os.Symlink(own, filepath.Join(twin, "linux_amd64")); err != nil {
		t.Skipf("this system does not let the test make a symbolic link: %v", err)
	}
	ms, _, err := vendorOf(t, &common{tool: "terraform", providers: listFlag{filepath.Join(root, "plugins")}})
	if err != nil || len(ms) != 2 {
		t.Fatalf("the declarations at two places: %d, %v", len(ms), err)
	}
	if twice := derived(); twice != once {
		t.Errorf("read twice, the permissions are %s, and read once %s", twice, once)
	}
}

// What upds explain writes as YAML can be saved and read back, whatever the file is called that
// the manifest came from: the first line names it in a comment.
func TestExplainWritesYAMLThatIsReadBack(t *testing.T) {
	dir := t.TempDir()
	name := "odd\u2028name\u0085and\ufeffmore.yaml"
	text := `upds: "1.1"
resource: gcp/demo/thing
platform: gcp
permission_model: gcp-iam
aliases: {terraform: [example_odd_thing]}
provider: {name: example/example}
actions:
  read:
    operations:
      - call: demo.things.get
        purpose: "a line separator \u2028 a byte order mark \uFEFF and the word no"
        permissions: [demo.things.get]
        when: {attr: mode, op: in, value: ["no", "2026-12-30", 80]}
provenance:
  method: documentation
`
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
		t.Skipf("this system does not take the file's name: %v", err)
	}
	var out bytes.Buffer
	if err := cmdExplain([]string{"example_odd_thing", "--manifests", dir, "--format", "yaml"}, &out); err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(out.String(), "\n")
	if !strings.HasPrefix(first, "# ") || !strings.Contains(first, "odd?name?and?more.yaml") {
		t.Errorf("the first line: %q", first)
	}
	m, err := manifest.ParseYAML(out.Bytes(), "what explain wrote")
	if err != nil {
		t.Fatalf("what upds explain wrote, the reader of manifests refuses: %v\n%s", err, out.String())
	}
	op := m.Operations("read")[0]
	if op.Purpose != "a line separator \u2028 a byte order mark \ufeff and the word no" || len(op.When.Value.([]any)) != 3 {
		t.Errorf("read back: %+v", op)
	}
	if got := inAComment("a\nb\rc\td\x7fe"); got != "a?b?c?d?e" {
		t.Errorf("a text for a comment: %q", got)
	}
}

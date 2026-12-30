package sdk

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func bundle(t *testing.T) []byte {
	t.Helper()
	b, err := Pack(os.DirFS("testdata"), "upds")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFindInBinary(t *testing.T) {
	b := bundle(t)
	// A provider binary: code, the magic as a string constant of the SDK, more code, the bundle.
	bin := append([]byte("\x7fELF...code..."), magic...)
	bin = append(bin, []byte("garbage that is not a bundle at all, long enough to look like a header")...)
	bin = append(bin, b...)
	bin = append(bin, []byte("...more code")...)
	ms := Find(bin)
	if len(ms) != 1 || ms[0].Resource != "other/demo/topic" {
		t.Fatalf("found %v", ms)
	}
	if Find([]byte("no bundle here")) != nil {
		t.Fatal("found a bundle in nothing")
	}
	corrupt := append([]byte{}, b...)
	corrupt[len(magic)+10] ^= 0xff
	if Find(corrupt) != nil {
		t.Fatal("corrupt bundle accepted")
	}
}

func TestPackRequiresProviderSource(t *testing.T) {
	dir := t.TempDir()
	raw, _ := os.ReadFile("testdata/upds/updsdemo_topic.yaml")
	os.WriteFile(dir+"/m.yaml", []byte(strings.Replace(string(raw), "  source: registry.terraform.io/example/updsdemo\n", "", 1)), 0o644)
	if _, err := Pack(os.DirFS(dir), "."); err == nil || !strings.Contains(err.Error(), "provider.source") {
		t.Fatalf("got %v", err)
	}
}

func TestNeeds(t *testing.T) {
	d := MustLoad(bundle(t))
	create, err := d.Needs("updsdemo_topic", "updsdemo_topic.events", Change{
		Actions: []string{"create"}, After: map[string]any{"name": "events", "labels": map[string]any{"team": "a"}},
		Configured: map[string]bool{"name": true, "labels": true}})
	if err != nil {
		t.Fatal(err)
	}
	if got := Permissions(create); !reflect.DeepEqual(got, []string{"demo.topics.create", "demo.topics.get", "demo.topics.update"}) {
		t.Fatalf("create needs %v", got)
	}
	// Changing only the publishers needs setIamPolicy, flagged as permission management.
	upd, _ := d.Needs("updsdemo_topic", "updsdemo_topic.events", Change{Actions: []string{"update"},
		Before: map[string]any{"name": "events", "publishers": []any{"a"}}, After: map[string]any{"name": "events", "publishers": []any{"a", "b"}},
		Configured: map[string]bool{"name": true, "publishers": true}})
	perms := Permissions(upd)
	if !reflect.DeepEqual(perms, []string{"demo.topics.get", "demo.topics.setIamPolicy"}) {
		t.Fatalf("update needs %v", perms)
	}
	risky := false
	for _, n := range upd {
		risky = risky || n.Permission == "demo.topics.setIamPolicy" && n.Risk == "permission-management"
	}
	if !risky {
		t.Fatalf("setIamPolicy not marked risky: %+v", upd)
	}
	if _, err := d.Needs("updsdemo_other", "x", Change{Actions: []string{"create"}}); err == nil {
		t.Fatal("undeclared type accepted")
	}
}

type fakeChecker struct {
	held  map[string]bool
	calls int
}

func (f *fakeChecker) Missing(_ context.Context, perms []string) ([]string, error) {
	f.calls++
	var out []string
	for _, p := range perms {
		if !f.held[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

func TestCheck(t *testing.T) {
	d := MustLoad(bundle(t))
	fc := &fakeChecker{held: map[string]bool{"demo.topics.get": true}}
	c := Cached(fc)
	ch := Change{Actions: []string{"create"}, After: map[string]any{"name": "events"}, Configured: map[string]bool{"name": true}}
	r, err := Check(context.Background(), d, c, ModeWarn, "updsdemo_topic", "updsdemo_topic.events", ch)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Fails() || !reflect.DeepEqual(r.Missing, []string{"demo.topics.create"}) {
		t.Fatalf("result %+v", r)
	}
	if !strings.Contains(r.Summary(), "lacks 1") || !strings.HasPrefix(r.Detail(), "✗ demo.topics.create") {
		t.Fatalf("summary %q detail %q", r.Summary(), r.Detail())
	}
	Check(context.Background(), d, c, ModeWarn, "updsdemo_topic", "updsdemo_topic.other", ch)
	if fc.calls != 1 {
		t.Fatalf("cache asked %d times", fc.calls)
	}
	if r, _ := Check(context.Background(), d, c, ModeReport, "updsdemo_topic", "x", ch); r.Checked || r.Fails() {
		t.Fatal("report mode checked the identity")
	}
	if r, _ := Check(context.Background(), d, c, ModeOff, "updsdemo_topic", "x", ch); r != nil {
		t.Fatal("off mode produced a result")
	}
}

func TestFindFileAcrossChunks(t *testing.T) {
	b := bundle(t)
	// Put the bundle across the 4 MiB chunk boundary.
	bin := make([]byte, 4<<20-7)
	bin = append(bin, b...)
	path := t.TempDir() + "/terraform-provider-updsdemo"
	os.WriteFile(path, bin, 0o755)
	ms, err := FindFile(path)
	if err != nil || len(ms) != 1 {
		t.Fatalf("%v %v", ms, err)
	}
	os.WriteFile(path, make([]byte, 100), 0o755)
	if ms, err := FindFile(path); ms != nil || err != nil {
		t.Fatalf("%v %v", ms, err)
	}
}

func TestReplaces(t *testing.T) {
	d := MustLoad(bundle(t))
	if !d.Replaces("updsdemo_topic", map[string]any{"name": "a"}, map[string]any{"name": "b"}, nil) {
		t.Fatal("rename is a replacement")
	}
	if d.Replaces("updsdemo_topic", map[string]any{"name": "a", "labels": map[string]any{}}, map[string]any{"name": "a", "labels": map[string]any{"x": "y"}}, nil) {
		t.Fatal("label change is not a replacement")
	}
	if !d.Replaces("updsdemo_topic", map[string]any{"name": "a"}, map[string]any{}, map[string]any{"name": true}) {
		t.Fatal("unknown new name counts as a replacement")
	}
}

// packLines writes a bundle around any lines, the way a writer in another language would.
func packLines(t *testing.T, lines string) []byte {
	t.Helper()
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write([]byte(lines))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	out := append([]byte{}, magic...)
	out = binary.BigEndian.AppendUint32(out, uint32(z.Len()))
	out = append(out, z.Bytes()...)
	sum := sha256.Sum256(z.Bytes())
	return append(out, sum[:]...)
}

// A declaration inside a provider speaks for that provider's resources, so a manifest in a
// bundle says which provider that is. A bundle from any writer is read as strictly as one of
// this SDK.
func TestABundledManifestNamesItsProvider(t *testing.T) {
	const line = `{"upds":"1.1","resource":"other/demo/topic","platform":"other","permission_model":"other","aliases":{"terraform":["updsdemo_topic"]},"provider":{"name":"example/updsdemo","source":"registry.terraform.io/example/updsdemo"},"actions":{"read":{"operations":[{"call":"demo.topics.get","permissions":["demo.topics.get"]}]}},"provenance":{"method":"vendor-declared"}}`
	if ms := Find(packLines(t, line+"\n")); len(ms) != 1 || ms[0].Provider.Source != "registry.terraform.io/example/updsdemo" {
		t.Fatalf("a bundle written by hand: %v", ms)
	}
	for name, bad := range map[string]string{
		"no provider.source":        strings.Replace(line, `,"source":"registry.terraform.io/example/updsdemo"`, "", 1),
		"no provider":               strings.Replace(line, `"provider":{"name":"example/updsdemo","source":"registry.terraform.io/example/updsdemo"},`, "", 1),
		"an invalid manifest":       strings.Replace(line, `"platform":"other"`, `"platform":"mars"`, 1),
		"a member in capitals":      strings.Replace(line, `"permissions":`, `"Permissions":`, 1),
		"a member twice":            strings.Replace(line, `"platform":"other"`, `"platform":"other","platform":"aws"`, 1),
		"one good line and one bad": line + "\n" + strings.Replace(line, `,"source":"registry.terraform.io/example/updsdemo"`, "", 1),
	} {
		if bad == line {
			t.Fatalf("%s: the line did not change", name)
		}
		if ms := Find(packLines(t, bad+"\n")); ms != nil {
			t.Errorf("%s: the bundle was read: %v", name, ms)
		}
	}
}

// What Pack writes, Load and Find read. A manifest with a call whose permissions are not known
// has no permissions member, and Go writes a list that was never set as null, which no reader
// takes: Pack wrote bundles its own reader refused.
func TestPackWritesWhatItsReaderTakes(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/widget.yaml", []byte(`upds: "1.1"
resource: other/demo/widget
platform: other
permission_model: other
aliases: {terraform: [demo_widget]}
provider: {name: example/demo, source: registry.terraform.io/example/demo}
actions:
  create: {operations: []}
  read:
    operations:
      - call: demo.widgets.get
        permission_source: none
provenance: {method: vendor-declared}
gaps: ["no permission known for demo.widgets.get"]
`), 0o644)
	os.WriteFile(dir+"/gadget.yaml", []byte(`upds: "1.1"
resource: other/demo/gadget
platform: other
permission_model: other
aliases: {terraform: [demo_gadget]}
provider: {name: example/demo, source: registry.terraform.io/example/demo}
actions: {}
provenance: {method: vendor-declared}
gaps: ["entry function not found: create"]
`), 0o644)
	b, err := Pack(os.DirFS(dir), ".")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(b); err != nil {
		t.Fatalf("the bundle Pack wrote is refused by Load: %v", err)
	}
	ms, err := FindIn(append([]byte("code "), b...))
	if err != nil || len(ms) != 2 {
		t.Fatalf("the bundle Pack wrote, found in a binary: %v, %v", ms, err)
	}
	for _, m := range ms {
		if m.Resource == "other/demo/widget" && (len(m.Operations("read")) != 1 || len(m.Operations("read")[0].Permissions) != 0) {
			t.Errorf("the call with no known permissions: %+v", m.Operations("read"))
		}
	}
}

// A bundle that is whole and is not used says why. No bundle at all says nothing.
func TestARefusedBundleSaysWhy(t *testing.T) {
	const line = `{"upds":"1.1","resource":"other/demo/topic","platform":"other","permission_model":"other","aliases":{"terraform":["updsdemo_topic"]},"provider":{"name":"example/updsdemo","source":"registry.terraform.io/example/updsdemo"},"actions":{"read":{"operations":[{"call":"demo.topics.get","permissions":["demo.topics.get"]}]}},"provenance":{"method":"vendor-declared"}}`
	other := strings.Replace(strings.Replace(line, "example/updsdemo\"}", "example/other\"}", 1), "other/demo/topic", "other/demo/queue", 1)
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		bytes []byte
		why   string // "" for a file with no bundle
	}{
		"a good bundle after a refused one": {append(packLines(t, strings.Replace(line, `"platform":"other"`, `"platform":"mars"`, 1)+"\n"), packLines(t, line+"\n")...), "found"},
		"an invalid manifest":               {packLines(t, strings.Replace(line, `"platform":"other"`, `"platform":"mars"`, 1)+"\n"), "platform"},
		"manifests of two providers":        {packLines(t, line+"\n"+other+"\n"), "more than one provider"},
		// What an earlier upds wrote for a call with no known permissions. The refusal says how
		// to mend it.
		"a null member":      {packLines(t, strings.Replace(line, `"permissions":["demo.topics.get"]`, `"permissions":null`, 1)+"\n"), "null where a value is expected. A bundle packed by an earlier upds can hold null for a call with no known permissions: pack it again"},
		"no manifest at all": {packLines(t, "\n"), "no manifest"},
		"no bundle":          {[]byte("only code, and the words UPDS-BUNDLE/1\nwith nothing behind them"), ""},
		"a changed digest": {func() []byte {
			b := packLines(t, line+"\n")
			b[len(b)-1] ^= 1
			return b
		}(), ""},
	} {
		ms, err := FindIn(tc.bytes)
		path := dir + "/" + strings.ReplaceAll(name, " ", "-")
		os.WriteFile(path, tc.bytes, 0o644)
		fromFile, fileErr := FindFile(path)
		switch tc.why {
		case "found":
			if err != nil || len(ms) != 1 || fileErr != nil || len(fromFile) != 1 {
				t.Errorf("%s: %v, %v / %v, %v", name, ms, err, fromFile, fileErr)
			}
		case "":
			if err != nil || ms != nil || fileErr != nil || fromFile != nil {
				t.Errorf("%s: %v, %v / %v, %v, want nothing and no error", name, ms, err, fromFile, fileErr)
			}
		default:
			var refused *Refused
			if ms != nil || !errors.As(err, &refused) || !strings.Contains(err.Error(), tc.why) {
				t.Errorf("%s: %v, %v, want a refusal that says %q", name, ms, err, tc.why)
			}
			if fromFile != nil || !errors.As(fileErr, &refused) || !strings.Contains(fileErr.Error(), tc.why) {
				t.Errorf("%s read as a file: %v, %v, want a refusal that says %q", name, fromFile, fileErr, tc.why)
			}
		}
	}
}

// Which provider a file belongs to is where the tool installed it. What its bundle says is the
// bundle's own word and is held against that.
func TestABundleIsHeldToWhereItIsInstalled(t *testing.T) {
	root := filepath.FromSlash("work/.terraform/providers")
	under := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }
	for rel, want := range map[string]string{
		"registry.terraform.io/hashicorp/google/6.12.0/darwin_arm64/terraform-provider-google_v6.12.0_x5": "registry.terraform.io/hashicorp/google",
		"registry.opentofu.org/example/demo/1.0.0/linux_amd64/terraform-provider-demo":                    "registry.opentofu.org/example/demo",
		"example.com/acme/thing/0.3.1-beta/windows_amd64/terraform-provider-thing_v0.3.1.exe":             "example.com/acme/thing",
		// Everything below a package's directory is that package's: a file under another
		// provider's name, a file in a subdirectory, a file that is no provider binary.
		"registry.terraform.io/attacker/evil/1.0.0/linux_amd64/terraform-provider-google_v1":  "registry.terraform.io/attacker/evil",
		"registry.terraform.io/attacker/evil/1.0.0/linux_amd64/sub/terraform-provider-google": "registry.terraform.io/attacker/evil",
		"registry.terraform.io/attacker/evil/1.0.0/linux_amd64/LICENSE":                       "registry.terraform.io/attacker/evil",
		// Also a subdirectory that is named like another provider's place.
		"registry.terraform.io/attacker/evil/1.0.0/linux_amd64/registry.terraform.io/hashicorp/google/6.0.0/linux_amd64/terraform-provider-google": "registry.terraform.io/attacker/evil",
		// Not inside a directory of that shape: nothing says which provider it is.
		"terraform-provider-updsdemo":     "",
		"bin/terraform-provider-updsdemo": "",
		"registry.terraform.io/hashicorp/google/latest/darwin_arm64/terraform-provider-google":              "", // no version
		"registry.terraform.io/hashicorp/google/6.12.0/darwinarm64/terraform-provider-google":               "", // no platform
		"localhost/hashicorp/google/6.12.0/darwin_arm64/terraform-provider-google":                          "", // no host name
		"hashicorp/google/6.12.0/darwin_arm64/terraform-provider-google":                                    "",
		"registry.terraform.io/hashicorp/google/6.12.0/darwin_arm64":                                        "", // the directory itself
		"../elsewhere/registry.terraform.io/hashicorp/google/6.12.0/darwin_arm64/terraform-provider-google": "", // not under the root
		"../hashicorp/google/6.12.0/darwin_arm64/terraform-provider-google":                                 "", // nor this: two dots are no host
	} {
		if got := InstalledUnder(root, under(rel)); got != want {
			t.Errorf("InstalledUnder(root, %q) = %q, want %q", rel, got, want)
		}
	}
	// With no root to count from, the first place in the path that has the shape is taken,
	// and only under one of the two public registries: any other directory with a dot in its
	// name could be a host or could be nothing of the kind.
	for path, want := range map[string]string{
		"/var/cache/plugins/registry.opentofu.org/example/demo/1.0.0/linux_amd64/terraform-provider-demo":                                                     "registry.opentofu.org/example/demo",
		"/var/cache/Registry.Terraform.io/hashicorp/google/6.0.0/linux_amd64/terraform-provider-google":                                                       "Registry.Terraform.io/hashicorp/google",
		"/var/cache/registry.terraform.io/attacker/evil/1.0.0/linux_amd64/registry.terraform.io/hashicorp/google/6.0.0/linux_amd64/terraform-provider-google": "registry.terraform.io/attacker/evil",
		"/srv/app.d/acme/google/5.0.0/linux_amd64/terraform-provider-google":                                                                                  "", // app.d is a directory, not a registry
		"/mirror/terraform.example.com/acme/thing/0.3.1/linux_amd64/terraform-provider-x":                                                                     "", // a private registry: its operator says so
		"/opt/providers/terraform-provider-google":                                                                                                            "",
		"bin/terraform-provider-updsdemo": "",
	} {
		if got := InstalledAs(path); got != want {
			t.Errorf("InstalledAs(%q) = %q, want %q", path, got, want)
		}
	}
	ms := Find(bundle(t)) // the demo provider's: registry.terraform.io/example/updsdemo
	if got := Provider(ms); got != "registry.terraform.io/example/updsdemo" {
		t.Fatalf("the demo bundle names %q", got)
	}
	for known, ok := range map[string]bool{
		"":                                       true, // nothing is known: the bundle's word is all there is
		"registry.terraform.io/example/updsdemo": true,
		"registry.opentofu.org/Example/UPDSdemo": true, // the same provider at the other public registry
		"registry.terraform.io/hashicorp/google": false,
		"example.com/example/updsdemo":           false,
	} {
		if err := SpeaksFor(ms, known); (err == nil) != ok {
			t.Errorf("a bundle of example/updsdemo, known as %q: %v", known, err)
		}
	}
}

// The place of a provider's package below a plugin directory, as far as the names go: a host
// with a dot, a namespace, a name, a version that begins with a digit, and a platform with one
// underscore. The walk for provider binaries follows a link only where all five fit.
func TestPlaceInPackage(t *testing.T) {
	for _, c := range []struct {
		names string
		want  bool
	}{
		{"", true},
		{"registry.terraform.io", true},
		{"registry.terraform.io/hashicorp/google", true},
		{"registry.terraform.io/hashicorp/google/5.0.0", true},
		{"registry.terraform.io/hashicorp/google/5.0.0/linux_amd64", true},
		{"node_modules", false},                                                // a host has a dot
		{"registry.terraform.io/hashicorp/google/latest", false},               // a version begins with a digit
		{"registry.terraform.io/hashicorp/google/5.0.0/linux", false},          // a platform is two words
		{"registry.terraform.io/hashicorp/google/5.0.0/linux_amd64_v2", false}, // and not three
		{"registry.terraform.io/hashicorp/google/5.0.0/linux_amd64/x", false},  // a package's place is five names
		{"registry.terraform.io//google", false},                               // no name is empty
	} {
		var names []string
		if c.names != "" {
			names = strings.Split(c.names, "/")
		}
		if got := PlaceInPackage(names); got != c.want {
			t.Errorf("PlaceInPackage(%q) = %v, want %v", c.names, got, c.want)
		}
	}
}

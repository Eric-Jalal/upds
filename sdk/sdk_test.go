package sdk

import (
	"context"
	"os"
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

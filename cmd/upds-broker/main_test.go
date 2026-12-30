package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/sdk"
)

// The values of repeat_within the report is asked for are times a target may set.
func TestRepeatWindows(t *testing.T) {
	got, err := repeatWindows("24h, 168h,720h, 24h,1440m")
	if err != nil || len(got) != 3 || got[0] != 24*time.Hour || got[1] != 168*time.Hour || got[2] != 720*time.Hour {
		t.Errorf("three times, each once: %v, %v", got, err)
	}
	for _, bad := range []string{"30m", "721h", "a week", "", "24h,,168h"} {
		if _, err := repeatWindows(bad); err == nil || !strings.Contains(err.Error(), "between 1h and") {
			t.Errorf("%q is taken: %v", bad, err)
		}
	}
}

// The command reads the requests a broker keeps in its store and prints what the repeat rule
// would have done. Here the store is a directory with three applies of one pipeline in it, a
// day apart, each approved by a person.
func TestRepeatsCommand(t *testing.T) {
	dir := t.TempDir()
	store, err := broker.OpenStore("dir:"+filepath.Join(dir, "store"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := broker.ParsePolicy([]byte(policyOfTest))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		at := now.Add(time.Duration(i-3) * 24 * time.Hour)
		r := &broker.Request{ID: "request-" + string(rune('a'+i)), Target: "prod", Platform: "gcp", Phase: broker.PhaseApply, Status: broker.StatusRevoked,
			Created: at, TTL: 1800, TargetDigest: p.Target("prod").Digest(), Permissions: []string{"pubsub.topics.create", "pubsub.topics.get"},
			Run:       map[string]string{"iss": "https://issuer.example", "sub": "repo:acme/infra:ref:refs/heads/main", "repository": "acme/infra", "ref": "refs/heads/main", "actor": "carol"},
			Approvals: []broker.Decision{{Approver: "bob", Method: "passkey", At: at.Add(time.Minute)}},
			Grant:     &grant.Record{ID: "g", Created: at.Add(time.Minute)}}
		raw, _ := json.Marshal(r)
		if _, err := store.Put(context.Background(), "requests/"+r.ID+".json", raw, ""); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(dir, "broker.yaml")
	os.WriteFile(config, []byte("public_url: https://broker.example\nstore: dir:"+filepath.Join(dir, "store")+"\nissuers:\n  - issuer: https://issuer.example\n"+policyOfTest), 0o600)

	var out bytes.Buffer
	if err := repeats([]string{"--config", config, "--target", "prod", "--within", "24h,168h"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"target prod, requests made in the last 30 days",
		"3 applies were granted, 3 of them with nothing risky and nothing destroyed",
		// A day: the second rests on the first, the third is more than a day after the first
		// approval was decided and asks a person. A week: both rest on the first.
		"repeat_within 24h: 1 granted without a person (33 %), 2 still asked for",
		"repeat_within 168h: 2 granted without a person (66 %), 1 still asked for",
		"The target's repeat_within is off today.",
		"Approvers are taken as they were",
		// These requests were written by hand, with no digest of the token's claims.
		"3 applies were stored before the broker kept a digest of the token's claims",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output does not say %q:\n%s", want, out.String())
		}
	}
	// As JSON, for whoever wants to draw it.
	out.Reset()
	if err := repeats([]string{"--config", config, "--target", "prod", "--within", "168h", "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var rep broker.RepeatReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Applies != 3 || len(rep.Windows) != 1 || rep.Windows[0].Repeats != 2 {
		t.Errorf("the report as JSON: %v\n%s", err, out.String())
	}
	// A target with no applies in the time says so and prints no lines of zeros.
	out.Reset()
	other := strings.Replace(policyOfTest, "  - name: prod\n", "  - name: quiet\n", 1)
	quiet := filepath.Join(dir, "quiet.yaml")
	os.WriteFile(quiet, []byte("public_url: https://broker.example\nstore: dir:"+filepath.Join(dir, "store")+"\nissuers:\n  - issuer: https://issuer.example\n"+other), 0o600)
	if err := repeats([]string{"--config", quiet, "--target", "quiet"}, &out); err != nil || !strings.Contains(out.String(), "nothing to count") || strings.Contains(out.String(), "repeat_within") {
		t.Errorf("a target with no applies: %v\n%s", err, out.String())
	}
	// Without a target, or with one that is not there, it says so.
	if err := repeats([]string{"--config", config}, &out); err == nil || !strings.Contains(err.Error(), "--target") {
		t.Errorf("no target named: %v", err)
	}
	if err := repeats([]string{"--config", config, "--target", "nowhere"}, &out); err == nil || !strings.Contains(err.Error(), "no target") {
		t.Errorf("a target that is not there: %v", err)
	}
}

const policyOfTest = `approvers:
  - name: bob
    login: bob-gh
targets:
  - name: prod
    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:apply@my-project.iam.gserviceaccount.com
    claims:
      repository: acme/infra
`

// The approval service is told where provider declarations are. Which provider a file belongs
// to is the operator's to say, or the path's where it is a plugin directory. The file's own
// word is taken only when there is nothing else, and the log says so.
func TestDeclaredHoldsABundleToItsProvider(t *testing.T) {
	root := t.TempDir()
	bundle, err := sdk.Pack(os.DirFS(filepath.Join("..", "..", "sdk", "testdata")), "upds") // registry.terraform.io/example/updsdemo
	if err != nil {
		t.Fatal(err)
	}
	flat := filepath.Join(root, "terraform-provider-updsdemo")
	laidOut := filepath.Join(root, "registry.terraform.io", "attacker", "evil", "1.0.0", "linux_amd64", "terraform-provider-evil")
	own := filepath.Join(root, "manifests")
	for _, dir := range []string{filepath.Dir(laidOut), own} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{flat, laidOut} {
		if err := os.WriteFile(file, append([]byte("code "), bundle...), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	noBundle := filepath.Join(root, "terraform-provider-plain")
	os.WriteFile(noBundle, []byte("only code"), 0o755)

	for name, tc := range map[string]struct {
		d              broker.Declaration
		refused, warns string
		shipped, dirs  int
	}{
		"a file with its provider":             {broker.Declaration{Path: flat, Provider: "registry.terraform.io/example/updsdemo"}, "", "", 1, 0},
		"the provider at the other registry":   {broker.Declaration{Path: flat, Provider: "registry.opentofu.org/example/updsdemo"}, "", "", 1, 0},
		"a file that says it is another's":     {broker.Declaration{Path: flat, Provider: "registry.terraform.io/hashicorp/google"}, "its manifests say they ship in registry.terraform.io/example/updsdemo", "", 0, 0},
		"a file with nothing said":             {broker.Declaration{Path: flat}, "", "declarations.unpinned", 1, 0},
		"a plugin directory that says another": {broker.Declaration{Path: laidOut}, "it is the provider registry.terraform.io/attacker/evil", "", 0, 0},
		"a directory of manifests":             {broker.Declaration{Path: own}, "", "", 0, 1},
		"a directory with a provider":          {broker.Declaration{Path: own, Provider: "registry.terraform.io/example/updsdemo"}, "belong to no provider", "", 0, 0},
		"a file with no bundle":                {broker.Declaration{Path: noBundle}, "carries no UPDS bundle", "", 0, 0},
		"a file that is not there":             {broker.Declaration{Path: filepath.Join(root, "missing")}, "no such file", "", 0, 0},
	} {
		var log bytes.Buffer
		opts, err := declared([]broker.Declaration{tc.d}, slog.New(slog.NewTextHandler(&log, nil)))
		switch {
		case tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)):
			t.Errorf("%s: %v, want an error that says %q", name, err, tc.refused)
		case tc.refused == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		}
		if len(opts.Vendor) != tc.shipped || len(opts.UserDirs) != tc.dirs {
			t.Errorf("%s: %d shipped manifests and %d directories, want %d and %d", name, len(opts.Vendor), len(opts.UserDirs), tc.shipped, tc.dirs)
		}
		if (tc.warns != "") != strings.Contains(log.String(), "declarations.unpinned") {
			t.Errorf("%s: the log:\n%s", name, log.String())
		}
	}
}

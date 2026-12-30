// Package conformance_test holds the reference implementation to the conformance vectors of the
// specification. The vectors are plain files: an implementation in any language can be held to
// the same ones.
package conformance_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/ceiling"
	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/grantor"
	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/order"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/sdk"
	"github.com/Eric-Jalal/upds/spec/conformance/internal/vectors"
)

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func moment(t *testing.T, text string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func keys(t *testing.T, texts []string) []ed25519.PublicKey {
	t.Helper()
	var out []ed25519.PublicKey
	for _, text := range texts {
		k, err := order.ParsePublic(text)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

// rulesOfVectors reads the rules the vectors name out of the vectors' own files: every "rule"
// and every "rules" of every JSON file under this directory.
func rulesOfVectors(t *testing.T) map[string]bool {
	t.Helper()
	rules := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for name, member := range x {
				switch text := member.(type) {
				case string:
					if name == "rule" {
						for _, r := range strings.Split(text, ",") {
							rules[strings.TrimSpace(r)] = true
						}
					}
				case []any:
					if name == "rules" {
						for _, r := range text {
							rules[fmt.Sprint(r)] = true
						}
					}
				}
				walk(member)
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		}
	}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") || strings.HasSuffix(path, "plan.json") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc any
		if json.Unmarshal(raw, &doc) == nil { // a manifest case that is not JSON on purpose names no rule in itself
			walk(doc)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// ---- document 1: manifests ----

// readManifest is the reference's verdict on a manifest file.
func readManifest(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m *manifest.Manifest
	if strings.HasSuffix(path, ".json") {
		ms, err := manifest.ParseJSONL(bytes.NewReader(raw), path)
		if err != nil {
			return err
		}
		if len(ms) != 1 {
			return fmt.Errorf("%d manifests in one file", len(ms))
		}
		m = ms[0]
	} else if m, err = manifest.ParseYAML(raw, path); err != nil {
		return err
	}
	if errs := manifest.Validate(m); len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func TestManifests(t *testing.T) {
	var file struct {
		About string `json:"about"`
		Cases []struct {
			File   string `json:"file"`
			Valid  bool   `json:"valid"`
			Rule   string `json:"rule"`
			Why    string `json:"why"`
			Schema *bool  `json:"schema"`
		} `json:"cases"`
	}
	readJSON(t, "manifest/cases.json", &file)
	raw, err := os.ReadFile("../../schema/upds-1.1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	sch, err := loadSchema(raw)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	valid, invalid := 0, 0
	for _, c := range file.Cases {
		listed[c.File] = true
		path := filepath.Join("manifest", filepath.FromSlash(c.File))
		err := readManifest(path)
		switch {
		case c.Valid && err != nil:
			t.Errorf("%s is valid, and the reference refuses it: %v", c.File, err)
		case !c.Valid && err == nil:
			t.Errorf("%s is not valid (%s: %s), and the reference takes it", c.File, c.Rule, c.Why)
		}
		if c.Valid {
			valid++
		} else {
			invalid++
			if c.Rule == "" || c.Why == "" {
				t.Errorf("%s: a manifest to refuse names the rule and says why", c.File)
			}
		}
		if c.Schema != nil && !*c.Schema {
			continue // about the text, not about the value: the schema cannot say it
		}
		// A schema judges a value. Which value a text in YAML is, is what document 1 says, and
		// not what a YAML library makes of it: to the library, a date without quotes is a time.
		text, _ := os.ReadFile(path)
		var value any
		if strings.HasSuffix(path, ".json") {
			err = json.Unmarshal(text, &value)
		} else {
			value, err = manifest.YAMLData(text)
		}
		if err != nil {
			// The schema was not asked. A case whose text cannot be read as a value says so
			// itself, with "schema": false, and does not pass as one the schema refuses.
			t.Errorf("%s cannot be read as a value (%v), so the schema cannot judge it: mark it \"schema\": false", c.File, err)
			continue
		}
		problems := sch.problems(value)
		for _, p := range problems {
			if strings.Contains(p, "this evaluator does not know") {
				t.Fatalf("the schema uses something the test's evaluator does not check: %s", p)
			}
		}
		switch {
		case c.Valid && len(problems) > 0:
			t.Errorf("%s is valid, and the schema refuses it: %v", c.File, problems)
		case !c.Valid && len(problems) == 0:
			t.Errorf("%s is not valid (%s), and the schema takes it", c.File, c.Why)
		}
	}
	for _, dir := range []string{"valid", "invalid"} {
		entries, err := os.ReadDir(filepath.Join("manifest", dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !listed[dir+"/"+e.Name()] {
				t.Errorf("manifest/%s/%s is in no case", dir, e.Name())
			}
		}
	}
	if valid < 8 || invalid < 40 {
		t.Errorf("%d manifests to take and %d to refuse: some are gone", valid, invalid)
	}
}

// Document 1 prints the patterns by which a word without quotes is a number or is refused. They
// are the reference's own, so that the text and the code cannot drift apart.
func TestThePatternsOfDocument1AreTheReferences(t *testing.T) {
	raw, err := os.ReadFile("../1-permission-manifest.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(raw), "As patterns, of which the first says what a number is")
	block, _, closed := strings.Cut(after, "\n```\n\n")
	_, block, opened := strings.Cut(block, "```\n")
	if !found || !closed || !opened {
		t.Fatal("document 1 has no block of patterns")
	}
	printed := map[string]string{}
	for _, line := range strings.Split(block, "\n") {
		name, pattern, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("a line of the patterns is no name and pattern: %q", line)
		}
		printed[name] = strings.TrimSpace(pattern)
	}
	want := manifest.Patterns()
	if len(printed) != len(want) {
		t.Errorf("document 1 prints %d patterns, the reference has %d", len(printed), len(want))
	}
	for name, pattern := range want {
		if printed[name] != pattern {
			t.Errorf("the pattern %q:\n document 1: %s\n reference:  %s", name, printed[name], pattern)
		}
	}
}

// ---- document 2: derivation ----

func layer(t *testing.T, dir string) []*manifest.Manifest {
	t.Helper()
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	ms, err := manifest.LoadDir(os.DirFS(dir), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if errs := manifest.Validate(m); len(errs) > 0 {
			t.Fatalf("%s/%s: %v", dir, m.Origin, errs)
		}
	}
	return ms
}

func unique(items []string) []string {
	sort.Strings(items)
	out := []string{}
	for i, s := range items {
		if i == 0 || s != items[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func TestDerive(t *testing.T) {
	cases, err := os.ReadDir("derive")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 10 {
		t.Fatalf("%d derivation cases: some are gone", len(cases))
	}
	for _, c := range cases {
		dir := filepath.Join("derive", c.Name())
		var want struct {
			About           string              `json:"about"`
			Rules           []string            `json:"rules"`
			Permissions     map[string][]string `json:"permissions"`
			Undecided       map[string][]string `json:"undecided"`
			WithoutManifest []string            `json:"without_manifest"`
			WithGaps        []string            `json:"with_gaps"`
			Destroyed       []string            `json:"destroyed"`
			// Only in some cases.
			Reasons             map[string]map[string][]reason `json:"reasons"`
			Sensitive           map[string][]string            `json:"sensitive"`
			DataWithoutManifest []string                       `json:"data_sources_without_manifest"`
		}
		readJSON(t, filepath.Join(dir, "expect.json"), &want)
		layers := registry.Layers{
			Generated: layer(t, filepath.Join(dir, "manifests", "generated")),
			Curated:   layer(t, filepath.Join(dir, "manifests", "curated")),
			Shipped:   layer(t, filepath.Join(dir, "manifests", "shipped")),
			Operator:  layer(t, filepath.Join(dir, "manifests", "operator")),
		}
		for _, m := range layers.Shipped {
			if m.Provider.Source == "" {
				t.Fatalf("%s: a shipped manifest names its provider's address", m.Origin)
			}
		}
		var rep *derive.Report
		if _, err := os.Stat(filepath.Join(dir, "types.json")); err == nil {
			// Before a plan exists: the types of the configuration.
			var types struct {
				Resources   []string `json:"resource_types"`
				DataSources []string `json:"data_source_types"`
			}
			readJSON(t, filepath.Join(dir, "types.json"), &types)
			rep = derive.Reads("terraform", types.Resources, types.DataSources, registry.FromLayers(layers))
			for _, rec := range rep.Records {
				if rec.Action != "read" {
					t.Errorf("%s: a request before the plan holds %s %s", c.Name(), rec.Action, rec.Call)
				}
			}
		} else {
			f, err := os.Open(filepath.Join(dir, "plan.json"))
			if err != nil {
				t.Fatal(err)
			}
			p, err := plan.Parse(f, "terraform", true)
			f.Close()
			if err != nil {
				t.Fatalf("%s: %v", dir, err)
			}
			rep = derive.Derive(p, registry.FromLayers(layers))
		}

		got := map[string][]string(rep.Permissions(false))
		if !reflect.DeepEqual(got, want.Permissions) {
			t.Errorf("%s: permissions\n got  %v\n want %v\n(%s)", c.Name(), got, want.Permissions, diff(got, want.Permissions))
		}
		certain := rep.Permissions(true)
		undecided := map[string][]string{}
		for platform, all := range got {
			sure := map[string]bool{}
			for _, p := range certain[platform] {
				sure[p] = true
			}
			for _, p := range all {
				if !sure[p] {
					undecided[platform] = append(undecided[platform], p)
				}
			}
		}
		if !reflect.DeepEqual(undecided, want.Undecided) {
			t.Errorf("%s: undecided\n got  %v\n want %v\n(%s)", c.Name(), undecided, want.Undecided, diff(undecided, want.Undecided))
		}
		var missing, gaps, destroyed []string
		for _, m := range rep.Missing {
			missing = append(missing, m.Type)
		}
		for _, g := range rep.Gaps {
			gaps = append(gaps, g.Type)
		}
		for _, ch := range rep.Changes {
			for _, a := range ch.Actions {
				if a == "delete" {
					destroyed = append(destroyed, ch.Address)
				}
			}
		}
		if got := unique(missing); !reflect.DeepEqual(got, want.WithoutManifest) {
			t.Errorf("%s: types without a manifest: got %v, want %v", c.Name(), got, want.WithoutManifest)
		}
		if got := unique(gaps); !reflect.DeepEqual(got, want.WithGaps) {
			t.Errorf("%s: types whose manifest has gaps: got %v, want %v", c.Name(), got, want.WithGaps)
		}
		if got := unique(destroyed); !reflect.DeepEqual(got, want.Destroyed) {
			t.Errorf("%s: destroyed: got %v, want %v", c.Name(), got, want.Destroyed)
		}
		if got := unique(append([]string{}, rep.UndeclaredData...)); !reflect.DeepEqual(got, unique(append([]string{}, want.DataWithoutManifest...))) {
			t.Errorf("%s: data sources without a manifest: got %v, want %v", c.Name(), got, want.DataWithoutManifest)
		}
		if want.Reasons != nil {
			reasons := map[string]map[string][]reason{}
			for _, rec := range rep.Records {
				for _, p := range rec.Permissions {
					if reasons[rec.Platform] == nil {
						reasons[rec.Platform] = map[string][]reason{}
					}
					reasons[rec.Platform][p] = append(reasons[rec.Platform][p], reason{rec.Address, rec.Action, rec.Call, rec.Purpose})
				}
			}
			for _, byPermission := range []map[string]map[string][]reason{reasons, want.Reasons} {
				for _, list := range byPermission {
					for _, rs := range list {
						sort.Slice(rs, func(i, j int) bool { return fmt.Sprint(rs[i]) < fmt.Sprint(rs[j]) })
					}
				}
			}
			if !reflect.DeepEqual(reasons, want.Reasons) {
				t.Errorf("%s: the reasons\n got  %v\n want %v", c.Name(), reasons, want.Reasons)
			}
		}
		marked := map[string]map[string]bool{}
		for _, u := range rep.Usages() {
			if u.Risk != "" {
				if marked[u.Platform] == nil {
					marked[u.Platform] = map[string]bool{}
				}
				marked[u.Platform][u.Permission] = true
			}
		}
		for platform, list := range want.Sensitive {
			for _, p := range list {
				if !marked[platform][p] {
					t.Errorf("%s: %s is not marked as sensitive, and its manifest lists it", c.Name(), p)
				}
			}
		}
	}
}

// reason is why a request holds a permission.
type reason struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Call     string `json:"call"`
	Purpose  string `json:"purpose,omitempty"`
}

// diff says what one set of permissions has that the other lacks.
func diff(got, want map[string][]string) string {
	var out []string
	for _, pair := range []struct {
		name string
		a, b map[string][]string
	}{{"too many", got, want}, {"missing", want, got}} {
		for platform, list := range pair.a {
			has := map[string]bool{}
			for _, p := range pair.b[platform] {
				has[p] = true
			}
			for _, p := range list {
				if !has[p] {
					out = append(out, pair.name+": "+p)
				}
			}
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// ---- document 2: the request's digest ----

type request struct {
	ID          string   `json:"id"`
	Target      string   `json:"target"`
	Phase       string   `json:"phase"`
	Platform    string   `json:"platform"`
	Grantee     string   `json:"grantee"`
	PlanSHA256  string   `json:"plan_sha256"`
	TTL         int64    `json:"ttl_seconds"`
	StandsFor   int64    `json:"stands_for_seconds"`
	Permissions []string `json:"permissions"`
}

func (r request) reference() *broker.Request {
	return &broker.Request{ID: r.ID, Target: r.Target, Phase: r.Phase, Platform: r.Platform, Grantee: r.Grantee,
		PlanSHA256: r.PlanSHA256, TTL: r.TTL, StandsFor: r.StandsFor, Permissions: r.Permissions}
}

func TestRequestDigests(t *testing.T) {
	var file struct {
		About    string `json:"about"`
		Requests []struct {
			Name    string  `json:"name"`
			Rule    string  `json:"rule"`
			Request request `json:"request"`
			Text    string  `json:"text"`
			Digest  string  `json:"digest"`
		} `json:"requests"`
		Invalid []struct {
			Name    string  `json:"name"`
			Rule    string  `json:"rule"`
			Why     string  `json:"why"`
			Request request `json:"request"`
		} `json:"invalid"`
	}
	readJSON(t, "request/cases.json", &file)
	if len(file.Requests) < 6 || len(file.Invalid) < 4 {
		t.Fatalf("%d requests and %d without a digest: some are gone", len(file.Requests), len(file.Invalid))
	}
	seen := map[string]string{}
	for _, c := range file.Requests {
		r := c.Request.reference()
		if got := broker.ApprovalText(r); got != c.Text {
			t.Errorf("%s: the text\n got  %q\n want %q", c.Name, got, c.Text)
		}
		sum := sha256.Sum256([]byte(c.Text))
		if hex.EncodeToString(sum[:]) != c.Digest {
			t.Errorf("%s: the vector's digest is not the SHA-256 of its text", c.Name)
		}
		got, err := broker.ApprovalDigest(r)
		if err != nil || got != c.Digest {
			t.Errorf("%s: the digest: got %s (%v), want %s", c.Name, got, err, c.Digest)
		}
		if other, twice := seen[c.Digest]; twice {
			t.Errorf("%s and %s have one digest", c.Name, other)
		}
		seen[c.Digest] = c.Name
	}
	for _, c := range file.Invalid {
		if got, err := broker.ApprovalDigest(c.Request.reference()); err == nil {
			t.Errorf("%s has no digest (%s), and the reference gives it %s", c.Name, c.Why, got)
		}
	}
}

// ---- document 1: bundles ----

func TestBundles(t *testing.T) {
	var file struct {
		About string `json:"about"`
		Cases []struct {
			File      string   `json:"file"`
			Rule      string   `json:"rule"`
			Why       string   `json:"why"`
			Manifests []string `json:"manifests"`
			Refused   bool     `json:"refused"`
		} `json:"cases"`
	}
	readJSON(t, "bundle/cases.json", &file)
	if len(file.Cases) < 8 {
		t.Fatalf("%d bundle cases: some are gone", len(file.Cases))
	}
	for _, c := range file.Cases {
		raw, err := os.ReadFile(filepath.Join("bundle", c.File))
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		found, err := sdk.FindIn(raw)
		for _, m := range found {
			got = append(got, m.Resource)
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, c.Manifests) {
			t.Errorf("%s (%s): found %v, want %v", c.File, c.Why, got, c.Manifests)
		}
		// A whole bundle that is not used is said to be refused. No bundle is no error.
		var refused *sdk.Refused
		if errors.As(err, &refused) != c.Refused || (err != nil && !c.Refused) {
			t.Errorf("%s (%s): refused is %v, the reference says: %v", c.File, c.Why, c.Refused, err)
		}
		// The reader of files finds what the reader of bytes finds.
		fromFile, err := sdk.FindFile(filepath.Join("bundle", c.File))
		if len(fromFile) != len(c.Manifests) || errors.As(err, &refused) != c.Refused || (err != nil && !c.Refused) {
			t.Errorf("%s read as a file: %d manifests (%v), want %d", c.File, len(fromFile), err, len(c.Manifests))
		}
	}
}

// ---- document 3: orders ----

type envelopeCase struct {
	Name     string          `json:"name"`
	Rule     string          `json:"rule"`
	Why      string          `json:"why"`
	Now      string          `json:"now"`
	Accept   bool            `json:"accept"`
	Many     bool            `json:"many"`
	NotText  bool            `json:"not_text"`
	Payload  string          `json:"payload_text"`
	Envelope json.RawMessage `json:"envelope"`
}

type grantorOfVectors struct {
	Target   string   `json:"target"`
	Platform string   `json:"platform"`
	Issuer   string   `json:"issuer"`
	Grantee  string   `json:"grantee"`
	Trusted  []string `json:"trusted"`
}

func orderCases(t *testing.T) (grantorOfVectors, []envelopeCase) {
	t.Helper()
	var file struct {
		About   string           `json:"about"`
		Grantor grantorOfVectors `json:"grantor"`
		Cases   []envelopeCase   `json:"cases"`
	}
	readJSON(t, "order/cases.json", &file)
	if len(file.Cases) < 70 {
		t.Fatalf("%d order cases: some are gone", len(file.Cases))
	}
	return file.Grantor, file.Cases
}

// payloadOf decodes an envelope's payload without believing anything about it.
func payloadOf(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var e struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	s := strings.TrimRight(e.Payload, "=")
	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// What the checks on an order alone say: O-6 to O-10.
func TestOrders(t *testing.T) {
	g, cases := orderCases(t)
	trusted := keys(t, g.Trusted)
	accepted, refused := 0, 0
	for _, c := range cases {
		if !c.Many && !c.NotText && payloadOf(t, c.Envelope) != c.Payload {
			t.Errorf("%s: payload_text is not the envelope's payload", c.Name)
		}
		e, err := order.ParseEnvelope(c.Envelope)
		var o *order.Order
		if err == nil {
			o, err = order.Open(e, g.Target, g.Platform, moment(t, c.Now), trusted...)
		}
		if err == nil && o.Issuer != g.Issuer {
			err = fmt.Errorf("issued by %s", o.Issuer)
		}
		switch {
		case c.Accept && err != nil:
			t.Errorf("%s (%s): a grantor may carry it out, and the reference refuses it: %v", c.Name, c.Rule, err)
		case !c.Accept && err == nil:
			t.Errorf("%s (%s: %s): the reference takes it", c.Name, c.Rule, c.Why)
		}
		if c.Accept {
			accepted++
		} else {
			refused++
		}
	}
	if accepted < 15 || refused < 50 {
		t.Errorf("%d orders to carry out and %d to refuse: some are gone", accepted, refused)
	}
}

// standIn is a platform that holds what it is told to, for as long as it is told to.
type standIn struct {
	now    func() time.Time
	grants map[string]*grant.Record
}

func (p *standIn) Intend(c *grantor.Config, o *order.Order, id string) *grant.Record {
	return &grant.Record{ID: id, Platform: o.Platform, Role: c.AWS.Role, Permissions: append([]string{}, o.Permissions...), Expires: o.Expires, Grantor: c.Target}
}

func (p *standIn) Write(_ context.Context, c *grantor.Config, o *order.Order, id, _ string) (*grant.Record, string, error) {
	rec := p.Intend(c, o, id)
	rec.Created = p.now()
	p.grants[id] = rec
	return rec, "the stand-in platform", nil
}

func (p *standIn) Remove(_ context.Context, rec *grant.Record) error {
	delete(p.grants, rec.ID)
	return nil
}

func (p *standIn) EndsByItself() bool { return true }

// holds is what the deploy identity holds now.
func (p *standIn) holds() []string {
	var out []string
	for _, rec := range p.grants {
		if rec.Expires.After(p.now()) {
			out = append(out, rec.Permissions...)
		}
	}
	return unique(out)
}

// bench is a grantor of the reference, the stand-in platform it writes to, and an approval
// service that hands it the envelopes of a round and keeps its receipts.
type bench struct {
	t        *testing.T
	clock    time.Time
	waiting  []json.RawMessage
	receipts []*order.Receipt
	platform *standIn
	g        *grantor.Grantor
	issuer   string
	own      ed25519.PublicKey
}

func (b *bench) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	rec := httptest.NewRecorder()
	e, err := order.ParseEnvelope(body)
	switch {
	case err != nil:
		rec.WriteHeader(400)
	case req.URL.Path == "/api/v1/grantor/orders":
		// The grantor's own poll is held to document 3 too.
		if _, err := order.OpenPoll(e, b.issuer, b.clock, func(string) []ed25519.PublicKey { return []ed25519.PublicKey{b.own} }); err != nil {
			b.t.Errorf("the grantor's poll: %v", err)
			rec.WriteHeader(403)
			break
		}
		_ = json.NewEncoder(rec).Encode(map[string]any{"orders": b.waiting})
	case req.URL.Path == "/api/v1/grantor/receipts":
		if _, err := e.Open(order.ReceiptType, b.own); err != nil {
			b.t.Errorf("the grantor's receipt: %v", err)
			rec.WriteHeader(403)
			break
		}
		r, err := order.PeekReceipt(e)
		if err != nil {
			b.t.Errorf("the grantor's receipt: %v", err)
			rec.WriteHeader(400)
			break
		}
		b.receipts = append(b.receipts, r)
		rec.WriteHeader(204)
	default:
		rec.WriteHeader(404)
	}
	return rec.Result(), nil
}

func newBench(t *testing.T, g grantorOfVectors, allow []string) *bench {
	t.Helper()
	var keyFile struct {
		About string `json:"about"`
		Keys  []struct {
			Name   string `json:"name"`
			Seed   string `json:"seed"`
			Public string `json:"public"`
			KeyID  string `json:"key_id"`
		} `json:"keys"`
	}
	readJSON(t, "order/keys.json", &keyFile)
	var own ed25519.PrivateKey
	for _, k := range keyFile.Keys {
		priv, err := order.ParsePrivate(k.Seed)
		if err != nil {
			t.Fatal(err)
		}
		pub := priv.Public().(ed25519.PublicKey)
		if order.FormatPublic(pub) != k.Public || order.KeyID(pub) != k.KeyID {
			t.Fatalf("the key %q: its public key or its id is not what its seed gives", k.Name)
		}
		if k.Name == "the grantor of "+g.Target {
			own = priv
		}
	}
	if own == nil {
		t.Fatal("no key for the grantor")
	}
	cfg, err := grantor.ParseConfig([]byte("broker: " + g.Issuer + "\nbroker_keys: [\"" + strings.Join(g.Trusted, "\", \"") + "\"]\ntarget: " + g.Target +
		"\nplatform: " + g.Platform + "\naws: {role: " + g.Grantee + "}\nslots: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(allow) > 0 {
		cfg.Ceiling = &ceiling.Ceiling{Allow: allow}
	}
	b := &bench{t: t, issuer: g.Issuer, own: own.Public().(ed25519.PublicKey)}
	b.platform = &standIn{now: func() time.Time { return b.clock }, grants: map[string]*grant.Record{}}
	b.g = &grantor.Grantor{
		Config: cfg, Key: own, Trusted: keys(t, g.Trusted), Ledger: grantor.NewMemory(), HTTP: &http.Client{Transport: b},
		Platform: b.platform, Now: func() time.Time { return b.clock }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return b
}

// round sets the clock, hands the grantor the envelopes and lets it work once.
func (b *bench) round(now time.Time, envelopes ...json.RawMessage) {
	b.t.Helper()
	b.clock, b.waiting = now, envelopes
	if b.waiting == nil {
		b.waiting = []json.RawMessage{}
	}
	if err := b.g.Once(context.Background()); err != nil {
		b.t.Errorf("a round of the grantor: %v", err)
	}
}

// The same orders, handed to a whole grantor: one it may carry out is written, to the letter,
// and one it may not is not.
func TestOrdersAtAGrantor(t *testing.T) {
	g, cases := orderCases(t)
	for _, c := range cases {
		b := newBench(t, g, nil)
		b.round(moment(t, c.Now), c.Envelope)
		var o struct {
			Action      string   `json:"action"`
			Permissions []string `json:"permissions"`
		}
		holds := b.platform.holds()
		answered := ""
		for _, r := range b.receipts {
			answered = r.Status
		}
		if !c.Accept {
			if len(holds) > 0 || answered == order.StatusGranted || answered == order.StatusEnded {
				t.Errorf("%s (%s: %s): the grantor carried it out: holds %d permission(s), receipt %q", c.Name, c.Rule, c.Why, len(holds), answered)
			}
			continue
		}
		if err := json.Unmarshal([]byte(payloadOf(t, c.Envelope)), &o); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		switch o.Action {
		case order.ActionGrant:
			if !reflect.DeepEqual(holds, unique(o.Permissions)) || answered != order.StatusGranted {
				t.Errorf("%s: the identity holds %d permission(s), the order grants %d. Receipt %q", c.Name, len(holds), len(o.Permissions), answered)
			}
		case order.ActionEnd:
			if len(holds) > 0 || answered != order.StatusEnded {
				t.Errorf("%s: an order to end: holds %v, receipt %q", c.Name, holds, answered)
			}
		}
	}
}

func TestScenarios(t *testing.T) {
	var file struct {
		About     string                     `json:"about"`
		Grantor   grantorOfVectors           `json:"grantor"`
		Payloads  map[string]string          `json:"payloads"`
		Envelopes map[string]json.RawMessage `json:"envelopes"`
		Scenarios []struct {
			Name    string `json:"name"`
			Rule    string `json:"rule"`
			Why     string `json:"why"`
			Grantor struct {
				Ceiling struct {
					Allow []string `json:"allow"`
				} `json:"ceiling"`
			} `json:"grantor"`
			Rounds []struct {
				Now     string   `json:"now"`
				Deliver []string `json:"deliver"`
				Holds   []string `json:"holds"`
			} `json:"rounds"`
		} `json:"scenarios"`
	}
	readJSON(t, "order/scenarios.json", &file)
	if len(file.Scenarios) < 9 {
		t.Fatalf("%d scenarios: some are gone", len(file.Scenarios))
	}
	for name, e := range file.Envelopes {
		if payloadOf(t, e) != file.Payloads[name] {
			t.Errorf("the envelope %q does not hold its payload", name)
		}
	}
	for _, s := range file.Scenarios {
		b := newBench(t, file.Grantor, s.Grantor.Ceiling.Allow)
		for i, r := range s.Rounds {
			var envelopes []json.RawMessage
			for _, name := range r.Deliver {
				e, ok := file.Envelopes[name]
				if !ok {
					t.Fatalf("%s: no envelope %q", s.Name, name)
				}
				envelopes = append(envelopes, e)
			}
			b.round(moment(t, r.Now), envelopes...)
			if got := b.platform.holds(); !reflect.DeepEqual(got, unique(append([]string{}, r.Holds...))) {
				t.Errorf("%s, round %d (%s): the identity holds %v, want %v", s.Name, i+1, s.Rule, got, r.Holds)
			}
		}
	}
}

type serviceOfVectors struct {
	Issuer      string              `json:"issuer"`
	GrantorKeys map[string][]string `json:"grantor_keys"`
}

func TestReceipts(t *testing.T) {
	var file struct {
		About   string           `json:"about"`
		Service serviceOfVectors `json:"service"`
		Cases   []struct {
			Name        string          `json:"name"`
			Rule        string          `json:"rule"`
			Why         string          `json:"why"`
			Now         string          `json:"now"`
			Accept      bool            `json:"accept"`
			OrderText   string          `json:"order_payload_text"`
			Order       json.RawMessage `json:"order"`
			ReceiptText string          `json:"receipt_payload_text"`
			Receipt     json.RawMessage `json:"receipt"`
		} `json:"cases"`
	}
	readJSON(t, "order/receipts.json", &file)
	if len(file.Cases) < 24 {
		t.Fatalf("%d receipt cases: some are gone", len(file.Cases))
	}
	for _, c := range file.Cases {
		if payloadOf(t, c.Order) != c.OrderText || payloadOf(t, c.Receipt) != c.ReceiptText {
			t.Errorf("%s: a payload text is not its envelope's payload", c.Name)
		}
		sent, err := order.ParseEnvelope(c.Order)
		if err != nil {
			t.Fatal(err)
		}
		of, err := order.PeekOrder(sent)
		if err != nil {
			t.Fatalf("%s: the order: %v", c.Name, err)
		}
		e, err := order.ParseEnvelope(c.Receipt)
		if err == nil {
			_, err = order.OpenReceipt(e, sent, of, moment(t, c.Now), keys(t, file.Service.GrantorKeys[of.Target])...)
		}
		switch {
		case c.Accept && err != nil:
			t.Errorf("%s (%s): the receipt answers the order, and the reference refuses it: %v", c.Name, c.Rule, err)
		case !c.Accept && err == nil:
			t.Errorf("%s (%s: %s): the reference takes it", c.Name, c.Rule, c.Why)
		}
	}
}

func TestPolls(t *testing.T) {
	var file struct {
		About   string           `json:"about"`
		Service serviceOfVectors `json:"service"`
		Cases   []struct {
			Name    string          `json:"name"`
			Rule    string          `json:"rule"`
			Why     string          `json:"why"`
			Now     string          `json:"now"`
			Accept  bool            `json:"accept"`
			Payload string          `json:"payload_text"`
			Poll    json.RawMessage `json:"poll"`
		} `json:"cases"`
	}
	readJSON(t, "order/polls.json", &file)
	if len(file.Cases) < 18 {
		t.Fatalf("%d poll cases: some are gone", len(file.Cases))
	}
	for _, c := range file.Cases {
		if payloadOf(t, c.Poll) != c.Payload {
			t.Errorf("%s: payload_text is not the envelope's payload", c.Name)
		}
		e, err := order.ParseEnvelope(c.Poll)
		if err == nil {
			_, err = order.OpenPoll(e, file.Service.Issuer, moment(t, c.Now), func(target string) []ed25519.PublicKey {
				return keys(t, file.Service.GrantorKeys[target])
			})
		}
		switch {
		case c.Accept && err != nil:
			t.Errorf("%s: a service answers this poll, and the reference refuses it: %v", c.Name, err)
		case !c.Accept && err == nil:
			t.Errorf("%s (%s: %s): the reference answers it", c.Name, c.Rule, c.Why)
		}
	}
}

// ---- the vectors themselves ----

// The generated vectors are what the generator writes. A vector changed by hand, or a generator
// changed without writing the vectors again, fails here.
func TestVectorsAreWhatTheGeneratorWrites(t *testing.T) {
	files, err := vectors.Files()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Errorf("%s: %v. Run: go run ./spec/conformance/gen", name, err)
			continue
		}
		if strings.HasSuffix(name, ".bin") {
			continue // compressed bytes may differ between versions of Go: TestBundles reads them
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is not what the generator writes. Run: go run ./spec/conformance/gen", name)
		}
	}
}

var ruleMark = regexp.MustCompile(`\*\*([MRO]-\d+)\.\*\*`)

// withoutVectors are the rules no vector holds an implementation to, each with the reason.
var withoutVectors = map[string]string{
	"M-19": "what a deriver can say about where a permission came from is its report, which no vector reads",
	"R-15": "that a request does not change is a property of an approval service over time",
	"R-16": "what people are shown is a page of the approval service, not a document",
	"R-17": "what people are shown is a page of the approval service, not a document",
	"R-18": "what people are shown is a page of the approval service, not a document",
	"R-19": "what people are shown is a page of the approval service, not a document",
	"R-20": "what people are shown is a page of the approval service, not a document",
	"R-21": "what people are shown is a page of the approval service, not a document",
	"R-22": "where an approval service takes its permissions from is how it is built",
	"R-23": "how a decision reaches the service is its own protocol with its approvers",
	"R-25": "a denial ends what stands: that needs a running service and several requests",
	"O-18": "what a service tells a run, and what it does when it gives up waiting, needs a running service",
	"O-21": "the ceiling above both is set on the platform by people",
	"O-22": "what a grantor is able to do is set on the platform by people",
}

// Every rule a vector names is a rule of the documents, and every rule of the documents has a
// vector or a reason why it has none.
func TestRulesAndVectors(t *testing.T) {
	rulesUsed := rulesOfVectors(t)
	defined := map[string]bool{}
	for _, doc := range []string{"../1-permission-manifest.md", "../2-permission-request.md", "../3-grant-order.md"} {
		raw, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ruleMark.FindAllStringSubmatch(string(raw), -1) {
			if defined[m[1]] {
				t.Errorf("%s is defined twice", m[1])
			}
			defined[m[1]] = true
		}
	}
	if len(rulesUsed) < 40 {
		t.Fatalf("the vectors name %d rules: some are gone", len(rulesUsed))
	}
	for rule := range rulesUsed {
		if strings.Contains(rule, "-") && !defined[rule] {
			t.Errorf("a vector names the rule %s, which no document defines", rule)
		}
	}
	var bare []string
	for rule := range defined {
		_, excused := withoutVectors[rule]
		switch {
		case !rulesUsed[rule] && !excused:
			bare = append(bare, rule)
		case rulesUsed[rule] && excused:
			t.Errorf("%s has a vector now: take it out of the list of rules without one", rule)
		}
	}
	sort.Strings(bare)
	if len(bare) > 0 {
		t.Errorf("rules with no vector and no reason why: %v", bare)
	}
	// The guide to the vectors names every rule that has none.
	guide, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, m := range regexp.MustCompile(`\b([MRO])-(\d+)(?: to [MRO]-(\d+))?`).FindAllStringSubmatch(string(guide), -1) {
		var from, to int
		fmt.Sscan(m[2], &from)
		to = from
		if m[3] != "" {
			fmt.Sscan(m[3], &to)
		}
		for n := from; n <= to; n++ {
			named[fmt.Sprintf("%s-%d", m[1], n)] = true
		}
	}
	for rule := range withoutVectors {
		if !defined[rule] {
			t.Errorf("the list of rules without a vector names %s, which no document defines", rule)
		}
		if !named[rule] {
			t.Errorf("%s has no vector, and the guide to the vectors does not say so", rule)
		}
	}
	// The guide's table of rules without a vector is that list and nothing else: the site
	// counts the table's rows and prints the count.
	_, table, found := strings.Cut(string(guide), "## Rules no vector reaches")
	table, _, _ = strings.Cut(table, "\n## ")
	if !found {
		t.Fatal("the guide to the vectors has no section on the rules no vector reaches")
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| Rule") {
			continue
		}
		cell, _, _ := strings.Cut(strings.TrimPrefix(line, "| "), " |")
		for _, m := range regexp.MustCompile(`\b([MRO])-(\d+)(?: to [MRO]-(\d+))?`).FindAllStringSubmatch(cell, -1) {
			var from, to int
			fmt.Sscan(m[2], &from)
			to = from
			if m[3] != "" {
				fmt.Sscan(m[3], &to)
			}
			for n := from; n <= to; n++ {
				rule := fmt.Sprintf("%s-%d", m[1], n)
				if listed[rule] {
					t.Errorf("the guide's table lists %s twice", rule)
				}
				listed[rule] = true
				if _, excused := withoutVectors[rule]; !excused {
					t.Errorf("the guide's table lists %s as a rule without a vector, and it has one or has no reason here", rule)
				}
			}
		}
	}
	for rule := range withoutVectors {
		if !listed[rule] {
			t.Errorf("%s has no vector, and the guide's table does not list it", rule)
		}
	}
}

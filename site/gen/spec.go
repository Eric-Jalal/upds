package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Eric-Jalal/upds/internal/strict"
)

// spec is the specification and its conformance vectors, counted as they stand in the
// repository when the site is built: how many rules each document has, how many cases hold an
// implementation to them, and one request with the text its digest is taken over.
type spec struct {
	Rules    map[string]int // by letter: M, R, O
	Cases    map[string]int // by set: manifests, bundles, derivations, requests, orders, scenarios, receipts, polls
	NoVector int            // rules the guide to the vectors lists as having none
	TextOnly int            // manifest cases that are about the text, which a schema cannot see
	Request  struct {
		Name, Text, Digest string
	}
}

var (
	specRule  = regexp.MustCompile(`\*\*([MRO])-(\d+)\.\*\*`)
	specRange = regexp.MustCompile(`\b([MRO])-(\d+)(?: to [MRO]-(\d+))?`)
)

func loadSpec(repo string) (*spec, error) {
	s := &spec{Rules: map[string]int{}, Cases: map[string]int{}}
	numbered := map[string]map[int]bool{} // by letter: the numbers of the rules that are defined
	dir := filepath.Join(repo, "spec")
	for _, doc := range []string{"1-permission-manifest.md", "2-permission-request.md", "3-grant-order.md"} {
		b, err := os.ReadFile(filepath.Join(dir, doc))
		if err != nil {
			return nil, err
		}
		for _, m := range specRule.FindAllStringSubmatch(string(b), -1) {
			n, _ := strconv.Atoi(m[2])
			if numbered[m[1]] == nil {
				numbered[m[1]] = map[int]bool{}
			}
			if numbered[m[1]][n] {
				return nil, fmt.Errorf("the rule %s-%d is defined twice", m[1], n)
			}
			numbered[m[1]][n] = true
		}
	}
	// A document's rules are numbered from 1 with no number left out. The page says "rules M-1
	// to M-21", and that has to be what a reader finds.
	for letter, numbers := range numbered {
		for n := 1; n <= len(numbers); n++ {
			if !numbers[n] {
				return nil, fmt.Errorf("the rules %s-1 to %s-%d: %s-%d is missing, so the rules are not numbered in a row", letter, letter, len(numbers), letter, n)
			}
		}
		s.Rules[letter] = len(numbers)
	}
	count := func(set, file, list string) error {
		var doc map[string]json.RawMessage
		if err := readJSON(filepath.Join(dir, "conformance", filepath.FromSlash(file)), &doc); err != nil {
			return err
		}
		for _, name := range strings.Split(list, "+") {
			var items []json.RawMessage
			if err := json.Unmarshal(doc[name], &items); err != nil || len(items) == 0 {
				return fmt.Errorf("%s: no list %q of cases", file, name)
			}
			s.Cases[set] += len(items)
		}
		return nil
	}
	for _, c := range [][3]string{
		{"manifests", "manifest/cases.json", "cases"},
		{"bundles", "bundle/cases.json", "cases"},
		{"requests", "request/cases.json", "requests+invalid"},
		{"orders", "order/cases.json", "cases"},
		{"scenarios", "order/scenarios.json", "scenarios"},
		{"receipts", "order/receipts.json", "cases"},
		{"polls", "order/polls.json", "cases"},
	} {
		if err := count(c[0], c[1], c[2]); err != nil {
			return nil, err
		}
	}
	var manifests struct {
		Cases []struct {
			Schema *bool `json:"schema"`
		} `json:"cases"`
	}
	if err := readJSON(filepath.Join(dir, "conformance", "manifest", "cases.json"), &manifests); err != nil {
		return nil, err
	}
	for _, c := range manifests.Cases {
		if c.Schema != nil && !*c.Schema {
			s.TextOnly++
		}
	}
	derivations, err := os.ReadDir(filepath.Join(dir, "conformance", "derive"))
	if err != nil {
		return nil, err
	}
	for _, d := range derivations {
		if d.IsDir() {
			s.Cases["derivations"]++
		}
	}

	// The rules no vector reaches: the table of the guide to the vectors.
	guide, err := os.ReadFile(filepath.Join(dir, "conformance", "README.md"))
	if err != nil {
		return nil, err
	}
	_, table, found := strings.Cut(string(guide), "## Rules no vector reaches")
	if !found {
		return nil, fmt.Errorf("the guide to the vectors has no list of rules without one")
	}
	// The table of that section and no later one. Each rule is counted once, and each is a
	// rule that a document defines.
	table, _, _ = strings.Cut(table, "\n## ")
	without := map[string]bool{}
	for _, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| Rule") {
			continue
		}
		cell, _, _ := strings.Cut(strings.TrimPrefix(line, "| "), " |")
		for _, m := range specRange.FindAllStringSubmatch(cell, -1) {
			from, _ := strconv.Atoi(m[2])
			to := from
			if m[3] != "" {
				to, _ = strconv.Atoi(m[3])
			}
			for n := from; n <= to; n++ {
				rule := fmt.Sprintf("%s-%d", m[1], n)
				if !numbered[m[1]][n] {
					return nil, fmt.Errorf("the guide to the vectors lists %s as a rule without a vector, and no document defines it", rule)
				}
				if without[rule] {
					return nil, fmt.Errorf("the guide to the vectors lists %s twice as a rule without a vector", rule)
				}
				without[rule] = true
			}
		}
	}
	if s.NoVector = len(without); s.NoVector == 0 {
		return nil, fmt.Errorf("the guide to the vectors lists no rule without a vector")
	}

	// One request with its digest text: the first of the vectors.
	var requests struct {
		Requests []struct {
			Name   string `json:"name"`
			Text   string `json:"text"`
			Digest string `json:"digest"`
		} `json:"requests"`
	}
	if err := readJSON(filepath.Join(dir, "conformance", "request", "cases.json"), &requests); err != nil {
		return nil, err
	}
	if len(requests.Requests) == 0 {
		return nil, fmt.Errorf("no request vectors")
	}
	first := requests.Requests[0]
	// The page prints the text and says that the digest is its SHA-256. That is checked here,
	// where the site is built, and not only where it is tested.
	if sum := sha256.Sum256([]byte(first.Text)); hex.EncodeToString(sum[:]) != first.Digest || !strings.HasPrefix(first.Text, "upds-request/v1\n") {
		return nil, fmt.Errorf("the request vector %q: its digest is not the SHA-256 of its text", first.Name)
	}
	s.Request.Name, s.Request.Text, s.Request.Digest = first.Name, first.Text, first.Digest
	return s, nil
}

// facts puts the counts among the facts, so that pages and figures quote one number.
func (s *spec) facts(into map[string]fact) {
	const rules = "spec/: the numbered rules of the three documents, counted when the site is built"
	const cases = "spec/conformance/: the cases of the vectors, counted when the site is built"
	set := func(key string, n int, source string) { into[key] = fact{Value: float64(n), Source: source} }
	set("spec_rules_manifest", s.Rules["M"], rules)
	set("spec_rules_request", s.Rules["R"], rules)
	set("spec_rules_order", s.Rules["O"], rules)
	set("spec_rules", s.Rules["M"]+s.Rules["R"]+s.Rules["O"], rules)
	total := 0
	for name, n := range s.Cases {
		set("spec_cases_"+name, n, cases)
		total += n
	}
	set("spec_cases_manifest", s.Cases["manifests"]+s.Cases["bundles"], cases)
	set("spec_cases_request", s.Cases["derivations"]+s.Cases["requests"], cases)
	set("spec_cases_order", s.Cases["orders"]+s.Cases["scenarios"]+s.Cases["receipts"]+s.Cases["polls"], cases)
	set("spec_cases", total, cases)
	set("spec_cases_text_only", s.TextOnly, cases)
	set("spec_rules_no_vector", s.NoVector, "spec/conformance/README.md: the table of rules no vector reaches, counted when the site is built")
	set("spec_max_depth", strict.MaxDepth, "internal/strict: how deep a reader of the reference follows objects and lists, which is the limit the three documents name")
}

// faultsAddUp holds the four numbers of the fault rounds to each other. They are typed in, as a
// run of every round takes the better part of an hour, and the page states them as a sum.
func faultsAddUp(facts map[string]fact) error {
	v := func(key string) float64 { return facts[key].Value }
	if v("spec_faults") != v("spec_faults_by_cases")+v("spec_faults_by_tests")+v("spec_faults_unseen") {
		return fmt.Errorf("the fault rounds: %v faults are not %v noticed by the cases, %v by the reference's own tests and %v by none",
			v("spec_faults"), v("spec_faults_by_cases"), v("spec_faults_by_tests"), v("spec_faults_unseen"))
	}
	return nil
}

// The three documents between the four parties. Each document is a bar from its writer to its
// reader, one step lower than the one before it, so the eye follows a change from the provider's
// author down to the platform. Under each bar: its rules and the cases that test it.
func (f *figures) documents() template.HTML {
	const (
		w, h = 1200, 424
		top  = 78.0
		step = 98.0
	)
	type party struct {
		x          float64
		name, does string
	}
	parties := []party{
		{96, "PRODUCER", "a provider's authors"},
		{396, "DERIVER", "reads the plan"},
		{696, "APPROVAL SERVICE", "people decide here"},
		{996, "GRANTOR", "beside the platform"},
	}
	var c canvas
	c.open(w, h, fmt.Sprintf("Four parties in a row: producer, deriver, approval service, grantor. Three documents pass between them. The permission manifest goes from the producer to the deriver and has %s rules and %s test cases. The permission request goes from the deriver to the approval service, where people approve its digest, and has %s rules and %s cases. The grant order goes from the approval service to the grantor and has %s rules and %s cases. A receipt goes back, signed by the grantor. On the far right the grant on the platform, which ends by itself.",
		number(f.v("spec_rules_manifest")), number(f.v("spec_cases_manifest")), number(f.v("spec_rules_request")), number(f.v("spec_cases_request")),
		number(f.v("spec_rules_order")), number(f.v("spec_cases_order"))))
	for _, p := range parties {
		c.f(`<text x="%.0f" y="20" class="t-b" text-anchor="middle">%s</text>`, p.x, p.name)
		c.f(`<text x="%.0f" y="38" class="t c-ink2" text-anchor="middle">%s</text>`, p.x, p.does)
		c.f(`<line x1="%.0f" y1="52" x2="%.0f" y2="%d" class="s-rule"/>`, p.x, p.x, h-34)
	}
	docs := []struct {
		n                  int
		name, says, range_ string
		rules, cases       float64
	}{
		{1, "PERMISSION MANIFEST", "what a resource type calls and needs", "M", f.v("spec_rules_manifest"), f.v("spec_cases_manifest")},
		{2, "PERMISSION REQUEST", "what this one change needs, and why", "R", f.v("spec_rules_request"), f.v("spec_cases_request")},
		{3, "GRANT ORDER", "exactly these, to this identity, until then", "O", f.v("spec_rules_order"), f.v("spec_cases_order")},
	}
	for i, d := range docs {
		x0, x1 := parties[i].x, parties[i+1].x
		y := top + step*float64(i)
		c.f(`<rect x="%.0f" y="%.0f" width="%.0f" height="7" class="f-ink"/>`, x0, y, x1-x0)
		// The head of the bar: where it is read.
		c.f(`<path d="M%.0f %.1f l-11 -7 v14 z" class="f-ink"/>`, x1, y+3.5)
		c.f(`<text x="%.0f" y="%.0f" class="t-b">%d  %s</text>`, x0+12, y-10, d.n, d.name)
		c.f(`<text x="%.0f" y="%.0f" class="t c-ink2">%s</text>`, x0+12, y+26, d.says)
		c.f(`<text x="%.0f" y="%.0f" class="t-s c-ink2">rules %s-1 to %s-%s, %s cases</text>`, x0+12, y+44, d.range_, d.range_, number(d.rules), number(d.cases))
	}
	// Where people come in: on the request, at the approval service.
	approve := top + step
	c.f(`<circle cx="%.0f" cy="%.1f" r="6" class="f-grant"/>`, parties[2].x, approve+3.5)
	c.f(`<text x="%.0f" y="%.0f" class="t c-grant">people approve its digest</text>`, parties[2].x+14, approve+8)
	// The receipt goes back, and the grant goes on to the platform.
	order := top + 2*step
	back := order + 82
	c.f(`<line x1="%.0f" y1="%.0f" x2="%.0f" y2="%.0f" class="s-ink" stroke-dasharray="5 4"/>`, parties[2].x+12, back, parties[3].x, back)
	c.f(`<path d="M%.0f %.0f l10 -5 v10 z" class="f-ink"/>`, parties[2].x+2, back)
	c.f(`<text x="%.0f" y="%.0f" class="t c-ink2" text-anchor="end">a receipt, signed by the grantor</text>`, parties[3].x-12, back-9)
	c.f(`<rect x="%.0f" y="%.0f" width="%.0f" height="16" class="f-grant"/>`, parties[3].x, order-4.5, float64(w)-parties[3].x-24)
	c.f(`<line x1="%d" y1="%.0f" x2="%d" y2="%.0f" class="s-grant" stroke-width="2"/>`, w-24, order-14, w-24, order+22)
	c.f(`<text x="%.0f" y="%.0f" class="t c-grant">the grant on the platform</text>`, parties[3].x+12, order-12)
	c.f(`<text x="%d" y="%.0f" class="t-b c-grant" text-anchor="end">its end</text>`, w-32, order+34)
	c.f(`<text x="0" y="%d" class="t-s c-ink2">Each bar starts at the party that writes the document and ends at the one that reads it.</text>`, h-10)
	return c.done()
}

// One signed text with a member twice, and what three readers make of it. Readers that take the
// first or the last of two members both exist. The specification's answer is to refuse the text.
func (f *figures) readers() template.HTML {
	const w, h = 1200, 300
	var c canvas
	c.open(w, h, "A grant order whose text holds the member permissions twice: first s3:GetObject, then iam:*. A reader that takes the first member grants s3:GetObject. A reader that takes the last one grants iam:*. A reader of UPDS refuses the order, by rule O-4.")
	c.f(`<text x="0" y="20" class="t-b">ONE SIGNED TEXT</text>`)
	lines := []struct {
		text  string
		class string
	}{
		{`{`, ""},
		{`  "upds_order": "1",`, ""},
		{`  "action": "grant",`, ""},
		{`  "grantee": "terraform-apply",`, ""},
		{`  "permissions": ["s3:GetObject"],`, ""},
		{`  "issued": "2027-01-12T10:05:00Z",`, ""},
		{`  "permissions": ["iam:*"],`, " c-held"},
		{`  ...`, " c-ink2"},
		{`}`, ""},
	}
	for i, l := range lines {
		c.f(`<text x="0" y="%d" class="t-m%s" xml:space="preserve">%s</text>`, 52+22*i, l.class, template.HTMLEscapeString(l.text))
	}
	c.f(`<line x1="372" y1="34" x2="372" y2="%d" class="s-rule"/>`, h-48)
	c.f(`<text x="412" y="20" class="t-b">THREE READERS</text>`)
	rows := []struct {
		y           int
		who, how    string
		reads, tone string
	}{
		{74, "A reader that keeps the first of the two", "the approver's page, say", "grants s3:GetObject", ""},
		{146, "A reader that keeps the last", "as many readers do: RFC 8259, section 4", "grants iam:*", " c-held"},
		{218, "A reader of UPDS", "rule O-4: the same name twice in one object", "refuses the order", " c-grant"},
	}
	for _, r := range rows {
		c.f(`<text x="412" y="%d" class="t">%s</text>`, r.y, r.who)
		c.f(`<text x="412" y="%d" class="t-s c-ink2">%s</text>`, r.y+18, r.how)
		c.f(`<line x1="800" y1="%d" x2="872" y2="%d" class="s-ink"/>`, r.y-4, r.y-4)
		c.f(`<path d="M884 %d l-12 -6 v12 z" class="f-ink"/>`, r.y-4)
		c.f(`<text x="904" y="%d" class="t-b%s">%s</text>`, r.y, r.tone, strings.ToUpper(r.reads[:1])+r.reads[1:])
	}
	c.f(`<text x="0" y="%d" class="t-s c-ink2">The signature is valid for all three: it covers the bytes, not what a reader makes of them.</text>`, h-10)
	return c.done()
}

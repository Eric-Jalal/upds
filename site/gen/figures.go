package main

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/catalog"
	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/order"
)

// fact is one number or statement the site quotes, with where it comes from. Pages print facts
// by key, so the text and the figures cannot disagree, and every number has a source.
type fact struct {
	Value  float64 `json:"value"`
	Text   string  `json:"text"`   // for facts that are not numbers
	Unit   string  `json:"unit"`   // optional, printed after the number
	Source string  `json:"source"` // where it was read or how it was computed
	Read   string  `json:"read"`   // the date it was read
}

// field is the data behind the permission field: a broad role's permissions in alphabetical
// order, and where the permissions of one real change sit among them.
type field struct {
	Source          string   `json:"_source"`
	Role            string   `json:"role"`
	RolePermissions int      `json:"role_permissions"`
	Needed          int      `json:"needed"`
	NeededInRole    int      `json:"needed_in_role"`
	Outside         []string `json:"needed_outside_role"`
	Lit             []struct {
		Permission string `json:"permission"`
		Index      int    `json:"index"`
	} `json:"lit"`
}

type figures struct {
	facts      map[string]fact
	field      field
	ex         *example
	checkup    *checkup
	passage    *passage
	rasterRuns [][]float64 // per target, the minutes at which its runs start
	kubeRoles  string      // the roles of the Kubernetes example, as YAML
	spec       *spec       // the specification and its vectors, as they stand in the repository
}

// v returns a fact's number. An unknown key is a mistake in a page or in this program, never
// zero: it stops the build.
func (f *figures) v(key string) float64 {
	fc, ok := f.facts[key]
	if !ok {
		panic(fmt.Sprintf("no fact %q", key))
	}
	return fc.Value
}

func newFigures(repo, dataDir string) (f *figures, err error) {
	defer func() {
		if r := recover(); r != nil {
			f, err = nil, fmt.Errorf("site: %v", r)
		}
	}()
	f = &figures{}
	if err := readJSON(filepath.Join(dataDir, "facts.json"), &f.facts); err != nil {
		return nil, err
	}
	for k, fc := range f.facts {
		if strings.TrimSpace(fc.Source) == "" {
			return nil, fmt.Errorf("fact %q has no source", k)
		}
	}
	if err := readJSON(filepath.Join(dataDir, "field.json"), &f.field); err != nil {
		return nil, err
	}
	f.derive()
	ttl := time.Duration(f.v("default_grant_minutes")) * time.Minute
	if f.ex, err = loadExample(repo, ttl); err != nil {
		return nil, err
	}
	f.facts["aws_example_actions"] = fact{Value: float64(len(f.ex.AWS.Permissions["aws"])), Source: "upds permissions examples/aws-localstack/plan-create.json, computed when the site is built"}
	f.facts["aws_example_policy_chars"] = fact{Value: float64(f.ex.AWSPolicySize), Source: "the size of the exact policy for examples/aws-localstack/plan-create.json as the tool counts it for AWS's limits, computed when the site is built"}
	f.facts["example_grant_expiry"] = fact{Text: exampleNow.Add(ttl).Format("15:04") + " UTC", Source: "the fixed time of the recorded example plus the grant length"}
	var kubePerms int
	if f.kubeRoles, kubePerms, err = kubeRoles(repo); err != nil {
		return nil, fmt.Errorf("the Kubernetes example: %w", err)
	}
	f.facts["kube_example_permissions"] = fact{Value: float64(kubePerms), Source: "upds permissions examples/kubernetes/plan.json, computed when the site is built"}
	if f.spec, err = loadSpec(repo); err != nil {
		return nil, fmt.Errorf("the specification: %w", err)
	}
	f.spec.facts(f.facts)
	if err := faultsAddUp(f.facts); err != nil {
		return nil, err
	}
	if f.checkup, err = loadCheckup(repo); err != nil {
		return nil, err
	}
	if f.passage, err = loadPassage(repo, f.ex.AWS.Permissions["aws"], ttl); err != nil {
		return nil, err
	}
	// The limits of a grant order, as the code has them.
	const limits = "internal/order and internal/broker: the constant, read when the site is built"
	f.facts["order_wait_seconds"] = fact{Value: broker.DefaultOrderWait.Seconds(), Source: limits}
	f.facts["order_max_grant_hours"] = fact{Value: order.MaxGrant.Hours(), Source: limits}
	f.facts["order_max_wait_minutes"] = fact{Value: order.MaxWait.Minutes(), Source: limits}
	f.facts["order_skew_minutes"] = fact{Value: order.Skew.Minutes(), Source: limits}
	f.facts["order_max_permissions"] = fact{Value: order.MaxPermissions, Source: limits}
	// The tests of the two deploy modules: the run blocks of every test file, counted.
	for key, dir := range map[string]string{
		"aws_target_tests":  "deploy/aws-target/tests",
		"gcp_ceiling_tests": "deploy/gcp-cloud-run/tests",
	} {
		files, err := filepath.Glob(filepath.Join(repo, filepath.FromSlash(dir), "*.tftest.hcl"))
		if err != nil {
			return nil, err
		}
		runs := 0
		for _, file := range files {
			b, err := os.ReadFile(file)
			if err != nil {
				return nil, err
			}
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "run \"") {
					runs++
				}
			}
		}
		if runs == 0 {
			return nil, fmt.Errorf("site: no test runs found in %s", dir)
		}
		f.facts[key] = fact{Value: float64(runs), Source: dir + ": the run blocks of its test files, counted when the site is built"}
	}
	return f, f.agree()
}

// agree compares what the pages quote with what the tool computes now and with the data behind
// the figures. A page can then not go on quoting a number that is no longer true.
func (f *figures) agree() error {
	sum := f.ex.GCP.Summary
	for key, got := range map[string]int{
		"example_needed":               sum.Permissions,
		"example_needed_write":         sum.Write,
		"example_needed_read":          sum.Permissions - sum.Write,
		"example_needed_risky":         sum.Risky,
		"example_resources":            sum.Changes["create"],
		"example_plan_reads":           len(f.ex.GCP.ReadOnly["gcp"]),
		"default_grant_minutes":        int(broker.DefaultTTL / time.Minute),
		"owner_permissions":            f.field.RolePermissions,
		"example_needed_in_owner":      len(f.field.Lit),
		"example_needed_outside_owner": len(f.field.Outside),
	} {
		if want := int(f.v(key)); want != got {
			return fmt.Errorf("facts.json says %s is %d, the tool and the figure data say %d", key, want, got)
		}
	}
	// What the pages say about the catalogs is what the catalogs' own coverage files say.
	for file, keys := range map[string]map[string]string{
		"gcp-coverage.json":   {"gcp_types": "types", "gcp_types_complete": "types_complete", "gcp_types_with_gaps": "types_with_gaps", "gcp_types_empty": "types_empty"},
		"aws-coverage.json":   {"aws_types": "types", "aws_types_complete": "types_complete", "aws_types_with_gaps": "types_with_gaps"},
		"awscc-coverage.json": {"awscc_types": "types", "awscc_types_complete": "types_complete", "awscc_types_with_gaps": "types_with_gaps", "awscc_schemas": "schemas"},
	} {
		var cov map[string]any
		b, err := fs.ReadFile(catalog.Files, file)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &cov); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		for fact, field := range keys {
			got, _ := cov[field].(float64)
			if want := f.v(fact); want != got {
				return fmt.Errorf("facts.json says %s is %v, catalog/%s says %v", fact, want, file, got)
			}
		}
	}
	// The field marks exactly the permissions the tool derives for the example.
	derived := map[string]bool{}
	for _, p := range f.ex.GCP.Permissions["gcp"] {
		derived[p] = true
	}
	if f.field.Needed != len(derived) || f.field.NeededInRole != len(f.field.Lit) || len(f.field.Lit)+len(f.field.Outside) != len(derived) {
		return fmt.Errorf("field.json counts %d needed, %d marked and %d outside the role, the tool derives %d", f.field.Needed, len(f.field.Lit), len(f.field.Outside), len(derived))
	}
	for _, l := range f.field.Lit {
		if !derived[l.Permission] {
			return fmt.Errorf("field.json marks %s, which the tool does not derive for the example", l.Permission)
		}
		if l.Index < 0 || l.Index >= f.field.RolePermissions {
			return fmt.Errorf("field.json places %s at %d, outside the role's %d permissions", l.Permission, l.Index, f.field.RolePermissions)
		}
	}
	for _, p := range f.field.Outside {
		if !derived[p] {
			return fmt.Errorf("field.json lists %s as needed, which the tool does not derive for the example", p)
		}
	}
	return nil
}

// derive adds the numbers that follow from the facts by arithmetic, so that no page states a
// product or a ratio that could drift from its inputs.
func (f *figures) derive() {
	const hours = 30 * 24
	owner := f.v("owner_permissions")
	needed := f.v("example_needed")
	grant := f.v("default_grant_minutes")
	runs := f.v("example_runs_per_month")
	today := owner * hours
	with := needed * grant / 60 * runs
	set := func(key string, v float64, how string) {
		f.facts[key] = fact{Value: v, Source: "arithmetic: " + how}
	}
	set("hours_in_month", hours, "30 days of 24 hours")
	set("example_hours_needed", runs*grant/60, "runs a month × grant length")
	set("exposure_today", today, "permissions of the role × hours in a month")
	set("exposure_upds", with, "permissions of the change × grant length × runs a month")
	set("exposure_ratio", math.Round(today/with), "the two sums divided, rounded")
	set("grant_share_of_month_percent", math.Round(grant/(hours*60)*10000)/100, "grant length as a share of a month")

	// The organisation of the scale page: a model, drawn once.
	targets := int(f.v("scale_targets"))
	f.rasterRuns = rasterModel(targets, f.v("scale_runs_per_target_per_working_day"))
	drawn := 0
	for _, row := range f.rasterRuns {
		drawn += len(row)
	}
	set("scale_runs_drawn", float64(drawn), "counted in the model behind the raster")
	set("scale_hours_today", float64(targets)*hours, "targets × hours in a month")
	set("scale_hours_upds", float64(drawn)*grant/60, "runs in the model × grant length")
	set("scale_share_percent", math.Round(float64(drawn)*grant/60/(float64(targets)*hours)*10000)/100, "the two sums divided")

	// What a central approver team would see, from a published figure.
	perWeek := f.v("mercari_applies_per_day") * 5 / f.v("central_approvers")
	set("central_prompts_per_week", perWeek, "applies a day × 5 working days ÷ approvers")
	set("central_prompts_factor", math.Floor(perWeek/f.v("google_reviews_per_week")), "prompts a week ÷ the median number of reviews a week, rounded down")
}

func readJSON(file string, into any) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

func (f *figures) funcs() template.FuncMap {
	return template.FuncMap{
		// n prints a fact's number with thousands separators.
		"n": func(key string) (string, error) {
			v, ok := f.facts[key]
			if !ok {
				return "", fmt.Errorf("no fact %q", key)
			}
			if v.Text != "" {
				return v.Text, nil
			}
			return number(v.Value), nil
		},
		// src prints where a fact comes from, for the margin.
		"src": func(key string) (string, error) {
			v, ok := f.facts[key]
			if !ok {
				return "", fmt.Errorf("no fact %q", key)
			}
			if v.Read != "" {
				return v.Source + ", read " + v.Read, nil
			}
			return v.Source, nil
		},
		"figMonth":     f.month,
		"figField":     f.fieldFigure,
		"figRun":       f.run,
		"figCoverage":  f.coverage,
		"figCeiling":   f.ceiling,
		"figRaster":    f.raster,
		"figPlanes":    f.planes,
		"figEnds":      f.ends,
		"figGate":      f.gate,
		"figDocuments": f.documents,
		"figReaders":   f.readers,
		// One request of the conformance vectors, with the text its digest is taken over.
		"specRequest": func() any { return f.spec.Request },
		// The exact roles of the Kubernetes example, as the tool writes them.
		"kubeRoles": func() string { return f.kubeRoles },
		// The example, as the tool sees it.
		"example": func() *example { return f.ex },
		// What the doctor reports on a sound setup and on a loose one.
		"checkup": func() *checkup { return f.checkup },
		// One grant order as it travels, signed and checked when the site is built.
		"passage": func() *passage { return f.passage },
		"reports": reports,
		"parts":   parts,
		"verdict": verdictWord,
		"risky": func() []derive.Usage {
			var out []derive.Usage
			for _, u := range f.ex.GCP.Usages {
				if u.Risk != "" {
					out = append(out, u)
				}
			}
			return out
		},
		"groups": func() []serviceGroup { return byService(f.ex.GCP.Permissions["gcp"], ".") },
		"chain": func(address string) []derive.Record {
			var out []derive.Record
			for _, o := range f.ex.GCP.Operations {
				if o.Address == address {
					out = append(out, o)
				}
			}
			return out
		},
		"calls": func(platform, step string) []call {
			all := f.ex.GCPCalls
			if platform == "aws" {
				all = f.ex.AWSCalls
			}
			var out []call
			for _, c := range all {
				if c.Step == step {
					out = append(out, c)
				}
			}
			return out
		},
		"count": func(v any) (int, error) {
			switch t := v.(type) {
			case []string:
				return len(t), nil
			case []call:
				return len(t), nil
			}
			return 0, fmt.Errorf("count: unsupported %T", v)
		},
		// id prints an identifier that may break after a dot, a colon or a slash, and nowhere else.
		"id": func(s string) template.HTML {
			e := template.HTMLEscapeString(s)
			for _, sep := range []string{".", ":", "/"} {
				e = strings.ReplaceAll(e, sep, sep+"<wbr>")
			}
			return template.HTML(e)
		},
		// rest drops what comes before the first separator: the service of a permission.
		"rest": func(s, sep string) string {
			_, after, found := strings.Cut(s, sep)
			if !found {
				return s
			}
			return after
		},
	}
}

// number formats 14329 as 14,329 and keeps up to two decimals when there are any. It rounds to
// two decimals first, so that 2.999 is 3 and not 2.
func number(v float64) string {
	neg := v < 0
	if neg {
		v = -v
	}
	v = math.Round(v*100) / 100
	whole := math.Floor(v)
	cents := int(math.Round((v - whole) * 100))
	s := fmt.Sprintf("%.0f", whole)
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	res := string(out)
	if cents > 0 {
		res += strings.TrimRight(fmt.Sprintf(".%02d", cents), "0")
	}
	if neg && res != "0" {
		res = "-" + res
	}
	return res
}

// canvas collects SVG markup.
type canvas struct{ b strings.Builder }

func (c *canvas) f(format string, a ...any) { fmt.Fprintf(&c.b, format, a...) }

func (c *canvas) open(w, h int, label string) {
	c.f(`<svg viewBox="0 0 %d %d" role="img" aria-label="%s" xmlns="http://www.w3.org/2000/svg">`, w, h, template.HTMLEscapeString(label))
}

func (c *canvas) done() template.HTML {
	c.b.WriteString(`</svg>`)
	return template.HTML(c.b.String())
}

// A month of the deploy identity, as two logic traces on one time axis. High means the identity
// holds rights. Widths are to scale: one minute is plotW/43200 units.
func (f *figures) month() template.HTML {
	const (
		w, h       = 1200, 318
		x0, x1     = 268.0, 1168.0
		days       = 30
		minutes    = days * 24 * 60
		aHigh, aLo = 44.0, 104.0
		bHigh, bLo = 164.0, 224.0
	)
	// Twenty applies on working days. Day 1 is a Monday.
	runs := []struct{ day, hour, min int }{
		{1, 10, 15}, {1, 15, 40}, {2, 11, 5}, {3, 9, 50}, {4, 14, 20}, {5, 10, 30}, {8, 13, 10},
		{9, 10, 45}, {9, 16, 5}, {10, 11, 30}, {11, 15, 15}, {12, 9, 40}, {15, 10, 20}, {16, 14, 50},
		{17, 11, 10}, {18, 16, 30}, {19, 10, 5}, {22, 13, 35}, {24, 10, 50}, {29, 15, 0},
	}
	if want := int(f.v("example_runs_per_month")); want != len(runs) {
		panic(fmt.Sprintf("the month figure draws %d runs, facts.json says %d", len(runs), want))
	}
	grant := f.v("default_grant_minutes")
	px := func(min float64) float64 { return x0 + (x1-x0)*min/minutes }

	var c canvas
	c.open(w, h, fmt.Sprintf("Two traces over thirty days. Today the deploy identity holds %s permissions the whole month. With UPDS it holds nothing, except for %d grants of %s minutes each.",
		number(f.v("owner_permissions")), len(runs), number(grant)))
	c.f(`<defs><pattern id="month-hatch" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="7" class="s-held" stroke-width="2.2"/></pattern></defs>`)

	// Weekends, as a tone step behind both traces.
	for d := 1; d <= days; d++ {
		if wd := (d - 1) % 7; wd == 5 || wd == 6 {
			c.f(`<rect x="%.2f" y="%.0f" width="%.2f" height="%.0f" class="f-band"/>`, px(float64((d-1)*1440)), aHigh-14, px(1440)-px(0), bLo-aHigh+28)
		}
	}

	// Trace A: high for the whole month.
	c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="%.0f" fill="url(#month-hatch)"/>`, x0, aHigh, x1-x0, aLo-aHigh)
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-held" stroke-width="2"/>`, x0, aHigh, x1, aHigh)
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-rule"/>`, x0, aLo, x1, aLo)
	c.f(`<text x="0" y="%.0f" class="t-b">TODAY</text>`, aHigh+14)
	c.f(`<text x="0" y="%.0f" class="t c-ink2">a broad role, always bound</text>`, aHigh+33)
	c.f(`<text x="0" y="%.0f" class="t c-held">%s permissions</text>`, aHigh+52, number(f.v("owner_permissions")))

	// Trace B: low, with one pulse per run.
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-grant" stroke-width="2"/>`, x0, bLo, x1, bLo)
	for _, r := range runs {
		start := float64((r.day-1)*1440 + r.hour*60 + r.min)
		c.f(`<rect x="%.2f" y="%.0f" width="%.2f" height="%.0f" class="f-grant"/>`, px(start), bHigh, px(start+grant)-px(start), bLo-bHigh)
	}
	c.f(`<text x="0" y="%.0f" class="t-b">WITH UPDS</text>`, bHigh+14)
	c.f(`<text x="0" y="%.0f" class="t c-ink2">nothing bound at rest</text>`, bHigh+33)
	c.f(`<text x="0" y="%.0f" class="t c-grant">%s permissions for %s min a run</text>`, bHigh+52, number(f.v("example_needed")), number(grant))

	// High and low marks at the left edge of each trace.
	for _, y := range [][2]float64{{aHigh, aLo}, {bHigh, bLo}} {
		c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="end">1</text>`, x0-10, y[0]+4)
		c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="end">0</text>`, x0-10, y[1]+4)
	}

	// Time axis.
	axis := 258.0
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, x0, axis, x1, axis)
	for d := 0; d <= days; d++ {
		x := px(float64(d * 1440))
		long := d%5 == 0
		tick := 5.0
		if long {
			tick = 10
		}
		c.f(`<line x1="%.2f" y1="%.0f" x2="%.2f" y2="%.0f" class="s-ink"/>`, x, axis, x, axis+tick)
		if long && d > 0 {
			c.f(`<text x="%.2f" y="%.0f" class="t-s c-ink2" text-anchor="middle">day %d</text>`, x, axis+26, d)
		}
	}
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2">30 days. The shaded days are weekends. 1 = holds rights, 0 = holds nothing.</text>`, x0, axis+50)
	return c.done()
}

// The permission field: every permission of a broad role as one tick, in alphabetical order,
// row by row. The ticks one real change needs are drawn in the grant colour.
func (f *figures) fieldFigure() template.HTML {
	const (
		cols         = 170
		cw, ch       = 6, 7
		plotW        = cols * cw
		labelX       = plotW + 18
		w            = 1200
		minLabelStep = 21
	)
	total := f.field.RolePermissions
	rows := (total + cols - 1) / cols
	fullRows := total / cols

	// The first row of each service that has a marked tick, and how many it has.
	type cluster struct {
		name   string
		count  int
		y      float64 // the row of its first marked tick
		labelY float64 // where its label is drawn
	}
	var clusters []*cluster
	seen := map[string]*cluster{}
	for _, l := range f.field.Lit {
		svc, _, _ := strings.Cut(l.Permission, ".")
		cl := seen[svc]
		if cl == nil {
			cl = &cluster{name: svc, y: float64(l.Index/cols*ch) + float64(ch)/2}
			seen[svc] = cl
			clusters = append(clusters, cl)
		}
		cl.count++
	}
	sort.Slice(clusters, func(i, j int) bool { return clusters[i].y < clusters[j].y })
	// Labels sit at the right, pushed apart where their rows are close. The drawing is as tall as
	// the lowest of them needs.
	h := float64(rows*ch + 6)
	last := -1000.0
	for _, cl := range clusters {
		cl.labelY = cl.y
		if cl.labelY < last+minLabelStep {
			cl.labelY = last + minLabelStep
		}
		last = cl.labelY
		if bottom := cl.labelY + 12; bottom > h {
			h = bottom
		}
	}

	var c canvas
	c.open(w, int(math.Ceil(h)), fmt.Sprintf("%s ticks, one for each permission of the %s role. %d of them are marked: the ones a twelve-resource change needs.",
		number(float64(total)), f.field.Role, f.field.NeededInRole))
	c.f(`<defs><pattern id="field-tick" width="%d" height="%d" patternUnits="userSpaceOnUse"><rect x="1" y="1" width="%d" height="%d" class="f-tick"/></pattern></defs>`, cw, ch, cw-2, ch-2)
	c.f(`<rect x="0" y="0" width="%d" height="%d" fill="url(#field-tick)"/>`, plotW, fullRows*ch)
	if rest := total - fullRows*cols; rest > 0 {
		c.f(`<rect x="0" y="%d" width="%d" height="%d" fill="url(#field-tick)"/>`, fullRows*ch, rest*cw, ch)
	}
	for _, l := range f.field.Lit {
		col, row := l.Index%cols, l.Index/cols
		c.f(`<rect x="%d" y="%d" width="%d" height="%d" class="f-grant"><title>%s</title></rect>`, col*cw-1, row*ch-1, cw+2, ch+2, template.HTMLEscapeString(l.Permission))
	}
	for _, cl := range clusters {
		c.f(`<polyline points="%d,%.1f %d,%.1f %d,%.1f" class="s-lead" fill="none"/>`, plotW+2, cl.y, plotW+10, cl.y, labelX-4, cl.labelY)
		c.f(`<text x="%d" y="%.1f" class="t-m c-ink">%s <tspan class="c-grant t-b">%d</tspan></text>`, labelX, cl.labelY+4, cl.name, cl.count)
	}
	return c.done()
}

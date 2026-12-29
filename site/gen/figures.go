package main

import (
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/derive"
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
	rasterRuns [][]float64 // per target, the minutes at which its runs start
}

func newFigures(dataDir string) (*figures, error) {
	f := &figures{}
	if err := readJSON(filepath.Join(dataDir, "facts.json"), &f.facts); err != nil {
		return nil, err
	}
	for k, v := range f.facts {
		if strings.TrimSpace(v.Source) == "" {
			return nil, fmt.Errorf("fact %q has no source", k)
		}
	}
	if err := readJSON(filepath.Join(dataDir, "field.json"), &f.field); err != nil {
		return nil, err
	}
	if got := f.facts["owner_permissions"].Value; int(got) != f.field.RolePermissions {
		return nil, fmt.Errorf("facts.json says the role holds %v permissions, field.json says %d", got, f.field.RolePermissions)
	}
	f.derive()
	var err error
	if f.ex, err = loadExample(filepath.Join(dataDir, "..", "..")); err != nil {
		return nil, err
	}
	f.facts["aws_example_actions"] = fact{Value: float64(len(f.ex.AWS.Permissions["aws"])), Source: "upds permissions examples/aws-localstack/plan-create.json, computed when the site is built"}
	f.facts["aws_example_policy_chars"] = fact{Value: float64(f.ex.AWSPolicySize), Source: "the size of the exact policy for examples/aws-localstack/plan-create.json as the tool counts it for AWS's limits, computed when the site is built"}
	return f, f.agree()
}

// agree compares the facts the pages quote about the example with what the tool computes for
// it now. A page can then not go on quoting a number the tool no longer produces.
func (f *figures) agree() error {
	sum := f.ex.GCP.Summary
	created := sum.Changes["create"]
	for key, got := range map[string]int{
		"example_needed":       sum.Permissions,
		"example_needed_write": sum.Write,
		"example_needed_read":  sum.Permissions - sum.Write,
		"example_needed_risky": sum.Risky,
		"example_resources":    created,
		"example_plan_reads":   len(f.ex.GCP.ReadOnly["gcp"]),
	} {
		if want := int(f.facts[key].Value); want != got {
			return fmt.Errorf("facts.json says %s is %d, the tool says %d for examples/gcp-app/plan-create.json", key, want, got)
		}
	}
	return nil
}

// derive adds the numbers that follow from the facts by arithmetic, so that no page states a
// product or a ratio that could drift from its inputs.
func (f *figures) derive() {
	const hours = 30 * 24
	owner := f.facts["owner_permissions"].Value
	needed := f.facts["example_needed"].Value
	grant := f.facts["default_grant_minutes"].Value
	runs := f.facts["example_runs_per_month"].Value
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
	targets := int(f.facts["scale_targets"].Value)
	f.rasterRuns = rasterModel(targets, f.facts["scale_runs_per_target_per_working_day"].Value)
	drawn := 0
	for _, row := range f.rasterRuns {
		drawn += len(row)
	}
	set("scale_runs_drawn", float64(drawn), "counted in the model behind the raster")
	set("scale_hours_today", float64(targets)*hours, "targets × hours in a month")
	set("scale_hours_upds", float64(drawn)*grant/60, "runs in the model × grant length")
	set("scale_share_percent", math.Round(float64(drawn)*grant/60/(float64(targets)*hours)*10000)/100, "the two sums divided")

	// What a central approver team would see, from a published figure.
	perWeek := f.facts["mercari_applies_per_day"].Value * 5 / f.facts["central_approvers"].Value
	set("central_prompts_per_week", perWeek, "applies a day × 5 working days ÷ approvers")
	set("central_prompts_factor", math.Floor(perWeek/f.facts["google_reviews_per_week"].Value), "prompts a week ÷ the median number of reviews a week, rounded down")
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
		"figMonth":    f.month,
		"figField":    f.fieldFigure,
		"figRun":      f.run,
		"figCoverage": f.coverage,
		"figCeiling":  f.ceiling,
		"figRaster":   f.raster,
		"figPlanes":   f.planes,
		// The example, as the tool sees it.
		"example": func() *example { return f.ex },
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

// number formats 14329 as 14,329 and keeps up to two decimals when there are any.
func number(v float64) string {
	neg := v < 0
	if neg {
		v = -v
	}
	whole := int64(v)
	frac := v - float64(whole)
	s := fmt.Sprintf("%d", whole)
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	res := string(out)
	if frac > 0.004 {
		res += strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", frac)[1:], "0"), ".")
	}
	if neg {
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
	if want := int(f.facts["example_runs_per_month"].Value); want != len(runs) {
		panic(fmt.Sprintf("the month figure draws %d runs, facts.json says %d", len(runs), want))
	}
	grant := f.facts["default_grant_minutes"].Value
	px := func(min float64) float64 { return x0 + (x1-x0)*min/minutes }

	var c canvas
	c.open(w, h, fmt.Sprintf("Two traces over thirty days. Today the deploy identity holds %s permissions the whole month. With UPDS it holds nothing, except for %d grants of %s minutes each.",
		number(f.facts["owner_permissions"].Value), len(runs), number(grant)))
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
	c.f(`<text x="0" y="%.0f" class="t c-held">%s permissions</text>`, aHigh+52, number(f.facts["owner_permissions"].Value))

	// Trace B: low, with one pulse per run.
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-grant" stroke-width="2"/>`, x0, bLo, x1, bLo)
	for _, r := range runs {
		start := float64((r.day-1)*1440 + r.hour*60 + r.min)
		c.f(`<rect x="%.2f" y="%.0f" width="%.2f" height="%.0f" class="f-grant"/>`, px(start), bHigh, px(start+grant)-px(start), bLo-bHigh)
	}
	c.f(`<text x="0" y="%.0f" class="t-b">WITH UPDS</text>`, bHigh+14)
	c.f(`<text x="0" y="%.0f" class="t c-ink2">nothing bound at rest</text>`, bHigh+33)
	c.f(`<text x="0" y="%.0f" class="t c-grant">%s permissions for %s min a run</text>`, bHigh+52, number(f.facts["example_needed"].Value), number(grant))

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
	h := rows*ch + 6

	var c canvas
	c.open(w, h, fmt.Sprintf("%s ticks, one for each permission of the %s role. %d of them are marked: the ones a twelve-resource change needs.",
		number(float64(total)), f.field.Role, f.field.NeededInRole))
	c.f(`<defs><pattern id="field-tick" width="%d" height="%d" patternUnits="userSpaceOnUse"><rect x="1" y="1" width="%d" height="%d" class="f-tick"/></pattern></defs>`, cw, ch, cw-2, ch-2)
	c.f(`<rect x="0" y="0" width="%d" height="%d" fill="url(#field-tick)"/>`, plotW, fullRows*ch)
	if rest := total - fullRows*cols; rest > 0 {
		c.f(`<rect x="0" y="%d" width="%d" height="%d" fill="url(#field-tick)"/>`, fullRows*ch, rest*cw, ch)
	}

	// Lit ticks, and the first row of each service that has one.
	type cluster struct {
		name  string
		count int
		y     float64 // row of its first lit tick
	}
	var clusters []*cluster
	seen := map[string]*cluster{}
	for _, l := range f.field.Lit {
		col, row := l.Index%cols, l.Index/cols
		c.f(`<rect x="%d" y="%d" width="%d" height="%d" class="f-grant"><title>%s</title></rect>`, col*cw-1, row*ch-1, cw+2, ch+2, template.HTMLEscapeString(l.Permission))
		svc, _, _ := strings.Cut(l.Permission, ".")
		cl := seen[svc]
		if cl == nil {
			cl = &cluster{name: svc, y: float64(row*ch) + float64(ch)/2}
			seen[svc] = cl
			clusters = append(clusters, cl)
		}
		cl.count++
	}
	sort.Slice(clusters, func(i, j int) bool { return clusters[i].y < clusters[j].y })

	// Labels to the right, pushed apart where their rows are close.
	last := -1000.0
	for _, cl := range clusters {
		y := cl.y
		if y < last+minLabelStep {
			y = last + minLabelStep
		}
		last = y
		c.f(`<polyline points="%d,%.1f %d,%.1f %d,%.1f" class="s-lead" fill="none"/>`, plotW+2, cl.y, plotW+10, cl.y, labelX-4, y)
		c.f(`<text x="%d" y="%.1f" class="t-m c-ink">%s <tspan class="c-grant t-b">%d</tspan></text>`, labelX, y+4, cl.name, cl.count)
	}
	return c.done()
}

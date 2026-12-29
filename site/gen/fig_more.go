package main

import (
	"fmt"
	"html/template"
)

// lcg is a small fixed random source, so that a drawn illustration is the same on every build.
type lcg uint64

// rasterModel draws the runs of the scale page's raster once: for each target, the minutes of
// the month at which a run starts. Runs fall on working days between 08:00 and 18:00, and the
// mean number per target and working day is the fact the page states.
func rasterModel(targets int, perDay float64) [][]float64 {
	rnd := lcg(20261229)
	out := make([][]float64, targets)
	for t := range out {
		for d := 0; d < 30; d++ {
			if wd := d % 7; wd == 5 || wd == 6 {
				continue
			}
			for slot := 0; slot < 4; slot++ { // one draw per slot, so the mean is perDay
				if rnd.float() < perDay/4 {
					out[t] = append(out[t], float64(d*1440)+480+rnd.float()*600)
				}
			}
		}
	}
	return out
}

func (r *lcg) float() float64 {
	*r = *r*6364136223846793005 + 1442695040888963407
	return float64(uint64(*r)>>11) / float64(1<<53)
}

// Coverage of the generated catalogs: one bar per provider, to one scale. A type is complete
// when every request the provider's source makes for it is explained by a permission.
func (f *figures) coverage() template.HTML {
	const (
		w, h   = 1200, 260
		x0, x1 = 268.0, 980.0
		max    = 1800.0
	)
	v := f.v
	px := func(n float64) float64 { return x0 + (x1-x0)*n/max }
	rows := []struct {
		name, sub             string
		complete, gaps, empty float64
		y                     float64
	}{
		{"GOOGLE CLOUD", "hashicorp/google v8.12.0", v("gcp_types_complete"), v("gcp_types_with_gaps"), v("gcp_types_empty"), 36},
		{"AWS", "hashicorp/aws v6.66.0", v("aws_types_complete"), v("aws_types_with_gaps"), 0, 100},
		{"AWS, CLOUD CONTROL", "hashicorp/awscc v1.112.0", v("awscc_types_complete"), v("awscc_types_with_gaps"), 0, 164},
	}
	var c canvas
	c.open(w, h, fmt.Sprintf("Three bars. Google Cloud: %s of %s resource types complete. AWS: %s of %s complete. AWS through Cloud Control: %s of %s complete.",
		number(v("gcp_types_complete")), number(v("gcp_types")), number(v("aws_types_complete")), number(v("aws_types")), number(v("awscc_types_complete")), number(v("awscc_types"))))
	c.f(`<defs><pattern id="cov-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" class="s-ink" stroke-width="1.4"/></pattern></defs>`)
	for _, r := range rows {
		c.f(`<text x="0" y="%.0f" class="t-b">%s</text>`, r.y+2, r.name)
		c.f(`<text x="0" y="%.0f" class="t c-ink2">%s</text>`, r.y+20, r.sub)
		x := x0
		c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="26" class="f-ink"/>`, x, r.y-10, px(r.complete)-x0)
		x = px(r.complete)
		if r.gaps > 0 {
			c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="26" fill="url(#cov-hatch)"/>`, x, r.y-10, px(r.gaps)-x0)
			x += px(r.gaps) - x0
		}
		if r.empty > 0 {
			c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="25" fill="none" class="s-ink"/>`, x+0.5, r.y-9.5, px(r.empty)-x0-1)
			x += px(r.empty) - x0
		}
		total := r.complete + r.gaps + r.empty
		c.f(`<text x="%.1f" y="%.0f" class="t"><tspan class="t-b">%s</tspan> of %s complete</text>`, x+12, r.y+8, number(r.complete), number(total))
	}
	axis := 214.0
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, x0, axis, x1, axis)
	for n := 0.0; n <= max; n += 300 {
		c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, px(n), axis, px(n), axis+6)
		c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="middle">%s</text>`, px(n), axis+22, number(n))
	}
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2">resource types</text>`, x0, axis+42)
	// The key, drawn with the marks themselves.
	kx := 500.0
	c.f(`<rect x="%.0f" y="%.0f" width="18" height="10" class="f-ink"/><text x="%.0f" y="%.0f" class="t-s c-ink2">every request explained</text>`, kx, axis+33, kx+26, axis+42)
	c.f(`<rect x="%.0f" y="%.0f" width="18" height="10" fill="url(#cov-hatch)"/><text x="%.0f" y="%.0f" class="t-s c-ink2">some unexplained</text>`, kx+190, axis+33, kx+216, axis+42)
	c.f(`<rect x="%.1f" y="%.1f" width="17" height="9" fill="none" class="s-ink"/><text x="%.0f" y="%.0f" class="t-s c-ink2">nothing found</text>`, kx+340.5, axis+33.5, kx+366, axis+42)
	return c.done()
}

// The ceiling: grants of different sizes over time, all under a line that people set once. The
// part of a request above the line is never in effect. Schematic, not data.
func (f *figures) ceiling() template.HTML {
	const (
		w, h     = 1200, 300
		x0, x1   = 268.0, 1168.0
		base     = 236.0
		ceilingY = 96.0
	)
	var c canvas
	c.open(w, h, "A trace of the deploy identity over time. Each run is a pulse whose height is the size of its grant. A dashed line marks the ceiling. One pulse reaches above it, and that part is marked as never in effect.")
	c.f(`<defs><pattern id="ceil-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" class="s-held" stroke-width="1.8"/></pattern></defs>`)
	c.f(`<text x="0" y="%.0f" class="t-b">CEILING</text>`, ceilingY-2)
	c.f(`<text x="0" y="%.0f" class="t c-ink2">set once, by people</text>`, ceilingY+16)
	c.f(`<text x="0" y="%.0f" class="t-b">DEPLOY IDENTITY</text>`, base-22)
	c.f(`<text x="0" y="%.0f" class="t c-ink2">empty between runs</text>`, base-4)
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink" stroke-dasharray="7 5" stroke-width="1.5"/>`, x0, ceilingY, x1, ceilingY)
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-grant" stroke-width="2"/>`, x0, base, x1, base)
	pulses := []struct{ x, width, height float64 }{
		{x0 + 60, 46, 62}, {x0 + 210, 30, 24}, {x0 + 360, 58, 108}, {x0 + 540, 40, 190}, {x0 + 720, 34, 44}, {x0 + 830, 52, 86},
	}
	for _, p := range pulses {
		top := base - p.height
		if top < ceilingY {
			c.f(`<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="url(#ceil-hatch)"/>`, p.x, top, p.width, ceilingY-top)
			c.f(`<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="none" class="s-held" stroke-dasharray="3 3"/>`, p.x, top, p.width, ceilingY-top)
			c.f(`<text x="%.1f" y="%.1f" class="t c-held">asked for, outside the ceiling:</text>`, p.x+p.width+12, top+14)
			c.f(`<text x="%.1f" y="%.1f" class="t c-held">refused before anyone is asked</text>`, p.x+p.width+12, top+31)
			top = ceilingY
		}
		c.f(`<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" class="f-grant"/>`, p.x, top, p.width, base-top)
	}
	c.f(`<text x="%.1f" y="%.0f" class="t c-grant">one run, one grant</text>`, pulses[0].x, base-pulses[0].height-10)
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, x0, base+30, x1, base+30)
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2">time</text>`, x0, base+50)
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="end">height: how much one grant holds. A sketch, not data.</text>`, x1, base+50)
	return c.done()
}

// An organisation over a month, as a raster. Each row is one target (an account or project that
// a repository deploys to). Left: every identity holds its role the whole month. Right: each
// identity holds something only during its own runs. The right panel is drawn from a model whose
// numbers are in facts.json. It is an illustration, not a measurement.
func (f *figures) raster() template.HTML {
	const (
		w, h    = 1200, 372
		rowH    = 2.0
		panelW  = 500.0
		leftX   = 60.0
		rightX  = 640.0
		top     = 44.0
		days    = 30
		minutes = days * 24 * 60
	)
	targets := len(f.rasterRuns)
	grant := f.v("default_grant_minutes")
	bottom := top + float64(targets)*rowH

	var c canvas
	c.open(w, h, fmt.Sprintf("Two panels of %d rows by thirty days. On the left every row is filled: each deploy identity holds its role all month. On the right the rows are empty except for thin ticks at each run.", targets))
	c.f(`<defs><pattern id="ras-hatch" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="7" class="s-held" stroke-width="2.2"/></pattern></defs>`)

	// Left: standing.
	c.f(`<text x="%.0f" y="26" class="t-b">TODAY</text><text x="%.0f" y="26" class="t c-ink2">every identity holds its role all month</text>`, leftX, leftX+64)
	c.f(`<rect x="%.0f" y="%.0f" width="%.0f" height="%.0f" fill="url(#ras-hatch)"/>`, leftX, top, panelW, bottom-top)
	c.f(`<rect x="%.1f" y="%.1f" width="%.0f" height="%.0f" fill="none" class="s-held"/>`, leftX+0.5, top+0.5, panelW-1, bottom-top-1)

	// Right: one tick per run. Runs fall on working days, between 08:00 and 18:00.
	c.f(`<text x="%.0f" y="26" class="t-b">WITH UPDS</text><text x="%.0f" y="26" class="t c-ink2">each identity holds something only during its runs</text>`, rightX, rightX+92)
	for d := 0; d < days; d++ {
		if wd := d % 7; wd == 5 || wd == 6 {
			c.f(`<rect x="%.2f" y="%.0f" width="%.2f" height="%.0f" class="f-band"/>`, rightX+panelW*float64(d)/days, top, panelW/days, bottom-top)
		}
	}
	tickW := panelW * grant / minutes
	if tickW < 1 {
		tickW = 1 // thinner cannot be drawn. The true width is in the caption.
	}
	for t, row := range f.rasterRuns {
		y := top + float64(t)*rowH
		for _, minute := range row {
			c.f(`<rect x="%.2f" y="%.1f" width="%.2f" height="%.1f" class="f-grant"/>`, rightX+panelW*minute/minutes, y, tickW, rowH)
		}
	}
	c.f(`<rect x="%.1f" y="%.1f" width="%.0f" height="%.0f" fill="none" class="s-rule"/>`, rightX+0.5, top+0.5, panelW-1, bottom-top-1)

	// Axes.
	for _, x := range []float64{leftX, rightX} {
		c.f(`<line x1="%.0f" y1="%.0f" x2="%.0f" y2="%.0f" class="s-ink"/>`, x, bottom+12, x+panelW, bottom+12)
		for d := 0; d <= days; d += 5 {
			tx := x + panelW*float64(d)/days
			c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, tx, bottom+12, tx, bottom+18)
			if d > 0 {
				c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="middle">day %d</text>`, tx, bottom+34, d)
			}
		}
	}
	c.f(`<text x="%.0f" y="%.0f" class="t-s c-ink2" text-anchor="end" transform="rotate(-90 %.0f %.0f)">%d targets</text>`, leftX-14, top, leftX-14, top, targets)
	return c.done()
}

// Three planes: who approves, who grants, who sets the ceiling. One approval service, a grantor
// next to every thing it guards, and ceilings that only the landing zone can change.
func (f *figures) planes() template.HTML {
	const (
		w, h = 1200, 560
	)
	var c canvas
	c.open(w, h, "A diagram in three bands. Top: one approval service that knows people and holds no cloud credentials. Middle: an AWS account, a Google Cloud project and a Kubernetes cluster, each with its own grantor, its deploy identity and a ceiling. Bottom: the landing zone, where people set the ceilings. Runs send permission requests up to the approval service. Each grantor pulls signed grant orders from it.")
	c.f(`<defs><marker id="pl-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="f-ink"/></marker><marker id="pl-arrow-g" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="f-grant"/></marker></defs>`)

	// Band labels at the left, band rules across.
	bands := []struct {
		name, sub1, sub2 string
		y                float64
	}{
		{"APPROVAL", "central: people, groups,", "passkeys. No cloud credentials", 40},
		{"GRANT", "local: one grantor beside", "each thing it guards", 222},
		{"CEILING", "the landing zone:", "changed by people only", 462},
	}
	for i, b := range bands {
		if i > 0 {
			c.f(`<line x1="0" y1="%.0f" x2="%d" y2="%.0f" class="s-rule"/>`, b.y-26, w, b.y-26)
		}
		c.f(`<text x="0" y="%.0f" class="t-b">%s</text>`, b.y, b.name)
		c.f(`<text x="0" y="%.0f" class="t c-ink2">%s</text><text x="0" y="%.0f" class="t c-ink2">%s</text>`, b.y+18, b.sub1, b.y+34, b.sub2)
	}

	// The approval service.
	const sx, sy, sw, sh = 560.0, 44.0, 250.0, 86.0
	c.f(`<rect x="%.1f" y="%.1f" width="%.0f" height="%.0f" fill="none" class="s-ink" stroke-width="1.5"/>`, sx+0.5, sy+0.5, sw, sh)
	c.f(`<text x="%.0f" y="%.0f" class="t-b">APPROVAL SERVICE</text>`, sx+16, sy+26)
	c.f(`<text x="%.0f" y="%.0f" class="t c-ink2">checks who asks</text><text x="%.0f" y="%.0f" class="t c-ink2">derives the list, routes it</text><text x="%.0f" y="%.0f" class="t c-ink2">signs the grant order</text>`, sx+16, sy+44, sx+16, sy+60, sx+16, sy+76)

	// Runs, on the left of the service.
	c.f(`<text x="268" y="%.0f" class="t-b">RUNS</text><text x="268" y="%.0f" class="t c-ink2">of many repositories</text>`, sy+26, sy+44)
	for i := 0; i < 3; i++ {
		c.f(`<rect x="%d" y="%.0f" width="46" height="9" class="f-ink"/>`, 268+i*14, sy+56+float64(i)*13)
	}
	c.f(`<line x1="372" y1="%.0f" x2="%.0f" y2="%.0f" class="s-ink" marker-end="url(#pl-arrow)"/>`, sy+70, sx-6, sy+70)
	c.f(`<text x="386" y="%.0f" class="t">permission request</text><text x="386" y="%.0f" class="t-s c-ink2">the plan and the run's identity</text>`, sy+62, sy+88)

	// Approvers, on the right.
	c.f(`<text x="1010" y="%.0f" class="t-b">APPROVERS</text><text x="1010" y="%.0f" class="t c-ink2">the team that owns</text><text x="1010" y="%.0f" class="t c-ink2">the target</text>`, sy+26, sy+44, sy+60)
	c.f(`<line x1="%.0f" y1="%.0f" x2="1000" y2="%.0f" class="s-ink" marker-start="url(#pl-arrow)" marker-end="url(#pl-arrow)"/>`, sx+sw+8, sy+78, sy+78)
	c.f(`<text x="%.0f" y="%.0f" class="t c-approve">a passkey decision</text>`, sx+sw+22, sy+98)

	// Three things that are guarded, each with ceiling, grantor and deploy identity.
	units := []struct {
		name, grantWith, ceilWith string
		x                         float64
	}{
		{"AWS ACCOUNT", "inline policy with an expiry", "permissions boundary", 268},
		{"GOOGLE CLOUD PROJECT", "custom role, timed binding", "organisation policy", 578},
		{"KUBERNETES CLUSTER", "Role and RoleBinding", "admission policy", 888},
	}
	const uw = 280.0
	for _, u := range units {
		cy := 232.0 // ceiling line
		c.f(`<text x="%.0f" y="214" class="t-b">%s</text>`, u.x+22, u.name)
		c.f(`<line x1="%.0f" y1="%.0f" x2="%.0f" y2="%.0f" class="s-ink" stroke-dasharray="7 5" stroke-width="1.5"/>`, u.x, cy, u.x+uw, cy)
		c.f(`<text x="%.0f" y="%.0f" class="t-s c-ink2" text-anchor="end">ceiling</text>`, u.x+uw, cy-6)
		// The grantor.
		c.f(`<rect x="%.1f" y="%.1f" width="12" height="12" class="f-ink"/>`, u.x, cy+30)
		c.f(`<text x="%.0f" y="%.0f" class="t">grantor</text><text x="%.0f" y="%.0f" class="t-s c-ink2">writes: %s</text><text x="%.0f" y="%.0f" class="t-s c-ink2">cannot become the deploy identity</text>`, u.x+22, cy+41, u.x+22, cy+58, u.grantWith, u.x+22, cy+73)
		// The deploy identity as a trace with one pulse.
		ty := cy + 150
		c.f(`<polyline fill="none" class="s-grant" stroke-width="2" points="%.0f,%.0f %.0f,%.0f %.0f,%.0f %.0f,%.0f %.0f,%.0f %.0f,%.0f"/>`, u.x, ty, u.x+120, ty, u.x+120, ty-34, u.x+170, ty-34, u.x+170, ty, u.x+uw, ty)
		c.f(`<rect x="%.0f" y="%.0f" width="50" height="34" class="f-grant"/>`, u.x+120, ty-34)
		c.f(`<text x="%.0f" y="%.0f" class="t">deploy identity</text><text x="%.0f" y="%.0f" class="t-s c-ink2">holds nothing between runs</text>`, u.x, ty+20, u.x, ty+36)
		// The grant order comes down a shared line and drops to the grantor, which fetches it.
		c.f(`<path d="M%.0f,168 L%.0f,%.0f" fill="none" class="s-grant" stroke-width="1.5" marker-end="url(#pl-arrow-g)"/>`, u.x+6, u.x+6, cy+26)
		// The ceiling is set from below.
		c.f(`<line x1="%.0f" y1="446" x2="%.0f" y2="%.0f" class="s-ink" stroke-dasharray="2 4" marker-end="url(#pl-arrow)"/>`, u.x+uw-8, u.x+uw-8, cy+6)
		c.f(`<text x="%.0f" y="482" class="t">%s</text>`, u.x, u.ceilWith)
		c.f(`<text x="%.0f" y="500" class="t-s c-ink2">stamped when the %s is made</text>`, u.x, map[string]string{"AWS ACCOUNT": "account", "GOOGLE CLOUD PROJECT": "project", "KUBERNETES CLUSTER": "cluster"}[u.name])
	}
	// The shared line of grant orders, from the service down and across to every grantor.
	c.f(`<path d="M%.0f,%.0f L%.0f,168 M274,168 L894,168" fill="none" class="s-grant" stroke-width="1.5"/>`, sx+sw/2, sy+sh+2, sx+sw/2)
	c.f(`<text x="%.0f" y="160" class="t c-grant">grant order, signed. Each grantor fetches its own.</text>`, sx+sw/2+14)
	return c.done()
}

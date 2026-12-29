package main

import (
	"fmt"
	"html/template"
)

// One run as a timing diagram: who does what, minute by minute, and what the deploy identity
// holds while they do it. The minutes are an example. What is real is the order, the size of the
// grant and the expiry that ends it if nothing else does.
func (f *figures) run() template.HTML {
	const (
		w, h   = 1200, 452
		x0     = 232.0  // minute 0
		perMin = 68.0   // drawn width of one minute
		last   = 12.0   // the axis is continuous up to this minute
		xBreak = 1088.0 // where the axis jumps to the expiry
		xEnd   = 1168.0 // the expiry
	)
	grant := f.facts["default_grant_minutes"].Value
	needed := number(f.facts["example_needed"].Value)
	reads := number(f.facts["example_plan_reads"].Value)
	const (
		tPlan, tAsk, tApprove, tInEffect, tDone = 0.4, 2.0, 5.0, 5.9, 11.0
	)
	expiry := tApprove + grant
	px := func(min float64) float64 { return x0 + perMin*min }

	lanes := []struct {
		name, sub string
		y         float64
	}{
		{"PIPELINE", "runs Terraform", 58},
		{"APPROVER", "a person, on a phone", 138},
		{"APPROVAL SERVICE", "runs no Terraform", 218},
		{"DEPLOY IDENTITY", "what it holds", 322},
	}

	var c canvas
	c.open(w, h, fmt.Sprintf("A timing diagram of one run. The pipeline plans, asks, waits and applies. A person approves at minute five. The deploy identity holds %s permissions from the approval until the apply is done at minute eleven, and nothing before or after.", needed))
	c.f(`<defs><pattern id="run-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" class="s-grant" stroke-width="1.6"/></pattern></defs>`)

	// The three moments that tie the lanes together.
	for _, t := range []float64{tAsk, tApprove, tDone} {
		c.f(`<line x1="%.1f" y1="30" x2="%.1f" y2="372" class="s-rule" stroke-dasharray="3 4"/>`, px(t), px(t))
	}
	for _, l := range lanes {
		c.f(`<text x="0" y="%.0f" class="t-b">%s</text>`, l.y-6, l.name)
		c.f(`<text x="0" y="%.0f" class="t c-ink2">%s</text>`, l.y+12, l.sub)
	}

	// Pipeline: plan, wait, apply.
	y := lanes[0].y
	bar := func(from, to float64, class string) {
		c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="14" class="%s"/>`, px(from), y-7, px(to)-px(from), class)
	}
	bar(0, tAsk, "f-ink")
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink" stroke-dasharray="2 5"/>`, px(tAsk), y, px(tInEffect), y)
	bar(tInEffect, tDone, "f-ink")
	c.f(`<text x="%.1f" y="%.0f" class="t">plan</text>`, px(0), y-14)
	c.f(`<text x="%.1f" y="%.0f" class="t c-ink2">waits, holding nothing</text>`, px(tAsk)+8, y-14)
	c.f(`<text x="%.1f" y="%.0f" class="t">apply</text>`, px(tInEffect), y-14)
	c.f(`<text x="%.1f" y="%.0f" class="t">done</text>`, px(tDone)+8, y+4)

	// Approver: the link arrives, the decision.
	y = lanes[1].y
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-rule"/>`, px(0), y, px(last), y)
	c.f(`<circle cx="%.1f" cy="%.0f" r="3.5" class="f-ground s-ink"/>`, px(tAsk), y)
	c.f(`<text x="%.1f" y="%.0f" class="t c-ink2">gets the list: every permission and why</text>`, px(tAsk)+10, y-10)
	c.f(`<circle cx="%.1f" cy="%.0f" r="5.5" class="f-approve"/>`, px(tApprove), y)
	c.f(`<text x="%.1f" y="%.0f" class="t c-approve">approves with a passkey</text>`, px(tApprove)+12, y+18)

	// Approval service: checks, writes, removes.
	y = lanes[2].y
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-rule"/>`, px(0), y, px(last), y)
	for _, e := range []struct {
		t     float64
		label string
		dy    float64
	}{
		{tAsk, "checks who asks, derives the list itself", -10},
		{tApprove, "writes the grant", 20},
		{tDone, "removes it", -10},
	} {
		c.f(`<rect x="%.1f" y="%.0f" width="7" height="7" class="f-ink"/>`, px(e.t)-3.5, y-3.5)
		c.f(`<text x="%.1f" y="%.0f" class="t">%s</text>`, px(e.t)+10, y+e.dy, e.label)
	}

	// Deploy identity: the trace.
	lo, hi := lanes[3].y+26, lanes[3].y-26
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="end">1</text>`, x0-10, hi+4)
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="end">0</text>`, x0-10, lo+4)
	// Reads for the plan.
	c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="%.0f" fill="url(#run-hatch)"/>`, px(tPlan), hi+18, px(tAsk)-px(tPlan), lo-hi-18)
	// The grant, from when it is in effect until the run is done.
	c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="%.0f" class="f-grant"/>`, px(tInEffect), hi, px(tDone)-px(tInEffect), lo-hi)
	// The outline of the trace.
	c.f(`<polyline fill="none" class="s-grant" stroke-width="2" points="%.1f,%.0f %.1f,%.0f %.1f,%.0f %.1f,%.0f %.1f,%.0f %.1f,%.0f %.1f,%.0f %.1f,%.0f %.1f,%.0f %.1f,%.0f"/>`,
		px(0), lo, px(tPlan), lo, px(tPlan), hi+18, px(tAsk), hi+18, px(tAsk), lo,
		px(tInEffect), lo, px(tInEffect), hi, px(tDone), hi, px(tDone), lo, xBreak-14, lo)
	// What would have happened without "done": the grant runs to its expiry.
	c.f(`<polyline fill="none" class="s-grant" stroke-width="1.2" stroke-dasharray="4 4" points="%.1f,%.0f %.1f,%.0f"/>`, px(tDone), hi, xBreak-14, hi)
	c.f(`<polyline fill="none" class="s-grant" stroke-width="1.2" stroke-dasharray="4 4" points="%.1f,%.0f %.1f,%.0f %.1f,%.0f"/>`, xBreak+14, hi, xEnd, hi, xEnd, lo)
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-grant" stroke-width="2"/>`, xBreak+14, lo, xEnd+16, lo)
	c.f(`<text x="%.1f" y="%.0f" class="t c-grant">%s reads</text>`, px(tPlan), hi+10, reads)
	c.f(`<text x="%.1f" y="%.0f" class="t c-grant">for the plan</text>`, px(tPlan), lo+18)
	c.f(`<text x="%.1f" y="%.0f" class="t-b c-grant">%s permissions</text>`, px(tInEffect), hi-10, needed)
	c.f(`<text x="%.1f" y="%.0f" class="t c-ink2" text-anchor="end">if the run dies, the grant</text>`, xEnd, hi-26)
	c.f(`<text x="%.1f" y="%.0f" class="t c-ink2" text-anchor="end">ends here by itself</text>`, xEnd, hi-10)

	// The axis, with a break before the expiry.
	axis := 392.0
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, px(0), axis, xBreak-14, axis)
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, xBreak+14, axis, xEnd+16, axis)
	for _, bx := range []float64{xBreak - 14, xBreak + 6} {
		c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, bx, axis+7, bx+8, axis-7)
	}
	for m := 0; m <= int(last); m++ {
		x := px(float64(m))
		c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, x, axis, x, axis+6)
		if m%2 == 0 {
			c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="middle">%d</text>`, x, axis+22, m)
		}
	}
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, xEnd, axis, xEnd, axis+6)
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="middle">%s</text>`, xEnd, axis+22, number(expiry))
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2">minutes since the run started</text>`, px(0), axis+46)
	return c.done()
}

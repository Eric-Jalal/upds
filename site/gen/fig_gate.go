package main

import "html/template"

// The same run twice on one time axis. Above, one job plans, waits for the approval on its
// runner, and applies. Below, with a gate: the job that plans ends when it has asked, GitHub
// holds the job that applies and starts no runner for it, and that job starts when the approval
// service says the grant is made.
//
// The minutes are an example, the same as in the figure of one run. What is real is the order,
// who tells whom, and that nothing runs between the request and the grant.
func (f *figures) gate() template.HTML {
	const (
		w, h   = 1200, 520
		x0     = 232.0 // minute 0
		perMin = 68.0  // drawn width of one minute
		last   = 13.0  // the axis ends here
		// One job: it plans, asks, waits and applies.
		tAsk, tInEffect, tOneDone = 2.0, 5.9, 11.0
		// With a gate.
		tPlanEnds = 2.3  // the job that plans has asked and sent the plan
		tHeld     = 2.6  // GitHub holds the job that applies and asks about it
		tApprove  = 5.0  // a person approves
		tStart    = 6.4  // a runner has picked the job up
		tDone     = 11.5 // the apply is done and the grant is taken away
	)
	px := func(min float64) float64 { return x0 + perMin*min }
	var c canvas
	c.open(w, h, "Two ways to run one deployment, on one time axis. Above, one job plans, waits for the approval on its runner, and applies. Below, with a gate: the job that plans ends after it has asked. GitHub holds the job that applies and starts no runner. A person approves, the approval service writes the grant and tells GitHub, and only then the job that applies starts. It takes the request and the saved plan over from the approval service.")
	c.f(`<defs><pattern id="gate-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" class="s-ink" stroke-width="1.4"/></pattern></defs>`)

	bar := func(y, from, to float64, class string) {
		c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="14" class="%s"/>`, px(from), y-7, px(to)-px(from), class)
	}
	lane := func(y float64, name, sub string) {
		c.f(`<text x="0" y="%.0f" class="t-b">%s</text>`, y-6, name)
		c.f(`<text x="0" y="%.0f" class="t c-ink2">%s</text>`, y+12, sub)
	}

	// One job that waits itself.
	y := 52.0
	lane(y, "ONE JOB", "waits itself")
	bar(y, 0, tAsk, "f-ink")
	c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="14" fill="url(#gate-hatch)"/>`, px(tAsk), y-7, px(tInEffect)-px(tAsk))
	c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="14" fill="none" class="s-ink"/>`, px(tAsk), y-7, px(tInEffect)-px(tAsk))
	bar(y, tInEffect, tOneDone, "f-ink")
	c.f(`<text x="%.1f" y="%.0f" class="t">plan</text>`, px(0), y-14)
	c.f(`<text x="%.1f" y="%.0f" class="t">a runner waits for the approval</text>`, px(tAsk)+8, y-14)
	c.f(`<text x="%.1f" y="%.0f" class="t">apply</text>`, px(tInEffect)+8, y-14)

	c.f(`<line x1="0" y1="92" x2="%d" y2="92" class="s-rule"/>`, w)
	c.f(`<text x="0" y="120" class="t-b">WITH A GATE</text>`)
	c.f(`<text x="%.1f" y="120" class="t c-ink2">two jobs, and nothing runs between the request and the grant</text>`, px(0))

	// The moments that tie the lanes together.
	for _, t := range []float64{tAsk, tApprove, tInEffect} {
		c.f(`<line x1="%.1f" y1="136" x2="%.1f" y2="436" class="s-rule" stroke-dasharray="3 4"/>`, px(t), px(t))
	}

	// The job that plans.
	y = 164
	lane(y, "JOB THAT PLANS", "outside the environment")
	bar(y, 0, tPlanEnds, "f-ink")
	c.f(`<text x="%.1f" y="%.0f" class="t">plan</text>`, px(0), y-14)
	c.f(`<text x="%.1f" y="%.0f" class="t">asks, sends the plan, and ends</text>`, px(tPlanEnds)+10, y+4)

	// GitHub.
	y = 228
	lane(y, "GITHUB", "holds the job that applies")
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink" stroke-dasharray="2 5"/>`, px(tHeld), y, px(tInEffect), y)
	c.f(`<circle cx="%.1f" cy="%.0f" r="4" class="f-ground s-ink"/>`, px(tHeld), y)
	c.f(`<rect x="%.1f" y="%.1f" width="7" height="7" class="f-ink"/>`, px(tInEffect)-3.5, y-3.5)
	c.f(`<text x="%.1f" y="%.0f" class="t">asks about the job. No runner is started</text>`, px(tHeld)+10, y-12)
	c.f(`<text x="%.1f" y="%.0f" class="t">starts the job</text>`, px(tInEffect)+10, y+18)

	// The approver.
	y = 292
	lane(y, "APPROVER", "a person, on a phone")
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-rule"/>`, px(0), y, px(last), y)
	c.f(`<circle cx="%.1f" cy="%.0f" r="3.5" class="f-ground s-ink"/>`, px(tAsk), y)
	c.f(`<text x="%.1f" y="%.0f" class="t c-ink2">gets the list</text>`, px(tAsk)+10, y-10)
	c.f(`<circle cx="%.1f" cy="%.0f" r="5.5" class="f-approve"/>`, px(tApprove), y)
	c.f(`<text x="%.1f" y="%.0f" class="t c-approve">approves with a passkey</text>`, px(tApprove)+12, y+18)

	// The approval service.
	y = 356
	lane(y, "APPROVAL SERVICE", "runs no Terraform")
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-rule"/>`, px(0), y, px(last), y)
	for _, e := range []struct {
		t     float64
		label string
		dy    float64
	}{
		{tAsk, "keeps the plan, sealed", -10},
		{tInEffect, "the grant is made: tells GitHub", -10},
		{tStart, "hands the request and the plan over", 20},
		{tDone, "removes the grant", -10},
	} {
		c.f(`<rect x="%.1f" y="%.1f" width="7" height="7" class="f-ink"/>`, px(e.t)-3.5, y-3.5)
		c.f(`<text x="%.1f" y="%.0f" class="t">%s</text>`, px(e.t)+10, y+e.dy, e.label)
	}

	// The job that applies.
	y = 420
	lane(y, "JOB THAT APPLIES", "inside the environment")
	bar(y, tStart, tDone, "f-ink")
	c.f(`<text x="%.1f" y="%.0f" class="t">takes the request over, applies, ends the grant</text>`, px(tStart), y-14)
	c.f(`<text x="%.1f" y="%.0f" class="t c-ink2" text-anchor="end">not started yet</text>`, px(tStart)-12, y+4)

	// The axis.
	axis := 462.0
	c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, px(0), axis, px(last), axis)
	for m := 0; m <= int(last); m++ {
		x := px(float64(m))
		c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink"/>`, x, axis, x, axis+6)
		if m%2 == 0 {
			c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2" text-anchor="middle">%d</text>`, x, axis+22, m)
		}
	}
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2">minutes since the run started</text>`, px(0), axis+46)
	return c.done()
}

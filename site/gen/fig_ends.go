package main

import (
	"fmt"
	"html/template"
)

// A server that runs Terraform for many pull requests holds its role's rights whether or not
// anything runs. With the wrapper (upds run), it holds a grant only while an apply runs, and the
// grant ends whichever way the apply ends. The figure shows the role at rest today, and below
// it the four ways an apply can end, on one time axis.
//
// The minutes are an example. What is real is who ends the grant in each case, and the expiry
// that ends it where nobody is left to.
func (f *figures) ends() template.HTML {
	const (
		w, h   = 1200, 474
		x0     = 262.0  // minute 0: the approval
		perMin = 64.0   // drawn width of one minute
		last   = 12.0   // the axis is continuous up to this minute
		xBreak = 1088.0 // where the axis jumps to the expiry
		xEnd   = 1168.0 // the expiry
		tGrant = 0.9    // the grant is in effect
		tStart = 1.2    // the apply starts
	)
	expiry := f.v("default_grant_minutes")
	px := func(min float64) float64 { return x0 + perMin*min }

	var c canvas
	c.open(w, h, fmt.Sprintf("Five strips on one time axis. First the role of a Terraform server as it is today: it holds its policies at all times. Then four applies run through the wrapper. One succeeds, one fails, one is told to stop, and in each of these the wrapper ends the grant when the apply ends. In the last the server is killed, and the grant ends by itself at its expiry after %s minutes.", number(expiry)))
	c.f(`<defs><pattern id="ends-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" class="s-grant" stroke-width="1.6"/></pattern></defs>`)

	// The role today: its policies, at all times.
	y := 44.0
	c.f(`<text x="0" y="%.0f" class="t-b">THE SERVER'S ROLE TODAY</text>`, y-6)
	c.f(`<text x="0" y="%.0f" class="t c-ink2">what it holds</text>`, y+12)
	c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="16" class="f-held"/>`, px(0), y-8, xBreak-14-px(0))
	c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="16" class="f-held"/>`, xBreak+14, y-8, xEnd+16-(xBreak+14))
	c.f(`<text x="%.1f" y="%.0f" class="t c-held">its policies, whether or not anything runs</text>`, px(0), y-16)

	c.f(`<line x1="0" y1="86" x2="%d" y2="86" class="s-rule"/>`, w)
	c.f(`<text x="0" y="112" class="t-b">THROUGH THE WRAPPER</text>`)
	c.f(`<text x="%.1f" y="112" class="t c-ink2">the same role holds a grant while an apply runs. Four ways an apply ends:</text>`, px(0))

	rows := []struct {
		name, sub string
		end       float64 // when Terraform stops
		mark      string  // what is said at that moment
		signal    float64 // when a signal arrives, 0 for none
		signalIs  string
		killed    bool
		by        string // who ends the grant
	}{
		{"IT SUCCEEDS", "Terraform exits with 0", 7.0, "exit 0", 0, "", false, "the wrapper ends the grant"},
		{"IT FAILS", "Terraform exits with 1", 4.0, "exit 1", 0, "", false, "the wrapper ends the grant, then reports the failure"},
		{"THE SERVER IS TOLD TO STOP", "a signal, handed on once", 5.4, "Terraform finishes its write", 4.4, "SIGTERM", false, "the wrapper ends the grant before it exits"},
		{"THE SERVER IS KILLED", "nothing is left running", 3.2, "", 3.2, "SIGKILL", true, ""},
	}
	// The moment the grant is in effect ties the four together.
	c.f(`<line x1="%.1f" y1="126" x2="%.1f" y2="418" class="s-rule" stroke-dasharray="3 4"/>`, px(tGrant), px(tGrant))
	for i, r := range rows {
		y = 160 + 72*float64(i)
		c.f(`<text x="0" y="%.0f" class="t-b">%s</text>`, y-6, r.name)
		c.f(`<text x="0" y="%.0f" class="t c-ink2">%s</text>`, y+12, r.sub)
		c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-rule"/>`, px(0), y+15, px(last), y+15)
		// Terraform, above. The grant, below.
		c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="7" class="f-ink"/>`, px(tStart), y-16, px(r.end)-px(tStart))
		if r.signal > 0 {
			c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-ink" stroke-width="1.6"/>`, px(r.signal), y-30, px(r.signal), y-9)
			anchor, dx := "end", -6.0
			if r.killed {
				anchor, dx = "start", 8
			}
			c.f(`<text x="%.1f" y="%.0f" class="t-b" text-anchor="%s">%s</text>`, px(r.signal)+dx, y-22, anchor, r.signalIs)
		}
		if r.mark != "" {
			c.f(`<text x="%.1f" y="%.0f" class="t">%s</text>`, px(r.end)+8, y-9, r.mark)
		}
		if !r.killed {
			gEnd := r.end + 0.25
			c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="16" class="f-grant"/>`, px(tGrant), y-2, px(gEnd)-px(tGrant))
			c.f(`<text x="%.1f" y="%.0f" class="t c-grant">%s</text>`, px(gEnd)+8, y+10, r.by)
			continue
		}
		// Killed: the grant is held until the kill, and then left behind until its expiry.
		c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="16" class="f-grant"/>`, px(tGrant), y-2, px(r.end)-px(tGrant))
		c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="16" fill="url(#ends-hatch)"/>`, px(r.end), y-2, xBreak-14-px(r.end))
		c.f(`<rect x="%.1f" y="%.0f" width="%.1f" height="16" fill="url(#ends-hatch)"/>`, xBreak+14, y-2, xEnd-(xBreak+14))
		c.f(`<line x1="%.1f" y1="%.0f" x2="%.1f" y2="%.0f" class="s-grant" stroke-width="2"/>`, xEnd, y-8, xEnd, y+20)
		c.f(`<text x="%.1f" y="%.0f" class="t c-grant">left behind: nobody is there to end it</text>`, px(r.end)+8, y+32)
		c.f(`<text x="%.1f" y="%.0f" class="t-b c-grant" text-anchor="end">it ends by itself</text>`, xEnd-8, y-14)
	}
	c.f(`<text x="%.1f" y="134" class="t c-ink2">approved, grant in effect</text>`, px(tGrant)+8)

	// The axis, with a break before the expiry.
	axis := 430.0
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
	c.f(`<text x="%.1f" y="%.0f" class="t-s c-ink2">minutes since the approval</text>`, px(0), axis+42)
	return c.done()
}

// Package doctor reads a real setup and says whether it keeps the rules of zero standing rights:
// the deploy identity holds nothing between runs, only the pipeline can become it, a ceiling
// stands above it, the grantor cannot use what it grants, and every grant ends by itself.
//
// It only reads. It judges what it can see and says what it could not see, and it never reports
// a rule as kept when it could not check it.
package doctor

import (
	"fmt"
	"io"
	"strings"
)

// Statuses of a check.
const (
	OK      = "ok"      // the rule is kept, as far as the platform shows
	Fail    = "fail"    // the rule is broken
	Warn    = "warn"    // not broken, and weaker than it should be
	Unknown = "unknown" // could not be judged from here
)

// The parts of a setup, in the order a report shows them.
const (
	PartEmpty   = "The deploy identity holds nothing between runs"
	PartBecome  = "Only the pipeline can become the deploy identity"
	PartCeiling = "A ceiling that people set"
	PartGrantor = "The grantor cannot use what it grants"
	PartEnds    = "Every grant ends by itself"
	PartOneRun  = "A grant belongs to one run"
)

// Parts are the parts of a setup, in the order a report shows them.
var Parts = []string{PartEmpty, PartBecome, PartCeiling, PartGrantor, PartEnds, PartOneRun}

// Check is one thing the doctor looked at.
type Check struct {
	Part   string `json:"part"`
	Status string `json:"status"`
	// What was found, in one sentence.
	What string `json:"what"`
	// Fix says what to change, when something should change.
	Fix string `json:"fix,omitempty"`
}

// Report is what the doctor found in one setup.
type Report struct {
	Platform string  `json:"platform"`
	Subject  string  `json:"subject"`
	Checks   []Check `json:"checks"`
	// NotSeen lists what the platform does not show from where the doctor stood.
	NotSeen []string `json:"not_seen,omitempty"`
}

func (r *Report) add(part, status, what, fix string) {
	r.Checks = append(r.Checks, Check{Part: part, Status: status, What: what, Fix: fix})
}

func (r *Report) ok(part, format string, args ...any) {
	r.add(part, OK, fmt.Sprintf(format, args...), "")
}

func (r *Report) fail(part, fix, format string, args ...any) {
	r.add(part, Fail, fmt.Sprintf(format, args...), fix)
}

func (r *Report) warn(part, fix, format string, args ...any) {
	r.add(part, Warn, fmt.Sprintf(format, args...), fix)
}

func (r *Report) unknown(part, format string, args ...any) {
	r.add(part, Unknown, fmt.Sprintf(format, args...), "")
}

// Count returns how many checks have the status.
func (r *Report) Count(status string) int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == status {
			n++
		}
	}
	return n
}

// Healthy reports whether no rule is broken.
func (r *Report) Healthy() bool { return r.Count(Fail) == 0 }

var marks = map[string]string{OK: "ok  ", Fail: "FAIL", Warn: "warn", Unknown: "?   "}

// Write prints the report as text, part by part.
func (r *Report) Write(w io.Writer) {
	fmt.Fprintf(w, "%s: %s\n", r.Platform, r.Subject)
	for _, part := range Parts {
		var of []Check
		for _, c := range r.Checks {
			if c.Part == part {
				of = append(of, c)
			}
		}
		if len(of) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", part)
		for _, c := range of {
			fmt.Fprintf(w, "  %s  %s\n", marks[c.Status], c.What)
			if c.Fix != "" {
				fmt.Fprintf(w, "        Fix: %s\n", c.Fix)
			}
		}
	}
	if len(r.NotSeen) > 0 {
		fmt.Fprintf(w, "\nNot seen from here\n")
		for _, n := range r.NotSeen {
			fmt.Fprintf(w, "  %s\n", n)
		}
	}
	fmt.Fprintf(w, "\n%s\n", r.Summary())
}

// Summary is the last line of a report.
func (r *Report) Summary() string {
	var out []string
	for _, s := range []struct{ status, text string }{
		{OK, "kept"}, {Fail, "broken"}, {Warn, "weak"}, {Unknown, "not judged"},
	} {
		if n := r.Count(s.status); n > 0 {
			out = append(out, fmt.Sprintf("%d %s", n, s.text))
		}
	}
	return strings.Join(out, ", ")
}

func list(items []string) string {
	const most = 6
	if len(items) <= most {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:most], ", "), len(items)-most)
}

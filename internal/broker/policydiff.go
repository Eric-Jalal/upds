package broker

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
)

// PolicyNote is one change of a policy proposal in words. Weakens marks a change that lets more
// people approve, more pipelines ask, more permissions be granted, grants last longer or go
// somewhere else: what an admin should read twice.
type PolicyNote struct {
	Text    string `json:"text"`
	Weakens bool   `json:"weakens,omitempty"`
}

type notes []PolicyNote

func (n *notes) add(weakens bool, format string, a ...any) {
	*n = append(*n, PolicyNote{Text: fmt.Sprintf(format, a...), Weakens: weakens})
}

// policyNotes describes the changes from one policy to the next.
func policyNotes(old, next *Policy) []PolicyNote {
	var n notes
	approverNotes(&n, old, next)
	adminNotes(&n, old.Admins, next.Admins)
	oldT := map[string]*Target{}
	for _, t := range old.Targets {
		oldT[t.Name] = t
	}
	for _, t := range next.Targets {
		if o := oldT[t.Name]; o != nil {
			targetNotes(&n, o, t)
			delete(oldT, t.Name)
			continue
		}
		n.add(true, "target %s added: %s, %d approval(s), claims %s%s%s", t.Name, where(t), t.Approvals, claimsText(t.Claims), repeatText(t), gateText(t))
	}
	for _, name := range slices.Sorted(maps.Keys(oldT)) {
		n.add(false, "target %s removed; grants it made are still taken away when they end", name)
	}
	if len(n) == 0 {
		n.add(false, "no change in effect: only the text (comments, order or spacing) differs")
	}
	return n
}

func approverNotes(n *notes, old, next *Policy) {
	before := map[string]ApproverConfig{}
	for _, a := range old.Approvers {
		before[a.Name] = a
	}
	for _, a := range next.Approvers {
		o, ok := before[a.Name]
		switch {
		case !ok:
			n.add(true, "approver %s added (login %s)", a.Name, orNone(a.Login))
		case o.Login != a.Login:
			n.add(true, "approver %s: login %s → %s", a.Name, orNone(o.Login), orNone(a.Login))
		}
		if ok && o.GitHubID != a.GitHubID {
			n.add(a.GitHubID != 0, "approver %s: github_id %d → %d (who may enroll as them by signing in)", a.Name, o.GitHubID, a.GitHubID)
		}
		delete(before, a.Name)
	}
	for _, name := range slices.Sorted(maps.Keys(before)) {
		n.add(false, "approver %s removed: their approvals stop counting at once", name)
	}
	for _, team := range minus(next.Teams, old.Teams) {
		n.add(true, "approver team %s added: every member of it is an approver (wherever the policy allows every approver)", team)
	}
	for _, team := range minus(old.Teams, next.Teams) {
		n.add(false, "approver team %s removed: its members' approvals stop counting at once", team)
	}
}

func adminNotes(n *notes, old, next *Admins) {
	if old == nil {
		old = &Admins{}
	}
	if next == nil {
		next = &Admins{}
	}
	listNotes(n, "admins", old.Approvers, next.Approvers)
	if next.Approvals != old.Approvals {
		n.add(next.Approvals < old.Approvals, "admins: approvals per change %d → %d", old.Approvals, next.Approvals)
	}
	claimNotes(n, "admins: proposers", old.Proposers, next.Proposers)
}

// listNotes compares name lists where empty means everyone.
func listNotes(n *notes, what string, old, next []string) {
	switch {
	case len(old) == 0 && len(next) == 0:
	case len(next) == 0:
		n.add(true, "%s: every approver now (was %s)", what, strings.Join(old, ", "))
	case len(old) == 0:
		n.add(false, "%s: only %s now (was every approver)", what, strings.Join(next, ", "))
	default:
		if added := minus(next, old); len(added) > 0 {
			n.add(true, "%s: %s added", what, strings.Join(added, ", "))
		}
		if removed := minus(old, next); len(removed) > 0 {
			n.add(false, "%s: %s removed", what, strings.Join(removed, ", "))
		}
	}
}

func claimNotes(n *notes, what string, old, next map[string]string) {
	for _, k := range slices.Sorted(maps.Keys(union(old, next))) {
		o, inOld := old[k]
		x, inNext := next[k]
		switch {
		case !inOld:
			n.add(false, "%s: also requires %s = %s", what, k, x)
		case !inNext:
			n.add(true, "%s: no longer requires %s (was %s)", what, k, o)
		case o != x:
			n.add(true, "%s: %s %s → %s", what, k, o, x)
		}
	}
}

func targetNotes(n *notes, o, t *Target) {
	name := "target " + t.Name
	if w, x := where(o), where(t); w != x {
		n.add(true, "%s: grants go to %s (was %s)", name, x, w)
	}
	claimNotes(n, name+": claims", o.Claims, t.Claims)
	if t.TTL != o.TTL {
		n.add(t.TTL > o.TTL, "%s: ttl %s → %s", name, time.Duration(o.TTL), time.Duration(t.TTL))
	}
	if t.MaxTTL != o.MaxTTL {
		n.add(t.MaxTTL > o.MaxTTL, "%s: max_ttl %s → %s", name, time.Duration(o.MaxTTL), time.Duration(t.MaxTTL))
	}
	if added := minus(t.Extra, o.Extra); len(added) > 0 {
		n.add(true, "%s: every grant also carries %s", name, strings.Join(added, ", "))
	}
	if removed := minus(o.Extra, t.Extra); len(removed) > 0 {
		n.add(false, "%s: grants no longer carry %s", name, strings.Join(removed, ", "))
	}
	ceilingNotes(n, name, o.Ceiling, t.Ceiling)
	grantorNotes(n, name, o.Grantor, t.Grantor)
	listNotes(n, name+": approvers", o.Approvers, t.Approvers)
	if t.Approvals != o.Approvals {
		n.add(t.Approvals < o.Approvals, "%s: approvals %d → %d", name, o.Approvals, t.Approvals)
	}
	if t.ApprovalsRisky != o.ApprovalsRisky {
		n.add(t.ApprovalsRisky < o.ApprovalsRisky, "%s: approvals_risky %d → %d", name, o.ApprovalsRisky, t.ApprovalsRisky)
	}
	for _, f := range []struct {
		field     string
		was, now  bool
		weakensOn bool // the value that weakens
	}{
		{"distinct_approver", o.DistinctApprover, t.DistinctApprover, false},
		{"deny_risky", o.DenyRisky, t.DenyRisky, false},
		{"fail_closed", o.FailClosed, t.FailClosed, false},
		{"require_lock", o.RequireLock, t.RequireLock, false},
	} {
		if f.was != f.now {
			n.add(f.now == f.weakensOn, "%s: %s %t → %t", name, f.field, f.was, f.now)
		}
	}
	if t.PlanReads != o.PlanReads {
		n.add(t.PlanReads == "auto", "%s: plan_reads %s → %s", name, o.PlanReads, t.PlanReads)
	}
	if t.RepeatWithin != o.RepeatWithin {
		// A longer time lets more requests through without a person.
		n.add(t.RepeatWithin > o.RepeatWithin, "%s: repeat_within %s → %s", name, orOff(o.RepeatWithin), orOff(t.RepeatWithin))
	}
	// A gate decides where the job waits, not what is granted or who approves: with it GitHub
	// holds the job, without it the job waits on a runner. Neither loosens the policy.
	if was, now := gateOf(o), gateOf(t); was != now {
		n.add(false, "%s: gate %s → %s", name, was, now)
	}
	if t.Tool != o.Tool {
		n.add(false, "%s: tool %s → %s", name, o.Tool, t.Tool)
	}
	if t.Slots != o.Slots {
		n.add(false, "%s: slots %d → %d", name, o.Slots, t.Slots)
	}
}

// ceilingNotes describes a change to a target's ceiling. Whatever lets more through loosens the
// policy: taking the ceiling away, a new allow pattern, a deny pattern gone, and the first allow
// list being dropped. Whatever lets less through does not.
func ceilingNotes(n *notes, name string, old, next *Ceiling) {
	switch {
	case old == nil && next == nil:
		return
	case next == nil:
		n.add(true, "%s: the ceiling is removed: anything a plan needs can be asked for", name)
		return
	case old == nil:
		n.add(false, "%s: a ceiling is set (allow: %s, deny: %s)", name, orAnything(next.Allow), orNone(strings.Join(next.Deny, ", ")))
		return
	}
	switch {
	case len(old.Allow) > 0 && len(next.Allow) == 0:
		n.add(true, "%s: the ceiling no longer has an allow list: everything not denied can be asked for", name)
	case len(old.Allow) == 0 && len(next.Allow) > 0:
		n.add(false, "%s: the ceiling allows only %s now", name, strings.Join(next.Allow, ", "))
	default:
		if added := minus(next.Allow, old.Allow); len(added) > 0 {
			n.add(true, "%s: the ceiling also allows %s", name, strings.Join(added, ", "))
		}
		if removed := minus(old.Allow, next.Allow); len(removed) > 0 {
			n.add(false, "%s: the ceiling no longer allows %s", name, strings.Join(removed, ", "))
		}
	}
	if removed := minus(old.Deny, next.Deny); len(removed) > 0 {
		n.add(true, "%s: the ceiling no longer denies %s", name, strings.Join(removed, ", "))
	}
	if added := minus(next.Deny, old.Deny); len(added) > 0 {
		n.add(false, "%s: the ceiling also denies %s", name, strings.Join(added, ", "))
	}
}

func orAnything(patterns []string) string {
	if len(patterns) == 0 {
		return "anything"
	}
	return strings.Join(patterns, ", ")
}

// where says where a target's grants go.
func where(t *Target) string {
	// By the target's platform, and not by which block is there: a block left over from another
	// platform must not hide a change of where grants go.
	switch {
	case t.Platform == "gcp" && t.GCP != nil:
		return fmt.Sprintf("%s in project %s (role %s)", t.GCP.Member, t.GCP.Project, t.GCP.RoleID)
	case t.Platform == "aws" && t.AWS != nil:
		return fmt.Sprintf("AWS role %s (policy %s)", t.AWS.Role, t.AWS.PolicyName)
	case t.Platform == "kubernetes" && t.Kubernetes != nil:
		return fmt.Sprintf("Kubernetes subject %s", t.Kubernetes.Subject)
	}
	return t.Platform
}

func claimsText(c map[string]string) string {
	parts := make([]string, 0, len(c))
	for _, k := range slices.Sorted(maps.Keys(c)) {
		parts = append(parts, k+" = "+c[k])
	}
	return strings.Join(parts, ", ")
}

// repeatText says, for a target that is new, that it lets requests through without a person.
func repeatText(t *Target) string {
	if t.RepeatWithin == 0 {
		return ""
	}
	return fmt.Sprintf(", and no person is asked for what people approved within the last %s (repeat_within)", time.Duration(t.RepeatWithin))
}

// orOff writes a length of time, or "off" for none.
func orOff(d Duration) string {
	if d == 0 {
		return "off"
	}
	return time.Duration(d).String()
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func minus(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func union(a, b map[string]string) map[string]string {
	out := maps.Clone(a)
	if out == nil {
		out = map[string]string{}
	}
	maps.Copy(out, b)
	return out
}

// DiffLine is a line of the text comparison: Op is " " kept, "-" removed, "+" added, or "~" for
// unchanged lines left out (Text says how many).
type DiffLine struct {
	Op   string `json:"op"`
	Text string `json:"text"`
}

const diffContext = 3

// lineDiff compares two texts line by line (longest common subsequence) and keeps three lines of
// context around each change.
func lineDiff(a, b string) []DiffLine {
	x, y := splitLines(a), splitLines(b)
	var full []DiffLine
	if len(x)*len(y) > 4_000_000 {
		for _, l := range x {
			full = append(full, DiffLine{"-", l})
		}
		for _, l := range y {
			full = append(full, DiffLine{"+", l})
		}
	} else {
		full = lcsDiff(x, y)
	}
	return compact(full)
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func lcsDiff(x, y []string) []DiffLine {
	n, m := len(x), len(y)
	// l[i][j] is the length of the longest common subsequence of x[i:] and y[j:].
	l := make([][]int32, n+1)
	for i := range l {
		l[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				l[i][j] = l[i+1][j+1] + 1
			} else {
				l[i][j] = max(l[i+1][j], l[i][j+1])
			}
		}
	}
	var out []DiffLine
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case x[i] == y[j]:
			out = append(out, DiffLine{" ", x[i]})
			i++
			j++
		case l[i+1][j] >= l[i][j+1]:
			out = append(out, DiffLine{"-", x[i]})
			i++
		default:
			out = append(out, DiffLine{"+", y[j]})
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, DiffLine{"-", x[i]})
	}
	for ; j < m; j++ {
		out = append(out, DiffLine{"+", y[j]})
	}
	return out
}

// compact replaces long runs of unchanged lines with a "~" line.
func compact(full []DiffLine) []DiffLine {
	keep := make([]bool, len(full))
	for i, d := range full {
		if d.Op != " " {
			for k := max(0, i-diffContext); k <= min(len(full)-1, i+diffContext); k++ {
				keep[k] = true
			}
		}
	}
	var out []DiffLine
	skipped := 0
	flush := func() {
		if skipped > 0 {
			out = append(out, DiffLine{"~", fmt.Sprintf("%d unchanged %s", skipped, plural(skipped, "line", "lines"))})
			skipped = 0
		}
	}
	for i, d := range full {
		if keep[i] {
			flush()
			out = append(out, d)
		} else {
			skipped++
		}
	}
	flush()
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// grantorNotes describes a change to who writes a target's grants. A new key is someone new who
// receives the target's orders and whose word that a grant was written is believed, so it
// loosens the policy. So does taking the grantor away: the broker then writes the grants itself.
// Whole keys are compared. Their ids are only how a person tells them apart.
func grantorNotes(n *notes, name string, old, next *GrantorRef) {
	labels := func(keys []string) string {
		var out []string
		for _, k := range keys {
			out = append(out, keyLabel(k))
		}
		return strings.Join(out, ", ")
	}
	switch {
	case old == nil && next == nil:
		return
	case next == nil:
		n.add(true, "%s: the target's own grantor is removed: the broker writes the grants itself, with its own credentials", name)
		return
	case old == nil:
		n.add(true, "%s: grants are written by the target's own grantor from now on (keys %s)", name, labels(next.texts()))
		return
	}
	if added := minus(next.texts(), old.texts()); len(added) > 0 {
		n.add(true, "%s: the grantor has a new key (%s): its holder receives the target's orders, and its receipts are believed", name, labels(added))
	}
	if removed := minus(old.texts(), next.texts()); len(removed) > 0 {
		n.add(false, "%s: a key of the grantor is no longer trusted (%s)", name, labels(removed))
	}
}

// gateText says where the job that applies waits, for the note of a new target with a gate.
func gateText(t *Target) string {
	if t.Gate == nil {
		return ""
	}
	return ", its job held at the GitHub environment " + t.Gate.Environment
}

// gateOf names a target's gate for a note.
func gateOf(t *Target) string {
	if t.Gate == nil {
		return "none"
	}
	return "the GitHub environment " + t.Gate.Environment
}

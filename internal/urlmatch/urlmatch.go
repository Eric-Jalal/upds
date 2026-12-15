// Package urlmatch matches URL paths and templates against API method path patterns.
package urlmatch

import "strings"

// Wildcard stands for a value known only at run time; it may cover several segments.
const Wildcard = "{*}"

// Split splits a path into segments; a custom verb (":setIamPolicy") becomes its own segment.
func Split(path string) []string {
	var out []string
	for _, s := range strings.Split(path, "/") {
		if s == "" {
			continue
		}
		if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[i:], "}") {
			out = append(out, s[:i], s[i:])
			continue
		}
		out = append(out, s)
	}
	return out
}

// Match matches template segments against a method pattern. Literal segments must agree,
// {x} matches one segment, {+x} matches one or more, and a template wildcard may stand for
// several pattern segments (a full resource name). The score counts literal agreements, minus
// literals a wildcard had to swallow.
func Match(t, p []string) (int, bool) {
	type key struct{ i, j int }
	memo := map[key]int{}
	const fail = -1 << 30
	var rec func(i, j int) int
	rec = func(i, j int) int {
		if i == len(t) && j == len(p) {
			return 0
		}
		if i == len(t) || j == len(p) {
			return fail
		}
		k := key{i, j}
		if v, ok := memo[k]; ok {
			return v
		}
		best := fail
		ts, ps := t[i], p[j]
		tVerb, pVerb := strings.HasPrefix(ts, ":"), strings.HasPrefix(ps, ":")
		switch {
		case tVerb || pVerb:
			if tVerb && pVerb && ts == ps {
				best = max(best, add(rec(i+1, j+1), 1))
			}
		case strings.HasPrefix(ps, "{+"):
			for n := i + 1; n <= len(t) && !strings.HasPrefix(t[n-1], ":"); n++ {
				best = max(best, rec(n, j+1))
			}
		case ts == Wildcard:
			// One pattern segment, or several when the wildcard is a full resource name.
			for n := j + 1; n <= len(p) && !strings.HasPrefix(p[n-1], ":"); n++ {
				penalty := 0
				for _, s := range p[j:n] {
					if !isParam(s) {
						penalty++
					}
				}
				best = max(best, add(rec(i+1, n), -penalty))
			}
		case isParam(ps):
			best = max(best, rec(i+1, j+1))
		case ts == ps:
			best = max(best, add(rec(i+1, j+1), 1))
		}
		memo[k] = best
		return best
	}
	score := rec(0, 0)
	if score <= fail/2 {
		return 0, false
	}
	return score, true
}

func add(v, d int) int {
	if v < -1<<29 {
		return v
	}
	return v + d
}

func isParam(s string) bool {
	return strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")
}

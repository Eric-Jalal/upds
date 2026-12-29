package doctor

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// strs is a JSON value that IAM writes as one string or as a list of strings.
type strs []string

func (s *strs) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*s = strs{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

// statement is one statement of an IAM policy document.
type statement struct {
	Sid         string                     `json:"Sid"`
	Effect      string                     `json:"Effect"`
	Action      strs                       `json:"Action"`
	NotAction   strs                       `json:"NotAction"`
	Resource    strs                       `json:"Resource"`
	NotResource strs                       `json:"NotResource"`
	Principal   json.RawMessage            `json:"Principal"`
	Condition   map[string]map[string]strs `json:"Condition"`
}

// statements is a JSON value that IAM writes as one statement or as a list.
type statements []statement

func (s *statements) UnmarshalJSON(b []byte) error {
	var many []statement
	if err := json.Unmarshal(b, &many); err == nil {
		*s = many
		return nil
	}
	var one statement
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*s = statements{one}
	return nil
}

type document struct {
	Statement statements `json:"Statement"`
}

// parsePolicy reads a policy document as IAM returns it: JSON, percent-encoded.
func parsePolicy(raw string) (*document, error) {
	text := strings.TrimSpace(raw)
	if !strings.HasPrefix(text, "{") {
		decoded, err := url.PathUnescape(text)
		if err != nil {
			return nil, fmt.Errorf("a policy document that is neither JSON nor percent-encoded JSON")
		}
		text = decoded
	}
	var doc document
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("a policy document that cannot be read: %w", err)
	}
	return &doc, nil
}

// like reports whether the text matches an IAM pattern: * stands for any run of characters, ?
// for one. A policy variable (${...}) stands for anything, since its value is not known here.
func like(pattern, text string, foldCase bool) bool {
	for {
		i := strings.Index(pattern, "${")
		if i < 0 {
			break
		}
		j := strings.Index(pattern[i:], "}")
		if j < 0 {
			break
		}
		pattern = pattern[:i] + "*" + pattern[i+j+1:]
	}
	if foldCase {
		pattern, text = strings.ToLower(pattern), strings.ToLower(text)
	}
	return glob(pattern, text)
}

func glob(pattern, text string) bool {
	// Iterative match with one backtrack point, the usual way for patterns with * and ?.
	p, t, star, mark := 0, 0, -1, 0
	for t < len(text) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == text[t]):
			p++
			t++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, t
			p++
		case star >= 0:
			p = star + 1
			mark++
			t = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func anyLike(patterns []string, text string, foldCase bool) bool {
	for _, p := range patterns {
		if like(p, text, foldCase) {
			return true
		}
	}
	return false
}

// covers reports whether the statement speaks about the action on the resource. Action names
// ignore case, resource names do not.
func (s statement) covers(action, resource string) bool {
	switch {
	case len(s.Action) > 0:
		if !anyLike(s.Action, action, true) {
			return false
		}
	case len(s.NotAction) > 0:
		if anyLike(s.NotAction, action, true) {
			return false
		}
	default:
		return false
	}
	switch {
	case len(s.Resource) > 0:
		return anyLike(s.Resource, resource, false)
	case len(s.NotResource) > 0:
		return !anyLike(s.NotResource, resource, false)
	}
	return false
}

// verdict is whether policy documents let an action through.
type verdict int

const (
	no    verdict = iota // nothing allows it, or something denies it
	maybe                // it depends on a condition, which the doctor does not evaluate
	yes                  // allowed, with no condition in the way
)

// decide says whether the documents, read together, allow the action on the resource. A
// statement with a condition counts as "maybe" on either side: the doctor never assumes that a
// condition holds or fails.
func decide(docs []*document, action, resource string) verdict {
	var allowed, allowedIf, deniedIf bool
	for _, d := range docs {
		for _, s := range d.Statement {
			if !s.covers(action, resource) {
				continue
			}
			conditional := len(s.Condition) > 0
			switch {
			case strings.EqualFold(s.Effect, "Deny") && !conditional:
				return no
			case strings.EqualFold(s.Effect, "Deny"):
				deniedIf = true
			case strings.EqualFold(s.Effect, "Allow") && !conditional:
				allowed = true
			case strings.EqualFold(s.Effect, "Allow"):
				allowedIf = true
			}
		}
	}
	switch {
	case allowed && !deniedIf:
		return yes
	case allowed || allowedIf:
		return maybe
	}
	return no
}

// onlyUnder reports whether the documents deny the action on the resource unless the role or
// user it touches carries the boundary: a Deny whose one condition is that iam:PermissionsBoundary
// is not that policy.
func onlyUnder(docs []*document, action, resource, boundary string) bool {
	for _, d := range docs {
		for _, s := range d.Statement {
			if !strings.EqualFold(s.Effect, "Deny") || !s.covers(action, resource) || len(s.Condition) != 1 {
				continue
			}
			for op, keys := range s.Condition {
				switch strings.ToLower(op) {
				case "stringnotequals", "arnnotequals", "stringnotlike", "arnnotlike":
				default:
					continue
				}
				if len(keys) != 1 {
					continue
				}
				for key, values := range keys {
					if strings.EqualFold(key, "iam:PermissionsBoundary") && len(values) == 1 && values[0] == boundary {
						return true
					}
				}
			}
		}
	}
	return false
}

// reach returns one made-up resource for every resource pattern under which the documents
// allow the action, so that the doctor can ask about each place the action could land. A
// pattern's wildcards are filled with the filler.
func reach(docs []*document, action, anything, filler string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(r string) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	for _, d := range docs {
		for _, s := range d.Statement {
			if !strings.EqualFold(s.Effect, "Allow") {
				continue
			}
			if len(s.Action) > 0 && !anyLike(s.Action, action, true) {
				continue
			}
			if len(s.Action) == 0 && (len(s.NotAction) == 0 || anyLike(s.NotAction, action, true)) {
				continue
			}
			if len(s.NotResource) > 0 {
				add(anything)
				continue
			}
			for _, r := range s.Resource {
				if r == "*" {
					add(anything)
					continue
				}
				add(strings.NewReplacer("*", filler, "?", "x").Replace(r))
			}
		}
	}
	return out
}

// patternsFor returns the resource patterns under which the documents allow the action.
func patternsFor(docs []*document, action string) []string {
	var out []string
	for _, d := range docs {
		for _, s := range d.Statement {
			if !strings.EqualFold(s.Effect, "Allow") {
				continue
			}
			if len(s.Action) > 0 && !anyLike(s.Action, action, true) {
				continue
			}
			if len(s.Action) == 0 && (len(s.NotAction) == 0 || anyLike(s.NotAction, action, true)) {
				continue
			}
			if len(s.NotResource) > 0 {
				out = append(out, "everything but "+strings.Join(s.NotResource, ", "))
				continue
			}
			out = append(out, s.Resource...)
		}
	}
	return out
}

// principals returns who a trust statement names, by kind: AWS, Federated, Service. A statement
// that trusts everyone gives the kind "*".
func (s statement) principals() (map[string][]string, error) {
	out := map[string][]string{}
	if len(s.Principal) == 0 {
		return out, nil
	}
	var all string
	if err := json.Unmarshal(s.Principal, &all); err == nil {
		out["*"] = []string{all}
		return out, nil
	}
	var byKind map[string]strs
	if err := json.Unmarshal(s.Principal, &byKind); err != nil {
		return nil, fmt.Errorf("a Principal that cannot be read: %w", err)
	}
	for kind, who := range byKind {
		out[kind] = who
	}
	return out, nil
}

// condition returns the values a statement's condition gives for a key, under any of the
// operators (names ignore case, as do keys).
func (s statement) condition(key string, operators ...string) []string {
	var out []string
	for op, keys := range s.Condition {
		match := false
		for _, want := range operators {
			if strings.EqualFold(op, want) {
				match = true
			}
		}
		if !match {
			continue
		}
		for k, values := range keys {
			if strings.EqualFold(k, key) {
				out = append(out, values...)
			}
		}
	}
	return out
}

package doctor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// strs is a JSON value that IAM writes as one value or as a list of values. In a condition a
// value may also be a boolean or a number ("aws:SecureTransport": true), kept here as its text.
type strs []string

func (s *strs) UnmarshalJSON(b []byte) error {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return err
	}
	items, isList := v.([]any)
	if !isList {
		items = []any{v}
	}
	out := make(strs, 0, len(items))
	for _, item := range items {
		switch x := item.(type) {
		case string:
			out = append(out, x)
		case bool:
			out = append(out, strconv.FormatBool(x))
		case json.Number:
			out = append(out, x.String())
		default:
			return fmt.Errorf("a value that is neither text, a number nor true or false: %s", string(b))
		}
	}
	*s = out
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

// tiedTo reports whether the statement's one condition is that the role or user it touches
// does not carry the boundary: the way a denial is tied to a ceiling.
func (s statement) tiedTo(boundary string) bool {
	if len(s.Condition) != 1 {
		return false
	}
	for op, keys := range s.Condition {
		switch strings.ToLower(op) {
		case "stringnotequals", "arnnotequals", "stringnotlike", "arnnotlike":
		default:
			return false
		}
		if len(keys) != 1 {
			return false
		}
		for key, values := range keys {
			if strings.EqualFold(key, "iam:PermissionsBoundary") && len(values) == 1 && values[0] == boundary {
				return true
			}
		}
	}
	return false
}

// speaksOf reports whether the statement's Action or NotAction covers the action.
func (s statement) speaksOf(action string) bool {
	if len(s.Action) > 0 {
		return anyLike(s.Action, action, true)
	}
	return len(s.NotAction) > 0 && !anyLike(s.NotAction, action, true)
}

// within reports whether every name the inner pattern can stand for is also covered by the
// outer pattern. It errs towards "no": a star of the inner pattern is only ever covered by a
// star of the outer one, since it may stand for anything.
func within(inner, outer string) bool {
	var match func(o, i int) bool
	match = func(o, i int) bool {
		for o < len(outer) {
			switch outer[o] {
			case '*':
				for k := i; k <= len(inner); k++ {
					if match(o+1, k) {
						return true
					}
				}
				return false
			case '?':
				if i >= len(inner) || inner[i] == '*' {
					return false
				}
			default:
				if i >= len(inner) || inner[i] != outer[o] {
					return false
				}
			}
			o++
			i++
		}
		return i == len(inner)
	}
	return match(0, 0)
}

// anyResource is how a statement with NotResource is counted: it may reach anything.
const anyResource = "*"

// open returns the resource patterns under which the documents allow the action and which no
// denial closes as a whole. A denial closes a pattern when it speaks of the action, has no
// condition, and one of its resource patterns holds the whole pattern. With a boundary, a
// denial tied to that boundary closes a pattern too: what is left then lies under the ceiling.
//
// Judging pattern against pattern is what keeps a narrow denial from hiding a wide permission:
// a denial on role/upds* does not close a permission on every role.
func open(docs []*document, action, boundary string) []string {
	var allowed []string
	seen := map[string]bool{}
	for _, d := range docs {
		for _, s := range d.Statement {
			if !strings.EqualFold(s.Effect, "Allow") || !s.speaksOf(action) {
				continue
			}
			patterns := []string(s.Resource)
			if len(s.NotResource) > 0 {
				patterns = []string{anyResource}
			}
			for _, p := range patterns {
				if !seen[p] {
					seen[p] = true
					allowed = append(allowed, p)
				}
			}
		}
	}
	var out []string
	for _, p := range allowed {
		closed := false
		for _, d := range docs {
			for _, s := range d.Statement {
				if !strings.EqualFold(s.Effect, "Deny") || !s.speaksOf(action) || len(s.NotResource) > 0 {
					continue
				}
				if len(s.Condition) > 0 && (boundary == "" || !s.tiedTo(boundary)) {
					continue
				}
				for _, deny := range s.Resource {
					if within(p, deny) {
						closed = true
					}
				}
			}
		}
		if !closed {
			out = append(out, p)
		}
	}
	return out
}

// wide reports whether a resource pattern stands for every resource, or for every resource of
// one kind (every role, every user), and so cannot be "what a stack owns".
func wide(pattern string) bool {
	if pattern == anyResource {
		return true
	}
	name := pattern[strings.LastIndex(pattern, ":")+1:]
	_, rest, typed := strings.Cut(name, "/")
	return name == "*" || (typed && rest == "*")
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

package conformance_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
)

// A JSON Schema evaluator for the keywords the manifest schema uses, and no others: a keyword
// it does not know fails the test, so the schema cannot grow past what is checked here. It is
// here so that the schema is held against every manifest vector on every commit, with no
// dependency.
type schema struct {
	root map[string]any
}

func loadSchema(raw []byte) (*schema, error) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	return &schema{root: root}, nil
}

// problems returns why a value does not fit the schema, or nothing.
func (s *schema) problems(value any) []string {
	var out []string
	s.check(s.root, normal(value), "", &out)
	sort.Strings(out)
	return out
}

// normal turns what a YAML or a JSON reader gives into one shape: numbers as float64, and
// objects as maps with text names.
func normal(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = normal(e)
		}
		return out
	case map[any]any:
		out := map[string]any{}
		for k, e := range x {
			out[fmt.Sprint(k)] = normal(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normal(e)
		}
		return out
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case time.Time: // YAML reads an unquoted day as a time
		return x
	}
	return v
}

func typeOf(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if x == float64(int64(x)) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

func (s *schema) fits(sub any, v any) bool {
	var out []string
	s.check(sub, v, "", &out)
	return len(out) == 0
}

func (s *schema) check(sub any, v any, at string, out *[]string) {
	bad := func(format string, args ...any) { *out = append(*out, at+": "+fmt.Sprintf(format, args...)) }
	node, ok := sub.(map[string]any)
	if !ok {
		bad("a schema that is no object: %v", sub)
		return
	}
	for keyword, arg := range node {
		switch keyword {
		case "$schema", "$id", "title", "description", "$defs", "then", "else":
			// "then" and "else" are read with "if".
		case "$ref":
			name := strings.TrimPrefix(arg.(string), "#/$defs/")
			def, ok := s.root["$defs"].(map[string]any)[name]
			if !ok {
				bad("no definition %v", arg)
				continue
			}
			s.check(def, v, at, out)
		case "type":
			want := arg.(string)
			got := typeOf(v)
			if got != want && !(want == "number" && got == "integer") {
				bad("is %s, want %s", got, want)
			}
		case "enum":
			found := false
			for _, e := range arg.([]any) {
				found = found || reflect.DeepEqual(normal(e), v)
			}
			if !found {
				bad("%v is none of %v", v, arg)
			}
		case "const":
			if !reflect.DeepEqual(normal(arg), v) {
				bad("%v is not %v", v, arg)
			}
		case "required":
			if obj, ok := v.(map[string]any); ok {
				for _, name := range arg.([]any) {
					if _, has := obj[name.(string)]; !has {
						bad("no member %s", name)
					}
				}
			}
		case "properties":
			if obj, ok := v.(map[string]any); ok {
				for name, ps := range arg.(map[string]any) {
					if member, has := obj[name]; has {
						s.check(ps, member, at+"/"+name, out)
					}
				}
			}
		case "additionalProperties":
			obj, ok := v.(map[string]any)
			if !ok {
				continue
			}
			known, _ := node["properties"].(map[string]any)
			for name, member := range obj {
				if _, has := known[name]; has {
					continue
				}
				if allowed, isBool := arg.(bool); isBool {
					if !allowed {
						bad("a member the schema does not have: %s", name)
					}
					continue
				}
				s.check(arg, member, at+"/"+name, out)
			}
		case "items":
			if list, ok := v.([]any); ok {
				for i, item := range list {
					s.check(arg, item, fmt.Sprintf("%s/%d", at, i), out)
				}
			}
		case "minItems", "maxItems":
			if list, ok := v.([]any); ok {
				n := int(arg.(float64))
				if (keyword == "minItems" && len(list) < n) || (keyword == "maxItems" && len(list) > n) {
					bad("%d items, %s %d", len(list), keyword, n)
				}
			}
		case "minProperties":
			if obj, ok := v.(map[string]any); ok && len(obj) < int(arg.(float64)) {
				bad("%d members, at least %v", len(obj), arg)
			}
		case "minLength":
			if text, ok := v.(string); ok && len([]rune(text)) < int(arg.(float64)) {
				bad("shorter than %v", arg)
			}
		case "pattern":
			if text, ok := v.(string); ok {
				re, err := regexp.Compile(arg.(string))
				if err != nil {
					bad("a pattern that cannot be read: %v", err)
				} else if !re.MatchString(text) {
					bad("%q does not match %s", text, arg)
				}
			}
		case "format":
			if arg != "date" {
				bad("a format this evaluator does not know: %v", arg)
			} else if text, ok := v.(string); ok {
				if _, err := time.Parse("2006-01-02", text); err != nil {
					bad("%q is not a day", text)
				}
			}
		case "allOf":
			for _, part := range arg.([]any) {
				s.check(part, v, at, out)
			}
		case "anyOf", "oneOf":
			n := 0
			for _, part := range arg.([]any) {
				if s.fits(part, v) {
					n++
				}
			}
			if n == 0 || (keyword == "oneOf" && n != 1) {
				bad("fits %d of the %d forms of %s", n, len(arg.([]any)), keyword)
			}
		case "not":
			if s.fits(arg, v) {
				bad("fits what it must not")
			}
		case "if":
			branch := "else"
			if s.fits(arg, v) {
				branch = "then"
			}
			if next, has := node[branch]; has {
				s.check(next, v, at, out)
			}
		default:
			bad("a keyword this evaluator does not know: %s", keyword)
		}
	}
}

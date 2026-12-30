package strict

import (
	"strings"
	"testing"
	"time"
)

type leaf struct {
	Name string `json:"name"`
	Not  *leaf  `json:"not,omitempty"`
}

type doc struct {
	ID      string            `json:"id"`
	At      time.Time         `json:"at"`
	Labels  map[string]string `json:"labels,omitempty"`
	One     *leaf             `json:"one,omitempty"`
	Many    []*leaf           `json:"many,omitempty"`
	Plain   []leaf            `json:"plain,omitempty"`
	ByName  map[string]*leaf  `json:"by_name,omitempty"`
	Lists   map[string][]leaf `json:"lists,omitempty"`
	Free    any               `json:"free,omitempty"`
	Hidden  string            `json:"-"`
	NoTag   string
	Numbers []int `json:"numbers,omitempty"`
}

func TestJSONReadsWhatItShould(t *testing.T) {
	in := `{"id":"a","at":"2027-01-12T10:05:00Z","labels":{"Any Name":"x","another":"y"},
	 "one":{"name":"n","not":{"name":"m"}},"many":[{"name":"p"}],"plain":[{"name":"q"}],
	 "by_name":{"Create":{"name":"r"}},"lists":{"k":[{"name":"s"}]},"free":{"Whatever":1,"x":[{"Y":2},null],"z":null},"numbers":[1,2]}`
	var d doc
	if err := JSON([]byte(in), &d); err != nil {
		t.Fatal(err)
	}
	if d.ID != "a" || d.One.Not.Name != "m" || d.Many[0].Name != "p" || d.ByName["Create"].Name != "r" || d.Lists["k"][0].Name != "s" || d.At.Year() != 2027 {
		t.Errorf("read %+v", d)
	}
	if d.Labels["Any Name"] != "x" {
		t.Errorf("the names of a map are data and are kept as written: %v", d.Labels)
	}
}

func TestJSONRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"an unknown member":                       {`{"id":"a","colour":"red"}`, "unknown field"},
		"a member in capitals":                    {`{"ID":"a"}`, "unknown field"},
		"a member under its Go name":              {`{"id":"a","NoTag":"x"}`, "unknown field"},
		"a hidden member":                         {`{"id":"a","Hidden":"x"}`, "unknown field"},
		"a member twice":                          {`{"id":"a","id":"b"}`, "appears twice"},
		"a member twice in two spellings":         {`{"id":"a","Id":"b"}`, "appears twice"},
		"the wrong spelling first":                {`{"Id":"a","id":"b"}`, "appears twice"},
		"an unknown member, then one twice":       {`{"colour":"red","one":{"name":"n","name":"m"}}`, "appears twice"},
		"twice inside an unknown member":          {`{"colour":{"x":1,"X":2}}`, "appears twice"},
		"a member twice inside a free value":      {`{"id":"a","free":{"x":1,"x":2}}`, "appears twice"},
		"something after the value":               {`{"id":"a"} {"id":"b"}`, "follows the value"},
		"a wrong name under a pointer":            {`{"id":"a","one":{"Name":"n"}}`, "unknown field"},
		"a wrong name two pointers down":          {`{"id":"a","one":{"name":"n","not":{"NAME":"m"}}}`, "unknown field"},
		"a wrong name in a list of pointers":      {`{"id":"a","many":[{"name":"p"},{"Name":"q"}]}`, "unknown field"},
		"a wrong name in a list of structs":       {`{"id":"a","plain":[{"nAme":"q"}]}`, "unknown field"},
		"a wrong name in the value of a map":      {`{"id":"a","by_name":{"k":{"Name":"r"}}}`, "unknown field"},
		"a wrong name in a list in a map":         {`{"id":"a","lists":{"k":[{"name":"s"},{"Name":"t"}]}}`, "unknown field"},
		"an unknown member in the value of a map": {`{"id":"a","by_name":{"k":{"name":"r","extra":1}}}`, "unknown field"},
		"null for a string":                       {`{"id":null}`, "null where"},
		"null for a pointer":                      {`{"id":"a","one":null}`, "null where"},
		"null for a list":                         {`{"id":"a","numbers":null}`, "null where"},
		"null in a list of numbers":               {`{"id":"a","numbers":[1,null]}`, "null where"},
		"null in a list of pointers":              {`{"id":"a","many":[null]}`, "null where"},
		"null for a time":                         {`{"id":"a","at":null}`, "null where"},
		"null for a map":                          {`{"id":"a","labels":null}`, "null where"},
		"null for a map's value":                  {`{"id":"a","labels":{"x":null}}`, "null where"},
		"null for a free member":                  {`{"id":"a","free":null}`, "null where"},
		"null deep under pointers":                {`{"id":"a","one":{"name":"n","not":{"name":null}}}`, "null where"},
		"null for the whole value":                {`null`, "null where"},
		"half a value":                            {`{"id":`, "EOF"},
		"not JSON":                                {`{id: a}`, "invalid character"},
		// The names of a map are data, and still one object cannot hold one name in two
		// spellings: readers differ on what that means.
		"a map's name in two spellings": {`{"id":"a","labels":{"Any Name":"x","any name":"y"}}`, "appears twice"},
		"nothing":                       {``, "EOF"},
	} {
		var d doc
		err := JSON([]byte(tc.in), &d)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error with %q", name, err, tc.want)
		}
	}
}

// A text of nothing but opening brackets must not take the process down with it. The walk goes
// one call deeper with every level, so it stops at a depth no real document reaches.
func TestJSONStopsAtADepth(t *testing.T) {
	deep := func(n int) string {
		return `{"id":"a","free":` + strings.Repeat("[", n) + strings.Repeat("]", n) + `}`
	}
	var d doc
	// The outer object is the first level, so n lists inside it end at level n+1.
	if err := JSON([]byte(deep(MaxDepth-1)), &d); err != nil {
		t.Errorf("a value at the deepest level allowed: %v", err)
	}
	for _, n := range []int{MaxDepth, 10 * MaxDepth, 4 << 20} {
		err := JSON([]byte(deep(n)), &d)
		if err == nil || !strings.Contains(err.Error(), "nested deeper") {
			t.Errorf("%d levels: %v", n, err)
		}
	}
	// Also where the type says nothing of lists, and where the text never closes.
	for name, text := range map[string]string{
		"lists where a text belongs": `{"id":` + strings.Repeat("[", 1<<20),
		"objects in objects":         strings.Repeat(`{"one":`, 1<<16),
		"lists that never close":     strings.Repeat("[", 4<<20),
	} {
		if err := JSON([]byte(text), &d); err == nil || !strings.Contains(err.Error(), "nested deeper") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

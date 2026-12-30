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

// A text that is not UTF-8, and an escape that names half a character, read as different texts
// in different readers: Go puts a replacement character there, another reader keeps the half,
// a third refuses. Both are refused. A whole pair of escapes is one character and is taken.
func TestJSONRefusesATextThatIsNotWholeCharacters(t *testing.T) {
	for name, in := range map[string]string{
		"a byte that is no UTF-8 in a value":     "{\"id\":\"a\xff\"}",
		"a byte that is no UTF-8 in a name":      "{\"id\":\"a\",\"labels\":{\"x\xc3\":\"y\"}}",
		"the first half of a pair alone":         `{"id":"a\ud800"}`,
		"the second half alone":                  `{"id":"a\udc00"}`,
		"the first half and then a letter":       `{"id":"\ud83dx"}`,
		"the first half and then another escape": `{"id":"\ud83d\u0041"}`,
		"two first halves":                       `{"id":"\ud83d\ud83d"}`,
		"the halves the wrong way round":         `{"id":"\ude00\ud83d"}`,
		"half a character in a name":             `{"id":"a","labels":{"\uDBFF":"y"}}`,
		"half a character inside a free value":   `{"id":"a","free":["\ud800"]}`,
		"half a character at the very end":       `{"id":"\ud83d`,
	} {
		var d doc
		if err := JSON([]byte(in), &d); err == nil || !(strings.Contains(err.Error(), "UTF-8") || strings.Contains(err.Error(), "half a character")) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct{ in, want string }{
		"a pair of escapes":                     {`{"id":"\ud83d\ude00"}`, "\U0001F600"},
		"a pair in capitals":                    {`{"id":"\uD83D\uDE00"}`, "\U0001F600"},
		"a character written out":               {"{\"id\":\"\U0001F600\"}", "\U0001F600"},
		"a backslash and then the letters":      {`{"id":"\\ud800"}`, `\ud800`},
		"two backslashes and then a pair":       {`{"id":"\\\\\ud83d\ude00"}`, `\\` + "\U0001F600"},
		"an escape that is no half":             {`{"id":"\u00e9\u0041"}`, "\u00e9A"},
		"a quote that is escaped, then letters": {`{"id":"\"ud800"}`, `"ud800`},
	} {
		var d doc
		if err := JSON([]byte(tc.in), &d); err != nil || d.ID != tc.want {
			t.Errorf("%s: %q, %v, want %q", name, d.ID, err, tc.want)
		}
	}
}

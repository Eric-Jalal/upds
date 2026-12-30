package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/strict"
)

// This file holds what the specification says about the text of a manifest in YAML (M-1), where
// the YAML library reads more leniently, or differently, than the format allows.
//
// A manifest in YAML holds what a manifest in JSON holds and nothing else: mappings, lists,
// texts, numbers, truth values. YAML has more than that, and readers of YAML differ on it: one
// follows a merge key and another reads it as a name, one takes 010 for eight and another for
// ten, one takes no for a truth value and another for a text. A manifest decides which
// permissions a deploy identity gets. So none of that is left to the reader.

// plainText refuses what can stand before a manifest's first line and change how the rest is
// read: a byte order mark, and a directive. It also refuses a text that is not UTF-8.
func plainText(data []byte) error {
	for _, mark := range [][]byte{{0xEF, 0xBB, 0xBF}, {0xFE, 0xFF}, {0xFF, 0xFE}} {
		if bytes.HasPrefix(data, mark) {
			return errors.New("the text begins with a byte order mark. A manifest is written in UTF-8 and has none")
		}
	}
	if !utf8.Valid(data) {
		return errors.New("the text is not UTF-8")
	}
	starts := lineStarts(data)
	lineOf := func(at int) int { return sort.SearchInts(starts, at+1) }
	// YAML 1.1 ends a line at these three characters, and the YAML library does. YAML 1.2 does
	// not. After a # the rest of the line is a comment: where the line ends for one reader
	// only, what follows is content to that reader and comment to the other.
	for _, r := range "\u0085\u2028\u2029" {
		if i := bytes.IndexRune(data, r); i >= 0 {
			return fmt.Errorf("line %d: the text holds a line break of Unicode's own (U+%04X). Older YAML ends a line there and newer YAML does not, so what is a comment to one reader is content to another. Inside double quotes, write it as an escape", lineOf(i), r)
		}
	}
	// A byte order mark inside the text is a character of a word to the YAML library, nothing
	// at all to a reader that passes it over, and no character a text may hold to YAML 1.2.
	// Before a # it decides whether a comment begins there.
	if i := bytes.IndexRune(data, '\uFEFF'); i >= 0 {
		return fmt.Errorf("line %d: the text holds a byte order mark (U+FEFF) in its middle. Readers of YAML differ on whether it is there at all. Inside double quotes, write it as an escape", lineOf(i))
	}
	// A directive stands before the document, at the beginning of a line. Only blank lines and
	// comments can come before it. A line ends where the YAML library ends one, which is not
	// at a line feed alone.
	for i, start := range starts {
		end := len(data)
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		line := bytes.TrimRight(data[start:end], "\r\n")
		switch rest := bytes.TrimLeft(line, " \t"); {
		case len(rest) == 0 || rest[0] == '#':
			continue
		case line[0] == '%':
			return fmt.Errorf("a directive stands before the manifest (%s). A manifest has none: it is YAML 1.2, read as this format says, whatever a directive names", bytes.TrimRight(line, " \t"))
		}
		break
	}
	return nil
}

// beyondJSON finds the first thing in a document that YAML has and JSON has not: an anchor, an
// alias, a tag, a merge key, or a name that is a list or a mapping. A manifest is written out in
// full. It returns where that is and what to say, or nothing.
func beyondJSON(data []byte, doc *yaml.Node) (*yaml.Node, string) {
	text := placesOf(data)
	var walk func(n *yaml.Node) (*yaml.Node, string)
	walk = func(n *yaml.Node) (*yaml.Node, string) {
		switch {
		case n.Kind == yaml.AliasNode:
			return n, "an alias stands here (*" + n.Value + "). A manifest is written out in full: it has no anchors and no aliases"
		case n.Anchor != "":
			return n, "an anchor stands here (&" + n.Anchor + "). A manifest is written out in full: it has no anchors and no aliases"
		case n.Kind != yaml.DocumentNode && (n.Style&yaml.TaggedStyle != 0 || text.first(n) == '!'):
			return n, "a tag stands here. A manifest has no tags: what a value is follows from how it is written"
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				switch key := n.Content[i]; {
				case key.Kind == yaml.MappingNode || key.Kind == yaml.SequenceNode:
					return key, "a name here is a list or a mapping. A name is one text"
				case key.Kind == yaml.ScalarNode && plain(key) && key.Value == "<<" && key.Style&yaml.TaggedStyle == 0:
					return key, "a merge key (<<) stands here. A manifest is written out in full: readers differ on what a merge brings in"
				}
			}
		}
		for _, c := range n.Content {
			if at, why := walk(c); at != nil {
				return at, why
			}
		}
		return nil, ""
	}
	return walk(doc)
}

// lineStarts returns where each line of a text begins: a line ends with a line feed, a
// carriage return, or both together. The three line breaks of Unicode's own that the YAML
// library also knows are refused before any line is counted.
func lineStarts(data []byte) []int {
	starts := []int{0}
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '\r':
			if i+1 < len(data) && data[i+1] == '\n' {
				i++
			}
			starts = append(starts, i+1)
		case '\n':
			starts = append(starts, i+1)
		}
	}
	return starts
}

// places finds the byte a node begins with in the text. The library gives a node's line and its
// column in characters. A tag that is written as a single ! leaves no other trace in what the
// library hands over, so the text itself is looked at.
//
// Each line is looked through once, however many nodes stand on it: a manifest written on one
// long line has as many nodes as it has items, and counting from the line's beginning for each
// would take the square of its length.
type places struct {
	data   []byte
	starts []int
	// For a line that holds more than ASCII: where each of its characters begins. A line of
	// ASCII alone has an entry that is nil, and its columns are its bytes.
	characters map[int][]int32
}

func placesOf(data []byte) *places {
	return &places{data: data, starts: lineStarts(data), characters: map[int][]int32{}}
}

// first returns the byte the node begins with, or 0 where the node has no place of its own.
func (p *places) first(n *yaml.Node) byte {
	if n.Line < 1 || n.Line > len(p.starts) || n.Column < 1 {
		return 0
	}
	end := len(p.data)
	if n.Line < len(p.starts) {
		end = p.starts[n.Line]
	}
	line := p.data[p.starts[n.Line-1]:end]
	begins, seen := p.characters[n.Line]
	if !seen {
		for i := 0; i < len(line); i++ {
			if line[i] >= utf8.RuneSelf {
				begins = make([]int32, 0, len(line))
				for at := 0; at < len(line); {
					begins = append(begins, int32(at))
					_, size := utf8.DecodeRune(line[at:])
					at += size
				}
				break
			}
		}
		p.characters[n.Line] = begins
	}
	at := n.Column - 1
	if begins != nil {
		if at >= len(begins) {
			return 0
		}
		at = int(begins[at])
	}
	if at >= len(line) {
		return 0
	}
	return line[at]
}

// plain reports whether a scalar is written without quotes and not as a block of text.
func plain(n *yaml.Node) bool {
	return n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) == 0
}

// word is what a word without quotes is.
type word int

const (
	wordText word = iota
	wordNull
	wordTruth
	wordNumber
	// wordDisputed is a word that readers of YAML do not all read alike, or may not: what looks
	// like a number and is none that all of them know (010, 0x1f, 1e3, 1_000, 0b101, 1:30, .5,
	// 8.12.0, .inf), a word that some reader takes for a truth value or null (no, on, tRUE), a
	// date, a word that begins with a colon, a merge key. Without quotes it is refused wherever
	// it stands. In quotes it is a text.
	wordDisputed
)

var (
	// A number that every reader of YAML reads as the same number, and JSON too: a whole
	// number in base ten, or a number with digits on both sides of a point and, if it has an
	// exponent, a sign in it.
	plainNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+([eE][-+][0-9]+)?)?$`)
	// What some reader of YAML takes for a number, or could. YAML 1.2 has whole numbers in base
	// eight (0o17) and sixteen, numbers with a point or an exponent, infinity and not-a-number.
	// YAML 1.1 also has a sign, base two, base eight with a leading zero, base sixty (1:30),
	// underscores between digits, and by the letter of its pattern any run of digits and
	// points after a point (8.12.0), also with nothing but an exponent after it (.e+5). One
	// library takes commas between digits as well. So the net is wide and simple: a word that
	// begins with a digit or a point, after a sign or without one, and holds nothing but
	// digits, the letters of base sixteen, x and o, and the marks of numbers.
	someNumber = regexp.MustCompile(`^([-+]?[0-9.][0-9a-fA-FxXoO_,.:+-]*|(?i:[-+]?\.(inf|nan)))$`)
	// The words some reader takes for a truth value or for null, beside the nine spellings this
	// format has for them: what YAML 1.1 takes for truth values (y, yes, n, no, on, off), in
	// any mix of capitals and small letters, because one library takes true, yes, on, no, off,
	// false and null in any spelling. A word that begins with a colon is a name of its own kind
	// to that library (a symbol). << is the merge key of YAML 1.1 and = a mark of its own.
	someWord = regexp.MustCompile(`^((?i:y|yes|n|no|on|off|true|false|null)|:.*|<<|=)$`)
	// A day, alone or with a time after it. YAML 1.1 wants two digits for minutes and seconds,
	// and one library takes one. So the net is wide here too: a day, and then nothing, or a T
	// or a blank and whatever follows.
	someDate = regexp.MustCompile(`^-?[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt \t].*)?$`)
)

// Patterns returns the patterns by which a word without quotes is a number, or is refused, as
// the specification prints them (document 1, M-1). A test holds the two together.
func Patterns() map[string]string {
	return map[string]string{
		"number":         plainNumber.String(),
		"refused number": someNumber.String(),
		"refused word":   someWord.String(),
		"refused date":   someDate.String(),
	}
}

// wordOf says what a word without quotes is, and with it, for a word that readers dispute,
// what some of them take it for.
//
// The core schema of YAML 1.2 decides what a word is. A word that a reader of YAML 1.1 would
// read as something else is refused, so that a valid manifest reads the same to both. The YAML
// library is not asked: it reads a date as a time and 0b101 as five, as neither YAML does.
func wordOf(s string) (word, string) {
	switch s {
	case "", "~", "null", "Null", "NULL":
		return wordNull, ""
	case "true", "True", "TRUE", "false", "False", "FALSE":
		return wordTruth, ""
	}
	switch {
	case plainNumber.MatchString(s):
		return wordNumber, ""
	case someDate.MatchString(s):
		return wordDisputed, "a date"
	case someNumber.MatchString(s):
		return wordDisputed, "a number, and not all for the same one"
	case s == "<<":
		return wordDisputed, "a merge key"
	case s == "=":
		return wordDisputed, "a mark of YAML's own"
	case s[0] == ':':
		return wordDisputed, "a name of a kind of its own (a symbol)"
	case someWord.MatchString(s):
		return wordDisputed, "a truth value or null"
	}
	return wordText, ""
}

// notText says why a scalar is no text, or nothing where it is one. Whatever stands in quotes,
// or as a block, is a text.
func notText(n *yaml.Node) string {
	if !plain(n) {
		return ""
	}
	switch w, as := wordOf(n.Value); w {
	case wordNull:
		return "no value where a text is expected"
	case wordTruth:
		return n.Value + " is a truth value where a text is expected. Write it in quotes"
	case wordNumber:
		return n.Value + " is a number where a text is expected. Write it in quotes"
	case wordDisputed:
		return disputed(n.Value, as)
	}
	return ""
}

// notName says why a scalar is no name, or nothing where it is one. A name is a text.
func notName(n *yaml.Node) string {
	if w, _ := wordOf(n.Value); plain(n) && w == wordNull {
		return "a name is written as ~ or null, or left empty. A name is a text"
	}
	if why := notText(n); why != "" {
		return "the name " + why
	}
	return ""
}

// disputed is the refusal of a word that readers of YAML do not all read alike.
func disputed(s, as string) string {
	return s + " without quotes is not read alike by all readers of YAML: some take it for " + as + ". Write it in quotes if it is a text"
}

// dataOf reads what a condition compares with: data of any kind, as JSON has it. A text is a
// string, a number a float64, a truth value a bool, null is nil, a list is []any, and a mapping
// is map[string]any. So a manifest in YAML and the same manifest in JSON compare with the same
// values.
func dataOf(n *yaml.Node) (any, error) {
	fault := func(why string) error { return fmt.Errorf("line %d: %s", n.Line, why) }
	switch n.Kind {
	case yaml.ScalarNode:
		if !plain(n) {
			return n.Value, nil
		}
		switch w, as := wordOf(n.Value); w {
		case wordNull:
			return nil, nil
		case wordTruth:
			return n.Value[0] == 't' || n.Value[0] == 'T', nil
		case wordNumber:
			f, err := strconv.ParseFloat(n.Value, 64)
			if err != nil || math.IsInf(f, 0) {
				return nil, fault(n.Value + " is a number too large to hold")
			}
			return f, nil
		case wordDisputed:
			return nil, fault(disputed(n.Value, as) + ", and as a whole number or with digits on both sides of a point if it is a number")
		}
		return n.Value, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := dataOf(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode {
				return nil, fault("a name here is a list or a mapping. A name is one text")
			}
			if why := notName(key); why != "" {
				return nil, fmt.Errorf("line %d: %s", key.Line, why)
			}
			if _, twice := out[key.Value]; twice {
				return nil, fmt.Errorf("line %d: the name %s stands twice in one mapping", key.Line, key.Value)
			}
			v, err := dataOf(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			out[key.Value] = v
		}
		return out, nil
	}
	return nil, fault("neither a text, a number, a truth value, a list nor a mapping stands here")
}

// asWritten reads a text in YAML as it is written and refuses what holds for the text alone,
// before anything is made of it: a text that is too large or not UTF-8, a byte order mark, a
// directive, what YAML has and JSON has not, nesting too deep, a second document, and a name in
// two spellings. It returns the one document's value.
func asWritten(data []byte) (*yaml.Node, error) {
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("larger than %d MiB", maxManifestBytes>>20)
	}
	if err := plainText(data); err != nil {
		return nil, err
	}
	// An alias stands for whatever its anchor holds, and a few lines of them can stand for a
	// document too large to read: with none of them, a manifest is as large as its text.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	switch err := dec.Decode(&doc); {
	case err == io.EOF:
		return nil, errors.New("the file holds no manifest: it is empty, or holds comments alone")
	case err != nil:
		return nil, err
	}
	if at, why := beyondJSON(data, &doc); at != nil {
		return nil, fmt.Errorf("line %d: %s", at.Line, why)
	}
	if tooDeep(&doc, 0) {
		return nil, fmt.Errorf("nested deeper than %d levels", strict.MaxDepth)
	}
	// A manifest is one document. A second one in the same file would be passed over without a
	// word, with whatever it says.
	var more yaml.Node
	switch err := dec.Decode(&more); {
	case err == io.EOF:
	case err != nil:
		return nil, err
	default:
		return nil, errors.New("a manifest is one YAML document, and this file holds more. A line of --- after the manifest starts a second one, also when nothing follows it")
	}
	if at := twoSpellings(&doc); at != nil {
		return nil, fmt.Errorf("line %d: the name %s stands twice in one mapping, in two spellings. Readers differ on what that means", at.Line, at.Value)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("no document")
	}
	return doc.Content[0], nil
}

// YAMLData reads a text in YAML as this format reads it and returns the data it holds, as JSON
// would hold it. It is what a JSON Schema is to be held against: a schema judges a value, and
// which value a text in YAML is depends on who reads it. It refuses what the reader of manifests
// refuses for the text alone. What the format says of a manifest's members is the schema's to
// judge, and the reader's.
func YAMLData(data []byte) (any, error) {
	root, err := asWritten(data)
	if err != nil {
		return nil, err
	}
	return dataOf(root)
}

// YAML writes a manifest in YAML that this format's reader takes, and that every reader of YAML
// reads alike: a text that is a word readers dispute stands in quotes, and a number is written
// in the form all of them know. The YAML library puts most such texts in quotes by itself, and
// not all of them.
func YAML(m *Manifest) ([]byte, error) {
	var n yaml.Node
	if err := n.Encode(m); err != nil {
		return nil, err
	}
	undisputed(&n)
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func undisputed(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && plain(n) {
		switch tag := n.ShortTag(); {
		case tag == "!!int" || tag == "!!float":
			if f, err := strconv.ParseFloat(n.Value, 64); err == nil && !plainNumber.MatchString(n.Value) {
				// Written anew, the number may look like another kind of number to the library,
				// which would then write a tag beside it. No tag is left to write.
				n.Value, n.Tag = numberAsAllReadIt(f), ""
			}
		case tag != "!!bool" && tag != "!!null":
			// A text. The library hands the text << over with a tag of its own, and would
			// write that tag out.
			if w, _ := wordOf(n.Value); w != wordText {
				n.Tag, n.Style = "!!str", yaml.DoubleQuotedStyle
			}
		}
	}
	// A character the reader refuses as such is written as an escape, which only double quotes
	// have. The library writes two of them as they are inside single quotes.
	if n.Kind == yaml.ScalarNode && strings.ContainsAny(n.Value, "\u0085\u2028\u2029\uFEFF") {
		n.Tag, n.Style = "!!str", yaml.DoubleQuotedStyle
	}
	for _, c := range n.Content {
		undisputed(c)
	}
}

// numberAsAllReadIt writes a number as a whole number in base ten, or with digits on both sides
// of a point and a sign in its exponent.
func numberAsAllReadIt(f float64) string {
	if s := strconv.FormatFloat(f, 'f', -1, 64); len(s) <= 21 {
		return s
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	if mantissa, exponent, _ := strings.Cut(s, "e"); !strings.Contains(mantissa, ".") {
		s = mantissa + ".0e" + exponent
	}
	return s
}

// member returns the value of a mapping's member, or nil.
func member(n *yaml.Node, name string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value == name {
			return n.Content[i+1]
		}
	}
	return nil
}

// setValues reads what each condition of a manifest compares with from the text, in place of
// what the decoder made of it. The decoder reads a word without quotes its own way: a date as a
// time, 010 as eight, and a whole number as another kind of number than JSON's, which never
// equals a number from a plan once it stands inside a list.
func setValues(m *Manifest, doc *yaml.Node) error {
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	actions := member(root, "actions")
	for name, action := range m.Actions {
		operations := member(member(actions, name), "operations")
		if action == nil || operations == nil || operations.Kind != yaml.SequenceNode {
			continue
		}
		for i, op := range action.Operations {
			if op == nil || i >= len(operations.Content) {
				continue
			}
			if err := setValue(op.When, member(operations.Content[i], "when")); err != nil {
				return err
			}
		}
	}
	return nil
}

func setValue(c *Condition, n *yaml.Node) error {
	if c == nil || n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	if v := member(n, "value"); v != nil {
		value, err := dataOf(v)
		if err != nil {
			return err
		}
		c.Value = value
	}
	for _, list := range []struct {
		conditions []*Condition
		nodes      *yaml.Node
	}{{c.All, member(n, "all")}, {c.Any, member(n, "any")}} {
		if list.nodes == nil || list.nodes.Kind != yaml.SequenceNode {
			continue
		}
		for i, sub := range list.conditions {
			if i >= len(list.nodes.Content) {
				break
			}
			if err := setValue(sub, list.nodes.Content[i]); err != nil {
				return err
			}
		}
	}
	return setValue(c.Not, member(n, "not"))
}

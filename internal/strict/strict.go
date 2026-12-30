// Package strict reads JSON the way every reader has to agree on.
//
// The documents of UPDS are about permissions. One that is only half understood must not be
// acted on, and two readers of the same bytes must not read two different documents. Go's own
// decoder is lenient in three ways that matter here: it matches a member's name without regard
// to case, it lets the last of two members with one name win, and it stops reading after the
// first value. JSON refuses all three.
package strict

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
)

// ErrNull is the refusal of null where the type says what stands there.
var ErrNull = errors.New("null where a value is expected")

// MaxDepth is how deep the objects and lists of a document may be nested. The document itself
// is the first level: an object in a list in an object is three levels. A text or a number
// inside adds none.
const MaxDepth = 100

// JSON decodes one JSON value into a Go value. It refuses:
//
//   - a member the Go type does not have, or one of its members under another spelling,
//   - a name that appears twice in one object, in any spelling (decoders differ on which wins),
//   - null where the Go type says what stands there: Go reads it as if the member were absent,
//     and a reader in another language refuses it or reads a zero,
//   - anything after the value,
//   - a value nested deeper than MaxDepth. The documents read this way are a few levels deep,
//     and a text of a million opening brackets is an attack on whoever walks it.
//
// Names are checked through structs, pointers, lists and the values of maps. The names of a map
// are data and are free. A type that decodes itself (a time, for one) is left to itself. The
// types read this way have no embedded structs.
func JSON(b []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var unknown error
	if err := names(dec, reflect.TypeOf(into), &unknown, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("something follows the value")
	}
	if unknown != nil {
		return unknown
	}
	dec = json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

// names walks the tokens of one JSON value beside the Go type it is read into. In every object
// it refuses a name that stands twice, in any spelling. In an object that is read into a
// struct, a name that is not exactly one of the struct's is noted in unknown (the first one),
// and the walk goes on: a name that stands twice anywhere in the value is the graver fault and
// is reported first. A nil type is a free value: nothing is known about its names but that none
// may stand twice. Null is refused wherever the type is known, and is free inside a free value.
func names(dec *json.Decoder, t reflect.Type, unknown *error, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	// Objects and lists are what nests. The walk goes one call deeper with each, so it stops
	// here, before it follows one more.
	if _, opens := tok.(json.Delim); opens && depth >= MaxDepth {
		return fmt.Errorf("nested deeper than %d levels", MaxDepth)
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if tok == nil && t != nil {
		return ErrNull
	}
	if t != nil && (t.Kind() == reflect.Interface || decodesItself(t)) {
		t = nil // free from here on: anything may stand inside it
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		var members map[string]reflect.Type // of a struct
		var values reflect.Type             // of a map
		if t != nil {
			switch t.Kind() {
			case reflect.Struct:
				members = membersOf(t)
			case reflect.Map:
				values = t.Elem()
			}
		}
		seen := map[string]bool{}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := tok.(string)
			if key := strings.ToLower(name); seen[key] {
				return fmt.Errorf("the name %q appears twice in one object", name)
			} else {
				seen[key] = true
			}
			member := values
			if members != nil {
				mt, known := members[name]
				if !known && *unknown == nil {
					*unknown = fmt.Errorf("unknown field %q", name)
				}
				member = mt // nil for a name the struct does not have: its value is walked as free
			}
			if err := names(dec, member, unknown, depth+1); err != nil {
				return err
			}
		}
	case '[':
		var items reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			items = t.Elem()
		}
		for dec.More() {
			if err := names(dec, items, unknown, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // the closing bracket
	return err
}

var unmarshaler = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// decodesItself reports whether values of the type read their own JSON.
func decodesItself(t reflect.Type) bool {
	return t.Implements(unmarshaler) || reflect.PointerTo(t).Implements(unmarshaler)
}

var memberCache sync.Map // reflect.Type → map[string]reflect.Type

// membersOf returns a struct's JSON members by their exact names.
func membersOf(t reflect.Type) map[string]reflect.Type {
	if m, ok := memberCache.Load(t); ok {
		return m.(map[string]reflect.Type)
	}
	members := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			members[name] = t.Field(i).Type
		}
	}
	memberCache.Store(t, members)
	return members
}

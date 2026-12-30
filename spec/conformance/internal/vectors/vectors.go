// Package vectors makes the conformance vectors that need a program to make them: signatures,
// digests and compressed bytes. It uses the Go standard library only. Nothing here comes from
// the reference implementation, so the reference is held against vectors it did not write.
package vectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Files returns every generated file by its path under the conformance directory.
func Files() (map[string][]byte, error) {
	out := map[string][]byte{}
	for name, make := range map[string]func() (any, error){
		"order/keys.json":      keysFile,
		"order/cases.json":     orderCases,
		"order/scenarios.json": scenarios,
		"order/receipts.json":  receiptCases,
		"order/polls.json":     pollCases,
		"request/cases.json":   requestCases,
		"bundle/cases.json":    bundleCases,
	} {
		v, err := make()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", " ")
		if err := enc.Encode(v); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out[name] = b.Bytes()
	}
	bundles, err := bundleFiles()
	if err != nil {
		return nil, err
	}
	for name, b := range bundles {
		out["bundle/"+name] = b
	}
	return out, nil
}

// Write writes the generated files under root.
func Write(root string) error {
	files, err := Files()
	if err != nil {
		return err
	}
	for name, b := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ---- keys ----

// A key of the vectors. Its seed is the SHA-256 of a sentence, so anybody can make it again.
type key struct {
	name string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

const seedPrefix = "upds conformance vectors, a key nobody may trust: "

func newKey(name string) key {
	seed := sha256.Sum256([]byte(seedPrefix + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return key{name: name, priv: priv, pub: priv.Public().(ed25519.PublicKey)}
}

var (
	service      = newKey("the approval service")
	serviceNext  = newKey("the approval service, its next key")
	stranger     = newKey("a stranger")
	grantorProd  = newKey("the grantor of prod")
	grantorStage = newKey("the grantor of staging")
)

func (k key) public() string { return "ed25519:" + base64.StdEncoding.EncodeToString(k.pub) }

func (k key) id() string {
	sum := sha256.Sum256(k.pub)
	return hex.EncodeToString(sum[:8])
}

func keysFile() (any, error) {
	type entry struct {
		Name   string `json:"name"`
		Seed   string `json:"seed"`
		Public string `json:"public"`
		KeyID  string `json:"key_id"`
	}
	var keys []entry
	for _, k := range []key{service, serviceNext, stranger, grantorProd, grantorStage} {
		keys = append(keys, entry{k.name, "ed25519:" + base64.StdEncoding.EncodeToString(k.priv.Seed()), k.public(), k.id()})
	}
	return map[string]any{
		"about": "The keys the vectors are signed with. They are published here, so they protect nothing: never give one of them to a grantor or an approval service. Each seed is the SHA-256 of the sentence '" + seedPrefix + "' followed by the key's name. A key is written as in document 3, O-2.",
		"keys":  keys,
	}, nil
}

// ---- envelopes ----

const (
	orderType   = "application/vnd.upds.grant-order+json"
	receiptType = "application/vnd.upds.grant-receipt+json"
	pollType    = "application/vnd.upds.grant-poll+json"
)

type signature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

// pae is the pre-authentication encoding of DSSE: what is signed.
func pae(payloadType, payload string) []byte {
	return []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " " + payload)
}

func sigOf(payloadType, payload string, k key) signature {
	return signature{KeyID: k.id(), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, pae(payloadType, payload)))}
}

// sign wraps a payload in an envelope, signed by each of the keys.
func sign(payloadType, payload string, keys ...key) envelope {
	e := envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString([]byte(payload)), Signatures: []signature{}}
	for _, k := range keys {
		e.Signatures = append(e.Signatures, sigOf(payloadType, payload, k))
	}
	return e
}

// ---- JSON objects written member by member ----

// A JSON object as its members in order, each value already JSON. It can hold what a JSON
// library would never write: a member twice, a member in another spelling.
type object []member

type member struct{ name, raw string }

func str(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

func list(items ...string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = str(s)
	}
	return "[" + strings.Join(quoted, ",") + "]"
}

func (o object) text() string {
	parts := make([]string, len(o))
	for i, m := range o {
		parts[i] = str(m.name) + ":" + m.raw
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// set replaces the value of a member, or adds the member at the end.
func (o object) set(name, raw string) object {
	out := append(object{}, o...)
	for i := range out {
		if out[i].name == name {
			out[i].raw = raw
			return out
		}
	}
	return append(out, member{name, raw})
}

// add adds a member at the end, also when the object has one of that name.
func (o object) add(name, raw string) object {
	return append(append(object{}, o...), member{name, raw})
}

func (o object) without(names ...string) object {
	var out object
	for _, m := range o {
		drop := false
		for _, n := range names {
			drop = drop || m.name == n
		}
		if !drop {
			out = append(out, m)
		}
	}
	return out
}

func (o object) rename(name, to string) object {
	out := append(object{}, o...)
	for i := range out {
		if out[i].name == name {
			out[i].name = to
		}
	}
	return out
}

func digestOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

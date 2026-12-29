package main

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
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/order"
)

// passage is one grant order as it travels: what the approval service signs, the envelope it
// travels in, what a grantor refuses, and the grantor's receipt. It is made when the site is
// built. The order is built by the broker's own function for the AWS example change, and it is
// signed and checked by the reference code, with keys made for this page.
type passage struct {
	Parts    []orderPart
	Envelope string
	Refused  []refusal
	Receipt  string
}

// orderPart is a group of the order's fields with what they are for.
type orderPart struct{ JSON, Title, Text string }

// refusal is one way an order is wrong, and what the grantor's check says about it.
type refusal struct{ What, Says string }

// pageKey makes a key for the page from a fixed text, so that the site is the same on every
// build. It guards nothing.
func pageKey(text string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("upds site, a key made for a page: " + text))
	return ed25519.NewKeyFromSeed(seed[:])
}

func loadPassage(repo string, permissions []string, ttl time.Duration) (*passage, error) {
	plan, err := os.ReadFile(filepath.Join(repo, "examples", "aws-localstack", "plan-create.json"))
	if err != nil {
		return nil, err
	}
	planSum := sha256.Sum256(plan)
	service, grantor := pageKey("the approval service"), pageKey("the grantor of prod")
	servicePub, grantorPub := service.Public().(ed25519.PublicKey), grantor.Public().(ed25519.PublicKey)

	// The approved request, as the broker holds it when the last approval is in.
	target := &broker.Target{Name: "prod", Platform: "aws", AWS: &broker.AWSTarget{Role: "terraform-apply", PolicyName: "upds-prod"}}
	request := &broker.Request{
		ID: "req-" + fixedID, Target: "prod", Phase: broker.PhaseApply, Platform: "aws", Grantee: "role/terraform-apply",
		PlanSHA256: hex.EncodeToString(planSum[:]), TTL: int64(ttl / time.Second), Permissions: permissions,
		Run:       map[string]string{"repository": "acme/infra", "ref": "refs/heads/main", "run_id": "9001", "actor": "carol"},
		Approvals: []broker.Decision{{Approver: "alex", Method: "passkey", At: exampleNow.Add(-40 * time.Second)}},
	}
	request.Hash = broker.ApprovalHash(request)
	o, _ := broker.OrderFor("https://approve.example.com", target, request, exampleNow, broker.DefaultOrderWait)
	sealed, err := o.Seal(service)
	if err != nil {
		return nil, fmt.Errorf("site: the example order cannot be sealed: %w", err)
	}
	// The grantor's check, a few seconds later, with the service's public key.
	at := exampleNow.Add(6 * time.Second)
	if _, err := order.Open(sealed, "prod", "aws", at, servicePub); err != nil {
		return nil, fmt.Errorf("site: the example order does not pass a grantor's check: %w", err)
	}

	p := &passage{}
	raw, _ := json.Marshal(o)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	group := func(title, text string, names ...string) error {
		var lines []string
		for _, name := range names {
			v, ok := fields[name]
			if !ok {
				return fmt.Errorf("site: the order has no field %q", name)
			}
			delete(fields, name)
			lines = append(lines, fmt.Sprintf("%q: %s", name, strings.TrimSpace(strings.ReplaceAll(pretty(v), "\n", "\n"))))
		}
		p.Parts = append(p.Parts, orderPart{JSON: strings.Join(lines, ",\n"), Title: title, Text: text})
		return nil
	}
	for _, g := range []struct {
		title, text string
		names       []string
	}{
		{"What is ordered", "One request, by its id. The approval service that signed it, the grantor it is for, and who receives the grant. The grantor compares all four with what it was set up with. It does not take the grantee from the order.",
			[]string{"upds_order", "id", "action", "issuer", "target", "platform", "grantee"}},
		{"Exactly these", fmt.Sprintf("The %d permissions the tool derived from the plan, sorted, each once. Nothing is added on the way.", len(permissions)),
			[]string{"permissions"}},
		{"When", "The order may be started on until not_after. The grant ends at expires, to the second. The grantor writes that moment into the grant, and the platform ends it.",
			[]string{"issued", "not_after", "expires"}},
		{"What was approved, and by whom", "The digest of the plan, the digest the approver's passkey signed, the run that asked, and who said yes. A grantor can refuse an order nobody approved.",
			[]string{"plan_sha256", "request_hash", "run", "approvals"}},
	} {
		if err := group(g.title, g.text, g.names...); err != nil {
			return nil, err
		}
	}
	if len(fields) != 0 {
		return nil, fmt.Errorf("site: the order has fields the page does not show: %v", fields)
	}

	// The envelope, with what is long shortened.
	sig := sealed.Signatures[0]
	// In the envelope's own order of fields.
	shown := order.Envelope{
		PayloadType: sealed.PayloadType,
		Payload:     fmt.Sprintf("%s… (%s characters)", sealed.Payload[:16], number(float64(len(sealed.Payload)))),
		Signatures:  []order.Signature{{KeyID: sig.KeyID, Sig: sig.Sig[:16] + "…"}},
	}
	if p.Envelope, err = inOrder(shown); err != nil {
		return nil, err
	}

	// What a grantor refuses. Each is tried here, and the words are the check's own.
	resign := func(change func(map[string]any)) *order.Envelope {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		change(m)
		b, _ := json.Marshal(m)
		e, _ := order.Sign(order.OrderType, b, service)
		return e
	}
	tampered := *sealed
	payload, _ := base64.StdEncoding.DecodeString(sealed.Payload)
	tampered.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), permissions[0], "iam:PassRole", 1)))
	stranger, _ := o.Seal(pageKey("someone else"))
	for _, c := range []struct {
		what   string
		e      *order.Envelope
		target string
		at     time.Time
	}{
		{"A permission is changed after the order was signed", &tampered, "prod", at},
		{"The order is signed by a key the grantor was not given", stranger, "prod", at},
		{"The order is for another target", sealed, "staging", at},
		{"The order arrives ten minutes late", sealed, "prod", exampleNow.Add(10 * time.Minute)},
		{"The order carries a field the grantor does not know", resign(func(m map[string]any) { m["also_grant"] = []string{"iam:*"} }), "prod", at},
		{"The order asks for a grant of two days", resign(func(m map[string]any) { m["expires"] = exampleNow.Add(48 * time.Hour) }), "prod", at},
		{"The order names nobody who approved", resign(func(m map[string]any) { delete(m, "approvals") }), "prod", at},
	} {
		_, err := order.Open(c.e, c.target, "aws", c.at, servicePub)
		if err == nil {
			return nil, fmt.Errorf("site: the page says a grantor refuses this, and the check accepts it: %s", c.what)
		}
		p.Refused = append(p.Refused, refusal{What: c.what, Says: strings.TrimPrefix(err.Error(), "order: ")})
	}

	// The grantor's answer, signed with its own key and held against the order as it was sent.
	receipt := &order.Receipt{Version: order.Version, Order: o.ID, OrderSHA256: order.Digest(sealed), Target: "prod", Platform: "aws",
		Status: order.StatusGranted, Detail: "inline policy upds-prod on role terraform-apply, until " + o.Expires.Format(time.RFC3339),
		At: exampleNow.Add(7 * time.Second)}
	answer, err := receipt.Seal(grantor)
	if err != nil {
		return nil, err
	}
	if _, err := order.OpenReceipt(answer, sealed, o, exampleNow.Add(8*time.Second), grantorPub); err != nil {
		return nil, fmt.Errorf("site: the example receipt does not pass the approval service's check: %w", err)
	}
	if p.Receipt, err = inOrder(receipt); err != nil {
		return nil, err
	}
	return p, nil
}

// inOrder writes a value as indented JSON with its fields in their own order.
func inOrder(v any) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // the page escapes it once, when it is printed
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSpace(b.String()), nil
}

package main

import (
	"bytes"
	"context"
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
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/grantor"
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

// The example's run and request. The run is the one the other pages name. The request's id has
// the shape the broker gives one: 26 characters of base32.
const (
	exampleRun     = "4711"
	exampleRequest = "k3m7q2x5v6b4n3c6d2f7g2h5j7"
)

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
	service, grantorKey := pageKey("the approval service"), pageKey("the grantor of prod")
	servicePub, grantorPub := service.Public().(ed25519.PublicKey), grantorKey.Public().(ed25519.PublicKey)

	// The approved request, as the broker holds it when the last approval is in. It is the run
	// of the other pages' example, and its id has the shape the broker gives a request.
	target := &broker.Target{Name: "prod", Platform: "aws", AWS: &broker.AWSTarget{Role: "terraform-apply", PolicyName: "upds-prod"}}
	request := &broker.Request{
		ID: exampleRequest, Target: "prod", Phase: broker.PhaseApply, Platform: "aws", Grantee: "role/terraform-apply",
		PlanSHA256: hex.EncodeToString(planSum[:]), TTL: int64(ttl / time.Second), Permissions: permissions,
		Run:       map[string]string{"repository": "acme/infra", "ref": "refs/heads/main", "run_id": exampleRun, "actor": "carol"},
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
			// The value as the order has it, with its own order of fields. Only the long list
			// of permissions is shortened.
			shown := ""
			if name == "permissions" {
				shown = strings.TrimSpace(pretty(v))
			} else {
				var b bytes.Buffer
				if err := json.Indent(&b, v, "", "  "); err != nil {
					return err
				}
				shown = b.String()
			}
			lines = append(lines, fmt.Sprintf("%q: %s", name, shown))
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
		{"What was approved, and by whom", "The digest of the plan, the digest the approval was given for, the run that asked, and who said yes. A grantor can refuse an order nobody approved.",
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

	// What a grantor refuses. Each is tried here, and the words are the check's own. Each case
	// names what its refusal has to say, so that a row can never show the words of another rule.
	resign := func(change func(map[string]any)) (*order.Envelope, error) {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		change(m)
		b, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		return order.Sign(order.OrderType, b, service)
	}
	tampered := *sealed
	payload, err := base64.StdEncoding.DecodeString(sealed.Payload)
	if err != nil {
		return nil, err
	}
	tampered.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), permissions[0], "iam:PassRole", 1)))
	stranger, err := o.Seal(pageKey("someone else"))
	if err != nil {
		return nil, err
	}
	unknownField, err := resign(func(m map[string]any) { m["also_grant"] = []string{"iam:*"} })
	if err != nil {
		return nil, err
	}
	twoDays, err := resign(func(m map[string]any) { m["expires"] = exampleNow.Add(48 * time.Hour) })
	if err != nil {
		return nil, err
	}
	nobody, err := resign(func(m map[string]any) { delete(m, "approvals") })
	if err != nil {
		return nil, err
	}
	for _, c := range []struct {
		what   string
		e      *order.Envelope
		target string
		at     time.Time
		says   string
	}{
		{"A permission is changed after the order was signed", &tampered, "prod", at, "does not verify"},
		{"The order is signed by a key the grantor was not given", stranger, "prod", at, "no signature by a trusted key"},
		{"The order is for another target", sealed, "staging", at, "this grantor guards"},
		{"The order arrives ten minutes late", sealed, "prod", exampleNow.Add(10 * time.Minute), "it could be carried out until"},
		{"The order carries a field the grantor does not know", unknownField, "prod", at, "unknown field"},
		{"The order asks for a grant of two days", twoDays, "prod", at, "a grant ends after it was issued, and at most"},
		{"The order names nobody who approved", nobody, "prod", at, "a grant nobody approved"},
	} {
		_, err := order.Open(c.e, c.target, "aws", c.at, servicePub)
		if err == nil {
			return nil, fmt.Errorf("site: the page says a grantor refuses this, and the check accepts it: %s", c.what)
		}
		if !strings.Contains(err.Error(), c.says) {
			return nil, fmt.Errorf("site: %q is refused for another reason than the page means: %v", c.what, err)
		}
		p.Refused = append(p.Refused, refusal{What: c.what, Says: strings.TrimPrefix(err.Error(), "order: ")})
	}

	// The grantor's answer. The grantor's own code writes the grant, onto a stand-in for IAM, and
	// its own words say where. The receipt is signed with the grantor's key and held against the
	// order as it was sent.
	config, err := grantor.ParseConfig([]byte("broker: https://approve.example.com\nbroker_keys: [\"" + order.FormatPublic(servicePub) +
		"\"]\ntarget: prod\nplatform: aws\naws: {role: terraform-apply, policy_name: upds-prod}\n"))
	if err != nil {
		return nil, err
	}
	platform := grantor.OnAWS{API: &grant.AWS{IAM: &recordingIAM{}, Now: func() time.Time { return at }}}
	written, where, err := platform.Write(context.Background(), config, o, "o-"+strings.Repeat("0", 16)+fixedID, "the example order")
	if err != nil {
		return nil, fmt.Errorf("site: the grantor's code does not write the example grant: %w", err)
	}
	receipt := &order.Receipt{Version: order.Version, Order: o.ID, OrderSHA256: order.Digest(sealed), Target: "prod", Platform: "aws",
		Status: order.StatusGranted, Detail: grantor.Detail(where, written), At: exampleNow.Add(7 * time.Second)}
	answer, err := receipt.Seal(grantorKey)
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

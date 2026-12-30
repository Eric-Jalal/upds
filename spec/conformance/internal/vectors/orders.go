package vectors

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Every vector happens around this moment.
var issued = time.Date(2027, 1, 12, 10, 5, 0, 0, time.UTC)

// at is a moment so long after the base order was issued, as it is written in a document.
func at(d time.Duration) string { return issued.Add(d).Format(time.RFC3339) }

const issuer = "https://approve.example.com"

// baseOrder is an order to grant that every grantor of target prod on AWS may carry out.
func baseOrder() object {
	return object{
		{"upds_order", str("1")},
		{"id", str("r-7f3c2a9e")},
		{"action", str("grant")},
		{"issuer", str(issuer)},
		{"target", str("prod")},
		{"platform", str("aws")},
		{"grantee", str("terraform-apply")},
		{"permissions", list("ec2:RunInstances", "s3:CreateBucket")},
		{"issued", str(at(0))},
		{"not_after", str(at(10 * time.Minute))},
		{"expires", str(at(30 * time.Minute))},
		{"plan_sha256", str(digestOf("the plan"))},
		{"request_hash", str(digestOf("the approved request"))},
		{"run", `{"repository":"acme/infra","run_id":"9001"}`},
		{"approvals", approvals("alex", "passkey", at(-time.Minute))},
	}
}

// baseEnd is an order to end the grant of the base order.
func baseEnd() object {
	return object{
		{"upds_order", str("1")},
		{"id", str("r-7f3c2a9e")},
		{"action", str("end")},
		{"issuer", str(issuer)},
		{"target", str("prod")},
		{"platform", str("aws")},
		{"grantee", str("terraform-apply")},
		{"issued", str(at(time.Minute))},
		{"not_after", str(at(11 * time.Minute))},
	}
}

func approvals(approver, method, when string) string {
	return `[{"approver":` + str(approver) + `,"method":` + str(method) + `,"at":` + str(when) + `}]`
}

// many is so many permissions, sorted.
func many(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = fmt.Sprintf("x:p%04d", i)
	}
	return list(items...)
}

type orderCase struct {
	Name   string `json:"name"`
	Rule   string `json:"rule"`
	Why    string `json:"why"`
	Now    string `json:"now"`
	Accept bool   `json:"accept"`
	// Many marks an order of thousands of permissions. Its text is left out here, it is in
	// the envelope.
	Many bool `json:"many,omitempty"`
	// NotText marks an order whose payload is not UTF-8. Such a text cannot stand in a JSON
	// file. It is in the envelope.
	NotText  bool     `json:"not_text,omitempty"`
	Payload  string   `json:"payload_text,omitempty"`
	Envelope envelope `json:"envelope"`
}

func grantorOfVectors() map[string]any {
	return map[string]any{
		"target": "prod", "platform": "aws", "issuer": issuer, "grantee": "terraform-apply",
		"trusted": []string{service.public(), serviceNext.public()},
	}
}

func orderCases() (any, error) {
	var cases []orderCase
	now := at(30 * time.Second)
	put := func(accept bool, rule, name, why, now, payload string, e envelope) {
		c := orderCase{Name: name, Rule: rule, Why: why, Now: now, Accept: accept, Payload: payload, Envelope: e}
		if len(payload) > 4000 {
			c.Many, c.Payload = true, ""
		}
		if !utf8.ValidString(payload) {
			c.NotText, c.Payload = true, ""
		}
		cases = append(cases, c)
	}
	ok := func(rule, name, why string, o object) {
		put(true, rule, name, why, now, o.text(), sign(orderType, o.text(), service))
	}
	no := func(rule, name, why string, o object) {
		put(false, rule, name, why, now, o.text(), sign(orderType, o.text(), service))
	}
	base := baseOrder()
	text := base.text()

	// ---- orders a grantor may carry out ----
	ok("O-6", "a grant", "Signed by a key the grantor was given, for its target and platform, from its approval service, in time.", base)
	put(true, "O-2", "signed by the second key the grantor trusts", "A grantor may trust several keys, so that a key can be replaced without a gap.", now, text, sign(orderType, text, serviceNext))
	noID := sign(orderType, text, service)
	noID.Signatures[0].KeyID = ""
	put(true, "O-3", "a signature with no key id", "A key id is a hint. A signature without one is tried against each trusted key.", now, text, noID)
	otherID := sign(orderType, text, service)
	otherID.Signatures[0].KeyID = "the-service-key-of-2027"
	put(true, "O-3", "a key id written another way", "A key id that names none of the reader's keys is tried against each of them.", now, text, otherID)
	put(true, "O-3", "a stranger's signature beside the service's", "A signature that fits no trusted key is passed over. The other one is valid.", now, text, sign(orderType, text, stranger, service))
	urlSafe := sign(orderType, text, service)
	urlSafe.Payload = base64.RawURLEncoding.EncodeToString([]byte(text))
	sig, _ := base64.StdEncoding.DecodeString(urlSafe.Signatures[0].Sig)
	urlSafe.Signatures[0].Sig = base64.RawURLEncoding.EncodeToString(sig)
	put(true, "O-1", "base64 in the URL-safe alphabet without padding", "A reader takes base64 in either alphabet, with or without padding.", now, text, urlSafe)
	ok("O-5", "only the members a grant needs", "plan_sha256, run and slot are optional.", base.without("plan_sha256", "run"))
	ok("O-5", "slot 0 written out", "A slot is not negative. Slot 0 is the one every target has.", base.add("slot", "0"))
	ok("R-24", "approved by a rule, and it says so", "An order no person approved names the rule as its approver.", base.set("approvals", approvals("policy", "plan-reads", at(-time.Second))))
	offset := base.set("issued", str("2027-01-12T12:05:00.000+02:00")).set("not_after", str("2027-01-12T12:15:00+02:00")).
		set("expires", str("2027-01-12T05:35:00.5-05:00")).set("approvals", approvals("alex", "passkey", "2027-01-12T10:04:00.25Z"))
	ok("README", "times with an offset and with fractions of a second", "A reader takes every RFC 3339 time. These are the moments of the plain grant.", offset)
	put(true, "O-8", "issued a minute ahead of the grantor's clock", "Two clocks may differ by two minutes.", at(-time.Minute), text, sign(orderType, text, service))
	put(true, "O-8", "a minute past not_after", "Two clocks may differ by two minutes, at this end too.", at(11*time.Minute), text, sign(orderType, text, service))
	ok("O-8", "an order that may wait a whole hour", "not_after is at most one hour after issued.", base.set("not_after", str(at(time.Hour))).set("expires", str(at(2*time.Hour))))
	ok("O-9", "the longest grant", "A grant ends at most 12 hours after it was issued.", base.set("expires", str(at(12*time.Hour))))
	ok("O-9", "an approval dated a minute after the order", "An approval's time may be ahead of the order's by the tolerance of two clocks.", base.set("approvals", approvals("alex", "passkey", at(time.Minute))))
	ok("O-9", "3,000 permissions", "The most an order may carry.", base.set("permissions", many(3000)))
	end := baseEnd()
	ok("O-10", "an order to end", "It carries no permissions and no end time.", end)
	ok("O-5", "an id of 128 bytes", "The longest id.", base.set("id", str("r-"+strings.Repeat("a", 126))))

	// ---- the envelope ----
	put(false, "O-3", "signed by a key the grantor was not given", "No signature by a trusted key.", now, text, sign(orderType, text, stranger))
	changed := base.set("permissions", list("ec2:RunInstances", "iam:CreateUser", "s3:CreateBucket")).text()
	swapped := sign(orderType, text, service)
	swapped.Payload = base64.StdEncoding.EncodeToString([]byte(changed))
	put(false, "O-3", "changed after it was signed", "The signature is over another payload.", now, changed, swapped)
	broken := sign(orderType, text, serviceNext)
	broken.Signatures = append([]signature{{KeyID: service.id(), Sig: sigOf(orderType, changed, service).Sig}}, broken.Signatures...)
	put(false, "O-3", "a signature that names a trusted key and does not verify, beside one that does", "It is an error. It is not passed over in favour of the other signature.", now, text, broken)
	put(false, "O-3", "a signature that is not base64, under a trusted key's id", "It names a trusted key and does not verify.", now, text, envelope{orderType, base64.StdEncoding.EncodeToString([]byte(text)), []signature{{KeyID: service.id(), Sig: "not base64 at all!"}}})
	put(false, "O-3", "no signature", "An envelope with no signature proves nothing.", now, text, envelope{orderType, base64.StdEncoding.EncodeToString([]byte(text)), []signature{}})
	put(false, "O-1", "signed as a receipt", "The payload type is not an order's, although the signature is valid for it.", now, text, sign(receiptType, text, service))
	asOrder := sign(receiptType, text, service)
	asOrder.PayloadType = orderType
	put(false, "O-1", "a signature made under another payload type", "The payload type is part of what is signed.", now, text, asOrder)

	// ---- strict reading ----
	no("O-4", "a member this version does not define", "A grantor does not carry out an order it only half understands.", base.add("also", str("iam:*")))
	no("O-4", "a member in another case", "permissions is not Permissions. Some JSON readers would take it.", base.rename("permissions", "Permissions"))
	no("O-4", "the same member twice", "Readers differ on which of the two wins.", base.add("permissions", list("iam:CreateUser")))
	no("O-4", "the same member in two spellings", "One reader takes the second for the first, another passes it over.", base.add("Grantee", str("admin")))
	no("O-4", "a name twice inside run", "Also in an object whose names are free.", base.set("run", `{"repository":"acme/infra","repository":"someone/else"}`))
	no("O-4", "a name in two spellings inside run", "One object holds one name once, in whatever spelling.", base.set("run", `{"repository":"acme/infra","Repository":"someone/else"}`))
	no("O-4", "null for a member", "null is not a value any member takes. One reader takes it for absent, another refuses it.", base.set("plan_sha256", "null"))
	no("O-4", "nested deeper than 100 levels", "A reader follows 100 levels of objects and lists and no more, so that a text of nothing but opening brackets cannot harm it.", base.set("run", `{"depth":`+strings.Repeat("[", 100)+strings.Repeat("]", 100)+`}`))
	no("O-4", "half a character in a text", "The escape \\ud800 names a surrogate with no partner. One reader puts a replacement character there and another keeps the half, and the two have read two orders.", base.set("approvals", `[{"approver":"alex\ud800","method":"passkey","at":"`+at(-time.Minute)+`"}]`))
	no("O-4", "a text that is not UTF-8", "A byte that is no character, in a member that is free text. A reader that puts something else in its place has read another order than the one that was signed.", base.set("run", "{\"repository\":\"acme/infra\xe9\",\"run_id\":\"9001\"}"))
	no("O-4", "an unknown member inside an approval", "Strict reading holds at every level.", base.set("approvals", `[{"approver":"alex","method":"passkey","at":"`+at(-time.Minute)+`","on_behalf_of":"sam"}]`))
	put(false, "O-4", "something after the order", "The payload is one JSON object.", now, text+` {"permissions":["iam:CreateUser"]}`, sign(orderType, text+` {"permissions":["iam:CreateUser"]}`, service))
	put(false, "O-4", "an order inside a list", "The payload is one JSON object.", now, "["+text+"]", sign(orderType, "["+text+"]", service))
	put(false, "O-4", "not JSON", "The payload is one JSON object.", now, "grant everything", sign(orderType, "grant everything", service))
	no("README", "a version the reader does not know", "A reader refuses a version it does not know.", base.set("upds_order", str("2")))
	no("README", "a time that is not a time", "A moment is written as in RFC 3339.", base.set("issued", str("this morning")))

	// ---- whose order it is ----
	no("O-7", "for another target", "It is another grantor's to carry out.", base.set("target", str("staging")))
	no("O-7", "for another platform", "This grantor grants on AWS.", base.set("platform", str("gcp")))
	no("O-7", "issued by another approval service", "Signed by a key the grantor trusts, and not by the service it asks.", base.set("issuer", str("https://approve.staging.example.com")))

	// ---- time ----
	put(false, "O-8", "issued three minutes in the future", "Beyond what two clocks may differ.", at(-3*time.Minute), text, sign(orderType, text, service))
	put(false, "O-8", "three minutes past not_after", "It has waited too long.", at(13*time.Minute), text, sign(orderType, text, service))
	no("O-8", "an order that may wait for more than an hour", "not_after is at most one hour after issued.", base.set("not_after", str(at(61*time.Minute))).set("expires", str(at(2*time.Hour))))
	no("O-8", "not_after before issued", "An order cannot be over before it begins.", base.set("not_after", str(at(-time.Minute))))
	no("O-5", "no issued", "An order says when it was signed.", base.without("issued"))
	no("O-5", "no not_after", "An order says until when it may be carried out.", base.without("not_after"))

	// ---- a grant ----
	no("O-9", "a grant of nothing", "A grant has at least one permission.", base.set("permissions", "[]"))
	no("O-9", "a grant with no permissions member", "A grant has at least one permission.", base.without("permissions"))
	no("O-9", "permissions that are not sorted", "Sorted by code point, so that one grant has one text.", base.set("permissions", list("s3:CreateBucket", "ec2:RunInstances")))
	no("O-9", "a permission twice", "Each once.", base.set("permissions", list("ec2:RunInstances", "ec2:RunInstances", "s3:CreateBucket")))
	no("O-9", "a permission with a space", "A permission holds no whitespace.", base.set("permissions", list("ec2:RunInstances", "s3:* iam:*")))
	no("O-9", "a permission with a no-break space", "White space of any kind: here U+00A0, which looks like nothing at all on a page.", base.set("permissions", list("ec2:RunInstances", "s3:Create\u00a0Bucket")))
	no("O-9", "a permission with a line feed", "White space of any kind.", base.set("permissions", list("ec2:RunInstances", "s3:CreateBucket\niam:CreateUser")))
	no("O-9", "an empty permission", "None is empty.", base.set("permissions", list("", "ec2:RunInstances")))
	no("O-9", "3,001 permissions", "At most 3,000.", base.set("permissions", many(3001)))
	no("O-9", "a grant nobody approved", "A grant names at least one approval.", base.set("approvals", "[]"))
	no("O-9", "a grant with no approvals member", "A grant names at least one approval.", base.without("approvals"))
	no("O-9", "an approval that names nobody", "An approval names its approver.", base.set("approvals", approvals("", "passkey", at(-time.Minute))))
	no("O-9", "an approval that does not say how", "An approval names its method.", base.set("approvals", `[{"approver":"alex","at":"`+at(-time.Minute)+`"}]`))
	no("O-9", "an approval with no time", "An approval says when.", base.set("approvals", `[{"approver":"alex","method":"passkey"}]`))
	no("O-9", "an approval dated three minutes after the order", "Nobody approves an order after it was signed.", base.set("approvals", approvals("alex", "passkey", at(3*time.Minute))))
	no("O-9", "a grant without the digest that was approved", "A grant names what people approved.", base.without("request_hash"))
	no("O-9", "a grant with no end", "A grant says when it ends.", base.without("expires"))
	no("O-9", "a grant that ends before it was issued", "It ends after it was issued.", base.set("expires", str(at(-time.Minute))))
	no("O-9", "a grant that ends when it was issued", "It ends after it was issued.", base.set("expires", str(at(0))))
	no("O-9", "a grant of twelve hours and a second", "At most 12 hours.", base.set("expires", str(at(12*time.Hour+time.Second))))
	no("O-9", "a grant that has already ended", "Its end is twenty seconds after it was issued, and the grantor reads it ten seconds later.", base.set("expires", str(at(20*time.Second))))

	// ---- an end ----
	no("O-10", "an end that carries permissions", "An order to end grants nothing.", end.add("permissions", list("s3:CreateBucket")))
	no("O-10", "an end that carries an end time", "An order to end has none.", end.add("expires", str(at(30*time.Minute))))
	no("O-5", "an end with no grantee", "An order names whose grant it is about.", end.without("grantee"))

	// ---- the members ----
	no("O-5", "an id with a slash", "An id holds no slash.", base.set("id", str("r/7f3c2a9e")))
	no("O-5", "an id with a space", "An id holds no whitespace.", base.set("id", str("r 7f3c2a9e")))
	no("O-5", "an id of 129 bytes", "An id is at most 128 bytes.", base.set("id", str("r-"+strings.Repeat("a", 127))))
	no("O-5", "no id", "An order has an id.", base.without("id"))
	no("O-5", "an action the reader does not know", "An action is grant or end.", base.set("action", str("revoke")))
	no("O-5", "a negative slot", "A slot is not negative.", base.add("slot", "-1"))
	no("O-5", "a grant with no grantee", "A grant names who receives it.", base.without("grantee"))
	no("O-5", "no issuer", "An order names the approval service.", base.without("issuer"))

	return map[string]any{
		"about":   "Orders in their envelopes, each with what a grantor does with it at the moment 'now': accept is true when the order passes every check of document 3, 3.3, that looks at the order alone (O-6 to O-10). The grantor is the one described under 'grantor'. A case marked 'many' carries thousands of permissions: by document 3 a grantor may carry it out, and a platform may still be unable to hold so much. Its text is left out here, and so is the text of a case marked 'not_text', whose payload is not UTF-8: both are in the envelope. Whether an order was carried out before (O-11), and the grantor's own checks (O-12, O-13), are in scenarios.json.",
		"grantor": grantorOfVectors(),
		"cases":   cases,
	}, nil
}

// ---- scenarios ----

type round struct {
	Now     string   `json:"now"`
	Deliver []string `json:"deliver"`
	Holds   []string `json:"holds"`
}

type scenario struct {
	Name    string         `json:"name"`
	Rule    string         `json:"rule"`
	Why     string         `json:"why"`
	Grantor map[string]any `json:"grantor,omitempty"`
	Rounds  []round        `json:"rounds"`
}

func scenarios() (any, error) {
	withID := func(o object, id string) object { return o.set("id", str(id)) }
	s3 := []string{"s3:CreateBucket", "s3:PutBucketTagging"}
	grant := withID(baseOrder(), "r-1").set("permissions", list(s3...))
	end := withID(baseEnd(), "r-1")
	other := grant.set("permissions", list("iam:CreateUser"))
	toAdmin := withID(baseOrder(), "r-2").set("grantee", str("admin"))
	wide := withID(baseOrder(), "r-3") // ec2:RunInstances and s3:CreateBucket
	narrow := withID(baseOrder(), "r-4").set("permissions", list("s3:CreateBucket"))
	payloads := map[string]string{
		"grant r-1":                      grant.text(),
		"end r-1":                        end.text(),
		"grant r-1 with another content": other.text(),
		"grant r-2 to admin":             toAdmin.text(),
		"grant r-3":                      wide.text(),
		"grant r-4":                      narrow.text(),
	}
	envelopes := map[string]envelope{}
	for name, text := range payloads {
		envelopes[name] = sign(orderType, text, service)
	}
	none := []string{}
	t := func(d time.Duration) string { return at(d) }
	list := []scenario{
		{Name: "a grant, and then its end", Rule: "O-14, O-15", Why: "A grantor writes exactly the order's permissions, and an order to end removes them.",
			Rounds: []round{{t(30 * time.Second), []string{"grant r-1"}, s3}, {t(90 * time.Second), []string{"end r-1"}, none}}},
		{Name: "an order is carried out once", Rule: "O-11", Why: "The order to grant is still valid when its grant has been ended. A second copy finds nothing in its way on the platform. The grantor's memory of what it carried out is what stops it.",
			Rounds: []round{{t(30 * time.Second), []string{"grant r-1"}, s3}, {t(90 * time.Second), []string{"end r-1"}, none}, {t(2 * time.Minute), []string{"grant r-1"}, none}}},
		{Name: "the same order twice in a row", Rule: "O-11", Why: "The grant is written once and stays as it is.",
			Rounds: []round{{t(30 * time.Second), []string{"grant r-1"}, s3}, {t(time.Minute), []string{"grant r-1"}, s3}}},
		{Name: "an end that comes before its grant", Rule: "O-15", Why: "The grant is then not written.",
			Rounds: []round{{t(90 * time.Second), []string{"end r-1"}, none}, {t(2 * time.Minute), []string{"grant r-1"}, none}}},
		{Name: "a grant and its end in one answer", Rule: "O-15, O-20", Why: "Orders to end are carried out first, in whatever order they arrive.",
			Rounds: []round{{t(90 * time.Second), []string{"grant r-1", "end r-1"}, none}}},
		{Name: "another content under the same id", Rule: "O-11", Why: "An order is named by its id and its action. The same name with another content is not the order that was carried out, and is not carried out.",
			Rounds: []round{{t(30 * time.Second), []string{"grant r-1"}, s3}, {t(time.Minute), []string{"grant r-1 with another content"}, s3}}},
		{Name: "a grant to another identity", Rule: "O-12", Why: "Where a grant goes is the grantor's own configuration, whoever signed the order.",
			Rounds: []round{{t(30 * time.Second), []string{"grant r-2 to admin"}, none}}},
		{Name: "the grantor's own ceiling", Rule: "O-13", Why: "An order that reaches beyond it is not carried out, in no part. One under it is.",
			Grantor: map[string]any{"ceiling": map[string]any{"allow": []string{"s3:*"}}},
			Rounds:  []round{{t(30 * time.Second), []string{"grant r-3"}, none}, {t(time.Minute), []string{"grant r-4"}, []string{"s3:CreateBucket"}}}},
		{Name: "a grant ends at its time", Rule: "O-14", Why: "Nothing is delivered in the second round. A minute after the order's end, the identity holds nothing.",
			Rounds: []round{{t(30 * time.Second), []string{"grant r-1"}, s3}, {t(31 * time.Minute), none, none}}},
	}
	return map[string]any{
		"about":     "What a grantor does with orders over time. Each round sets the clock to 'now' and hands the grantor the named envelopes in one answer, in the order given. 'holds' is exactly what the deploy identity holds on the platform when the round is over. The grantor is the one of cases.json, with what a scenario adds under 'grantor'. A ceiling is written here as patterns the grantor's operator allows: how a grantor is given its ceiling is not specified.",
		"grantor":   grantorOfVectors(),
		"payloads":  payloads,
		"envelopes": envelopes,
		"scenarios": list,
	}, nil
}

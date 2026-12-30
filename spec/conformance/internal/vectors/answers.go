package vectors

import (
	"strings"
	"time"
)

// ---- receipts ----

type receiptCase struct {
	Name        string   `json:"name"`
	Rule        string   `json:"rule"`
	Why         string   `json:"why"`
	Now         string   `json:"now"`
	Accept      bool     `json:"accept"`
	OrderText   string   `json:"order_payload_text"`
	Order       envelope `json:"order"`
	ReceiptText string   `json:"receipt_payload_text"`
	Receipt     envelope `json:"receipt"`
}

func baseReceipt(orderText string) object {
	return object{
		{"upds_receipt", str("1")},
		{"order", str("r-7f3c2a9e")},
		{"order_sha256", str(digestOf(orderText))},
		{"target", str("prod")},
		{"platform", str("aws")},
		{"status", str("granted")},
		{"detail", str("inline policy upds-prod on role terraform-apply, until " + at(30*time.Minute))},
		{"at", str(at(7 * time.Second))},
	}
}

func receiptCases() (any, error) {
	var cases []receiptCase
	now := at(10 * time.Second)
	grant, end := baseOrder().text(), baseEnd().text()
	put := func(accept bool, rule, name, why, now, orderText, receiptText string, receipt envelope) {
		cases = append(cases, receiptCase{name, rule, why, now, accept, orderText, sign(orderType, orderText, service), receiptText, receipt})
	}
	ok := func(rule, name, why, orderText string, r object) {
		put(true, rule, name, why, now, orderText, r.text(), sign(receiptType, r.text(), grantorProd))
	}
	no := func(rule, name, why, orderText string, r object) {
		put(false, rule, name, why, now, orderText, r.text(), sign(receiptType, r.text(), grantorProd))
	}
	base := baseReceipt(grant)
	text := base.text()
	ended := baseReceipt(end).set("status", str("ended")).set("detail", str("the grant was removed")).set("at", str(at(70*time.Second)))

	ok("O-17", "granted", "Signed by the grantor of the order's target, for this order as it was sent.", grant, base)
	ok("O-16", "failed, with the reason", "A grantor says when it did not write the grant.", grant, base.set("status", str("failed")).set("detail", str("this grantor grants to terraform-apply only, and the order names admin")))
	ok("O-16", "no detail", "detail is for people and may be left out.", grant, base.without("detail"))
	put(true, "O-16", "ended, for an order to end", "The answer to an order to end.", at(80*time.Second), end, ended.text(), sign(receiptType, ended.text(), grantorProd))
	ok("O-17", "a receipt a minute older than the order", "Two clocks may differ by two minutes.", grant, base.set("at", str(at(-time.Minute))))
	ok("O-17", "a receipt a minute ahead of the service's clock", "Two clocks may differ by two minutes.", grant, base.set("at", str(at(70*time.Second))))

	put(false, "O-17", "signed by the approval service itself", "A receipt is the grantor's word, not the service's.", now, grant, text, sign(receiptType, text, service))
	put(false, "O-17", "signed by the grantor of another target", "Only the grantor of the order's target answers for it.", now, grant, text, sign(receiptType, text, grantorStage))
	no("O-17", "for another order", "It names another id.", grant, base.set("order", str("r-00000000")))
	other := baseOrder().set("permissions", list("s3:CreateBucket")).text()
	no("O-17", "for an order of the same id and another content", "The digest is of another payload. A receipt belongs to one exact order.", grant, base.set("order_sha256", str(digestOf(other))))
	no("O-17", "from another target", "The receipt says staging, the order prod.", grant, base.set("target", str("staging")))
	no("O-17", "from another platform", "The receipt says gcp, the order aws.", grant, base.set("platform", str("gcp")))
	no("O-17", "three minutes older than the order", "Yesterday's granted cannot answer today's order.", grant, base.set("at", str(at(-3*time.Minute))))
	no("O-17", "three minutes in the future", "Beyond what two clocks may differ.", grant, base.set("at", str(at(190*time.Second))))
	wrong := baseReceipt(end).set("at", str(at(70*time.Second)))
	put(false, "O-17", "granted, for an order to end", "An order to end is answered with ended or failed.", at(80*time.Second), end, wrong.text(), sign(receiptType, wrong.text(), grantorProd))
	no("O-17", "ended, for an order to grant", "An order to grant is answered with granted or failed.", grant, base.set("status", str("ended")))
	no("O-16", "a status the reader does not know", "A status is granted, failed or ended.", grant, base.set("status", str("partly")))
	no("O-16", "a digest that is not 64 digits", "A digest is SHA-256 in hexadecimal.", grant, base.set("order_sha256", str("abc123")))
	no("O-16", "a detail of 2,001 bytes", "A detail is at most 2,000 bytes.", grant, base.set("detail", str(strings.Repeat("a", 2001))))
	no("O-16", "no time", "A receipt says when.", grant, base.without("at"))
	no("O-4", "a member this version does not define", "A receipt is read as strictly as an order.", grant, base.add("granted_also", list("iam:*")))
	no("O-4", "the same member twice", "Readers differ on which of the two wins.", grant, base.set("status", str("failed")).add("status", str("granted")))
	no("O-4", "a member in another case", "status is not Status.", grant, base.rename("status", "Status"))
	no("O-4", "half a character in the detail", "The escape \\udc00 names a surrogate with no partner. A receipt is read as strictly as an order.", grant, base.set("detail", `"the grant was written\udc00"`))
	no("README", "a version the reader does not know", "A reader refuses a version it does not know.", grant, base.set("upds_receipt", str("2")))
	put(false, "O-1", "signed as an order", "The payload type is not a receipt's.", now, grant, text, sign(orderType, text, grantorProd))

	return map[string]any{
		"about":   "Receipts in their envelopes, each with the order it is held against and what an approval service does with it at the moment 'now' (document 3, O-16 and O-17). 'grantor_keys' are the keys of the grantor of each target.",
		"service": map[string]any{"issuer": issuer, "grantor_keys": map[string][]string{"prod": {grantorProd.public()}, "staging": {grantorStage.public()}}},
		"cases":   cases,
	}, nil
}

// ---- polls ----

type pollCase struct {
	Name     string   `json:"name"`
	Rule     string   `json:"rule"`
	Why      string   `json:"why"`
	Now      string   `json:"now"`
	Accept   bool     `json:"accept"`
	Payload  string   `json:"payload_text"`
	Envelope envelope `json:"poll"`
}

func pollCases() (any, error) {
	var cases []pollCase
	now := at(6 * time.Second)
	base := object{
		{"upds_poll", str("1")},
		{"issuer", str(issuer)},
		{"target", str("prod")},
		{"at", str(at(5 * time.Second))},
		{"nonce", str("9b1d6c0e5a7f4c3e8d2a1b0c9f8e7d6c")},
	}
	text := base.text()
	put := func(accept bool, rule, name, why, now, payload string, e envelope) {
		cases = append(cases, pollCase{name, rule, why, now, accept, payload, e})
	}
	ok := func(name, why, now string, p object) {
		put(true, "O-19", name, why, now, p.text(), sign(pollType, p.text(), grantorProd))
	}
	no := func(rule, name, why, now string, p object) {
		put(false, rule, name, why, now, p.text(), sign(pollType, p.text(), grantorProd))
	}

	ok("a poll", "Signed by the grantor of the target it names, for this service, from now.", now, base)
	ok("a poll of a minute ago", "Two clocks may differ by two minutes.", at(65*time.Second), base)
	ok("a poll a minute ahead of the service's clock", "Two clocks may differ by two minutes.", at(-55*time.Second), base)
	ok("a nonce of 16 characters", "The shortest nonce.", now, base.set("nonce", str("0123456789abcdef")))
	staging := base.set("target", str("staging"))
	put(true, "O-19", "the grantor of another target, for its own target", "Each target has its own grantor and its own key.", now, staging.text(), sign(pollType, staging.text(), grantorStage))

	put(false, "O-19", "signed with the key of another target's grantor", "The grantor of staging asks for the orders of prod.", now, text, sign(pollType, text, grantorStage))
	put(false, "O-19", "signed by a stranger", "Orders name people and permissions. They go to the grantor and to nobody else.", now, text, sign(pollType, text, stranger))
	put(false, "O-19", "signed by the approval service's own key", "The service's key is not a grantor's.", now, text, sign(pollType, text, service))
	no("O-19", "for a target that has no grantor", "Nobody is known to ask for it.", now, base.set("target", str("dev")))
	no("O-19", "for another approval service", "A poll names the service it is for, so a poll for one service is worth nothing at another.", now, base.set("issuer", str("https://approve.staging.example.com")))
	no("O-19", "three minutes old", "A poll is from now.", at(185*time.Second), base)
	no("O-19", "three minutes in the future", "A poll is from now.", at(-175*time.Second), base)
	no("O-19", "a nonce of 15 characters", "A nonce has at least 16 characters.", now, base.set("nonce", str("0123456789abcde")))
	no("O-19", "a nonce of 129 characters", "A nonce has at most 128 characters.", now, base.set("nonce", str(strings.Repeat("a", 129))))
	no("O-19", "no nonce", "Without a nonce a copied poll could be answered again.", now, base.without("nonce"))
	no("O-19", "no time", "A poll says when it was made.", now, base.without("at"))
	no("O-4", "a member this version does not define", "A poll is read as strictly as an order.", now, base.add("also_for", str("staging")))
	no("O-4", "the same member twice", "Readers differ on which of the two wins.", now, base.add("target", str("staging")))
	no("README", "a version the reader does not know", "A reader refuses a version it does not know.", now, base.set("upds_poll", str("2")))
	put(false, "O-1", "signed as a receipt", "The payload type is not a poll's.", now, text, sign(receiptType, text, grantorProd))

	return map[string]any{
		"about":   "Polls in their envelopes, each with what an approval service does with it at the moment 'now' (document 3, O-19). That each nonce is answered once is not in these vectors: it needs two requests to one service.",
		"service": map[string]any{"issuer": issuer, "grantor_keys": map[string][]string{"prod": {grantorProd.public()}, "staging": {grantorStage.public()}}},
		"cases":   cases,
	}, nil
}

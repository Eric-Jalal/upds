package vectors

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

// ---- requests and their digests ----

type request struct {
	ID          string   `json:"id"`
	Target      string   `json:"target"`
	Phase       string   `json:"phase"`
	Platform    string   `json:"platform"`
	Grantee     string   `json:"grantee"`
	PlanSHA256  string   `json:"plan_sha256"`
	TTL         int64    `json:"ttl_seconds"`
	StandsFor   int64    `json:"stands_for_seconds"`
	Permissions []string `json:"permissions"`
}

// approvalText is the text of document 2, R-14.
func approvalText(r request) string {
	var b strings.Builder
	b.WriteString("upds-request/v1\n")
	b.WriteString("id:" + r.ID + "\n")
	b.WriteString("target:" + r.Target + "\n")
	b.WriteString("phase:" + r.Phase + "\n")
	b.WriteString("platform:" + r.Platform + "\n")
	b.WriteString("grantee:" + r.Grantee + "\n")
	b.WriteString("plan:" + r.PlanSHA256 + "\n")
	fmt.Fprintf(&b, "seconds:%d\n", r.TTL)
	fmt.Fprintf(&b, "stands:%d\n", r.StandsFor)
	fmt.Fprintf(&b, "permissions:%d\n", len(r.Permissions))
	for _, p := range r.Permissions {
		b.WriteString(p + "\n")
	}
	return b.String()
}

func requestCases() (any, error) {
	type valid struct {
		Name    string  `json:"name"`
		Rule    string  `json:"rule"`
		Request request `json:"request"`
		Text    string  `json:"text"`
		Digest  string  `json:"digest"`
	}
	type invalid struct {
		Name    string  `json:"name"`
		Rule    string  `json:"rule"`
		Why     string  `json:"why"`
		Request request `json:"request"`
	}
	account := "serviceAccount:apply@my-project.iam.gserviceaccount.com"
	var valids []valid
	for _, c := range []struct {
		name string
		r    request
	}{
		{"an apply on Google Cloud", request{"k3x7q2vd5mz9a1b4", "prod", "apply", "gcp", account, digestOf("plan 1"), 1800, 0,
			[]string{"pubsub.topics.create", "pubsub.topics.get", "storage.buckets.create", "storage.buckets.get"}}},
		{"the reads of a plan, before any plan exists", request{"r-plan-1", "prod", "plan", "aws", "role/terraform-apply", "", 900, 0,
			[]string{"s3:GetBucketPolicy", "s3:ListBucket"}}},
		{"an approval that stands for a week", request{"r-2", "prod", "apply", "gcp", account, digestOf("plan 2"), 1800, 604800,
			[]string{"pubsub.topics.create"}}},
		{"the same request, standing for nothing", request{"r-2", "prod", "apply", "gcp", account, digestOf("plan 2"), 1800, 0,
			[]string{"pubsub.topics.create"}}},
		{"permissions with a place, on Kubernetes", request{"r-3", "shop", "apply", "kubernetes", "User:ci:9001", digestOf("plan 3"), 600, 0,
			[]string{"apps/deployments:patch@shop#web", "core/secrets:create@shop", "core/secrets:get@billing#key"}}},
		{"characters that JSON would escape, and some outside ASCII", request{"r-4", "prod", "apply", "gcp",
			"principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/ci/attribute.run/<9001>&\"quoted\"\\ and äö ✓", digestOf("plan 4"), 1800, 0,
			[]string{"iam.googleapis.com/workloadIdentityPools.create"}}},
		{"a member that holds a colon and looks like another member", request{"r-5", "prod: staging", "apply", "aws", "grantee:admin", digestOf("plan 5"), 1800, 0,
			[]string{"permissions:2", "s3:CreateBucket"}}},
		{"no permissions at all", request{"r-6", "prod", "plan", "aws", "role/terraform-apply", "", 900, 0, []string{}}},
	} {
		text := approvalText(c.r)
		sum := sha256.Sum256([]byte(text))
		valids = append(valids, valid{c.name, "R-14", c.r, text, fmt.Sprintf("%x", sum)})
	}
	invalids := []invalid{
		{"a grantee with a line feed", "R-13", "In the text the digest is taken over, the second line would pass for the plan.",
			request{"r-7", "prod", "apply", "gcp", "someone\nplan:" + digestOf("another plan"), digestOf("plan 7"), 1800, 0, []string{"a.b.c"}}},
		{"a permission with a line feed", "R-13", "One permission would pass for two.",
			request{"r-8", "prod", "apply", "gcp", account, digestOf("plan 8"), 1800, 0, []string{"a.b.c\nd.e.f"}}},
		{"a permission with a carriage return", "R-13", "A reader that takes a carriage return for the end of a line would see two permissions.",
			request{"r-9", "prod", "apply", "gcp", account, digestOf("plan 9"), 1800, 0, []string{"a.b.c\rd.e.f"}}},
		{"a target with a carriage return and a line feed", "R-13", "No member holds a line break.",
			request{"r-10", "prod\r\nphase:plan", "apply", "gcp", account, digestOf("plan 10"), 1800, 0, []string{"a.b.c"}}},
		{"an id with a line feed", "R-13", "No member holds a line break.",
			request{"r-11\nid:r-1", "prod", "apply", "gcp", account, digestOf("plan 11"), 1800, 0, []string{"a.b.c"}}},
	}
	return map[string]any{
		"about":    "Permission requests, each with the text its digest is taken over and the digest (document 2, R-14). The requests under 'invalid' have no digest (R-13).",
		"requests": valids,
		"invalid":  invalids,
	}, nil
}

// ---- bundles ----

const magic = "UPDS-BUNDLE/1\n"

// bundle frames lines the way document 1, M-20, says.
func bundle(lines string) []byte {
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	_, _ = zw.Write([]byte(lines))
	_ = zw.Close()
	out := []byte(magic)
	out = binary.BigEndian.AppendUint32(out, uint32(z.Len()))
	out = append(out, z.Bytes()...)
	sum := sha256.Sum256(z.Bytes())
	return append(out, sum[:]...)
}

func shippedManifest(resource, typeName string) object {
	return object{
		{"upds", str("1.1")},
		{"resource", str(resource)},
		{"platform", str("other")},
		{"permission_model", str("other")},
		{"aliases", `{"terraform":[` + str(typeName) + `]}`},
		{"provider", `{"name":"example/demo","source":"registry.terraform.io/example/demo"}`},
		{"actions", `{"read":{"operations":[{"call":"demo.get","permissions":["demo.things.get"]}]}}`},
		{"provenance", `{"method":"vendor-declared"}`},
	}
}

type bundleCase struct {
	File      string   `json:"file"`
	Rule      string   `json:"rule"`
	Why       string   `json:"why"`
	Manifests []string `json:"manifests"`
	// Refused marks a file that carries a whole bundle, right by its length and its digest,
	// which is not used because of what is in it. A reader says so. The other files with no
	// manifests carry no bundle at all.
	Refused bool `json:"refused,omitempty"`
}

func bundleSet() ([]bundleCase, map[string][]byte) {
	topic, queue := shippedManifest("other/demo/topic", "demo_topic"), shippedManifest("other/demo/queue", "demo_queue")
	good := bundle(topic.text() + "\n" + queue.text() + "\n")
	both := []string{"other/demo/queue", "other/demo/topic"}
	none := []string{}
	files := map[string][]byte{}
	var cases []bundleCase
	put := func(file, rule, why string, manifests []string, b []byte) {
		files[file] = b
		cases = append(cases, bundleCase{File: file, Rule: rule, Why: why, Manifests: manifests})
	}
	refuse := func(file, rule, why string, b []byte) {
		files[file] = b
		cases = append(cases, bundleCase{File: file, Rule: rule, Why: why, Manifests: none, Refused: true})
	}
	put("plain.bin", "M-20", "A bundle and nothing else.", both, good)
	// A provider binary: code, the 14 bytes as a constant of the program that wrote the bundle,
	// followed by what is no bundle, then the bundle, then more code.
	binary := append([]byte("\x7fELF\x02\x01\x01 code and more code "), magic...)
	binary = append(binary, []byte("this follows the same 14 bytes and is no bundle: its length and its digest are not right")...)
	binary = append(binary, good...)
	binary = append(binary, []byte(" and the rest of the program")...)
	put("in-a-binary.bin", "M-20", "The 14 bytes stand twice. The first place is no bundle, and the reader goes on to the second.", both, binary)
	flipped := append([]byte{}, good...)
	flipped[len(flipped)-1] ^= 0x01
	put("wrong-digest.bin", "M-20", "The last byte of the digest is changed.", none, flipped)
	inside := append([]byte{}, good...)
	inside[len(magic)+4+12] ^= 0x40
	put("changed-payload.bin", "M-20", "One byte of the payload is changed, so the digest does not fit.", none, inside)
	put("cut-short.bin", "M-20", "The file ends before the digest does.", none, good[:len(good)-7])
	refuse("invalid-manifest.bin", "M-20", "The frame is right and one of the two manifests is not valid: its platform is unknown. Nothing of the bundle is used.",
		bundle(topic.text()+"\n"+queue.set("platform", str("mars")).text()+"\n"))
	refuse("no-provider-source.bin", "M-21", "A manifest in a bundle names the provider it ships in.",
		bundle(topic.set("provider", `{"name":"example/demo"}`).text()+"\n"))
	refuse("two-providers.bin", "M-21", "One bundle is one provider's. Here the second manifest names another provider.",
		bundle(topic.text()+"\n"+queue.set("provider", `{"name":"example/other","source":"registry.terraform.io/example/other"}`).text()+"\n"))
	refuse("member-twice.bin", "M-1", "The manifest holds the member platform twice.",
		bundle(topic.add("platform", str("aws")).text()+"\n"))
	refuse("member-in-capitals.bin", "M-1", "Actions is not actions. A manifest in JSON is read as strictly as one in YAML.",
		bundle(topic.rename("actions", "Actions").text()+"\n"))
	refuse("null-member.bin", "M-1", "aliases is null. Null is not a value any member takes.",
		bundle(topic.set("aliases", "null").text()+"\n"))
	refuse("nested-too-deep.bin", "M-1", "A condition compares with a value of 101 levels of lists: one more than a reader follows. A reader refuses it and is not harmed by it.",
		bundle(topic.set("actions", `{"read":{"operations":[{"call":"demo.get","permissions":["demo.things.get"],"when":{"attr":"tier","op":"in","value":`+strings.Repeat("[", 95)+`1`+strings.Repeat("]", 95)+`}}]}}`).text()+"\n"))
	put("call-with-no-known-permissions.bin", "M-10", "An operation whose permissions are not known has no permissions member. The manifest is valid, and has a gap.", []string{"other/demo/topic"},
		bundle(topic.set("actions", `{"read":{"operations":[{"call":"demo.get","permission_source":"none"}]}}`).add("gaps", `["no permission known for the call demo.get"]`).text()+"\n"))
	return cases, files
}

func bundleCases() (any, error) {
	cases, _ := bundleSet()
	return map[string]any{
		"about": "Files as a provider's binary could be, each with the resources of the manifests a reader finds in it by document 1, M-20 and M-21. An empty list: the reader uses no declarations from the file. Where 'refused' is true the file carries a whole bundle that is not used because of what is in it, and a reader says so. Otherwise it carries no bundle.",
		"cases": cases,
	}, nil
}

func bundleFiles() (map[string][]byte, error) {
	_, files := bundleSet()
	return files, nil
}

package manifest

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseJSONLForDecodesOnlyWantedLines(t *testing.T) {
	lines := strings.Join([]string{
		`{"upds":"1.1","resource":"aws/s3/bucket","platform":"aws","permission_model":"aws-iam","aliases":{"opentofu":["aws_s3_bucket"],"terraform":["aws_s3_bucket"]},"actions":{"read":{"operations":[{"call":"s3:GetBucket","permissions":["s3:GetBucket"]}]}},"provenance":{"method":"generated"}}`,
		`{"upds":"1.1","resource":"aws/sqs/queue","platform":"aws","permission_model":"aws-iam","aliases":{"terraform":["aws_sqs_queue","aws_sqs_queue_v2"]},"actions":{"read":{"operations":[{"call":"sqs:GetQueue","permissions":["sqs:GetQueue"]}]}},"provenance":{"method":"generated"}}`,
		// Not wanted, and not even a valid manifest: it must never be decoded in full.
		`{"upds":"1.1","resource":"aws/x/y","platform":"aws","permission_model":"aws-iam","aliases":{"terraform":["aws_x_y"]},"no_such_field":true}`,
		// Its aliases come last, where the quick look does not reach: it is decoded and kept.
		`{"upds":"1.1","resource":"aws/late/thing","platform":"aws","permission_model":"aws-iam","actions":{"read":{"operations":[{"call":"` + strings.Repeat("a", 1100) + `","permissions":["late:Get"]}]}},"provenance":{"method":"generated"},"aliases":{"terraform":["aws_late_thing"]}}`,
		``,
	}, "\n")
	resources := func(wanted map[string]bool) []string {
		t.Helper()
		ms, err := ParseJSONLFor(strings.NewReader(lines), "test", wanted)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range ms {
			out = append(out, m.Resource)
		}
		return out
	}
	if got := resources(map[string]bool{"aws_sqs_queue_v2": true}); !reflect.DeepEqual(got, []string{"aws/sqs/queue", "aws/late/thing"}) {
		t.Errorf("wanted one type by its second name, got %v", got)
	}
	if got := resources(map[string]bool{"aws_s3_bucket": true, "aws_late_thing": true}); !reflect.DeepEqual(got, []string{"aws/s3/bucket", "aws/late/thing"}) {
		t.Errorf("got %v", got)
	}
	if got := resources(map[string]bool{}); !reflect.DeepEqual(got, []string{"aws/late/thing"}) {
		t.Errorf("an empty set wants nothing it can rule out, got %v", got)
	}
	// Wanting everything decodes every line, and then the broken one is an error.
	if _, err := ParseJSONL(strings.NewReader(lines), "test"); err == nil {
		t.Error("a full read accepted an unknown field")
	}
}

// A manifest marks a permission as sensitive without a place. The mark holds for the same
// permission once a plan has placed it.
func TestSensitiveHoldsForAPlacedKubernetesPermission(t *testing.T) {
	m := &Manifest{Platform: "kubernetes", Risk: &Risk{SensitivePermissions: []string{"apps/deployments:patch"}}}
	for permission, want := range map[string]bool{
		"apps/deployments:patch":          true,
		"apps/deployments:patch@shop#web": true,
		"apps/deployments:patch@shop":     true,
		"apps/deployments:get@shop#web":   false,
	} {
		if got := m.Sensitive(permission); got != want {
			t.Errorf("Sensitive(%q) = %v, want %v", permission, got, want)
		}
	}
	// On another platform an @ or # is part of the name, if it ever holds one.
	other := &Manifest{Platform: "aws", Risk: &Risk{SensitivePermissions: []string{"iam:PassRole"}}}
	if other.Sensitive("iam:PassRole@x") {
		t.Error("a place was read into a permission of a platform that has none")
	}
}

const plainManifest = `upds: "1.1"
resource: gcp/demo/thing
platform: gcp
permission_model: gcp-iam
provider: {name: example/example}
actions:
  read:
    operations:
      - call: demo.things.get
        permissions: [demo.things.get]
provenance:
  method: documentation
`

// A manifest is one document. A second one in the file would be passed over without a word.
func TestParseYAMLReadsOneDocument(t *testing.T) {
	if _, err := ParseYAML([]byte(plainManifest), "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseYAML([]byte("---\n"+plainManifest), "a leading marker"); err != nil {
		t.Errorf("a document that starts with its marker: %v", err)
	}
	for name, text := range map[string]string{
		"two manifests":         plainManifest + "---\n" + plainManifest,
		"a manifest and a note": plainManifest + "---\nnote: this is never read\n",
		"an empty second":       plainManifest + "---\n",
	} {
		if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "one YAML document") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, text := range map[string]string{
		"a member twice":       plainManifest + "platform: aws\n",
		"an unknown member":    plainManifest + "owner: someone\n",
		"a member in capitals": strings.Replace(plainManifest, "permissions:", "Permissions:", 1),
		"nothing":              "",
	} {
		if _, err := ParseYAML([]byte(text), name); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

// A member written with nothing after it is read by Go as if it were not there. A `when:` left
// empty would turn a conditional call into an unconditional one without a word.
func TestParseYAMLRefusesAMemberWithNoValue(t *testing.T) {
	conditional := strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when: {attr: tier, op: in, value: [archive, ~]}\n", 1)
	if _, err := ParseYAML([]byte(conditional), "null inside the value a condition compares with"); err != nil {
		t.Errorf("null is data inside a condition's value: %v", err)
	}
	for name, text := range map[string]string{
		"when with nothing after it": strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when:\n", 1),
		"gaps with nothing after it": plainManifest + "gaps:\n",
		"a tilde":                    plainManifest + "lifecycle: ~\n",
		"the word null":              strings.Replace(plainManifest, "{name: example/example}", "{name: example/example, source: null}", 1),
		"an empty item in a list":    strings.Replace(plainManifest, "[demo.things.get]", "[demo.things.get, ~]", 1),
		"a condition's value itself": strings.Replace(conditional, "value: [archive, ~]", "value: ~", 1),
		"the whole document":         "~\n",
	} {
		if text == plainManifest || text == conditional {
			t.Fatalf("%s: the manifest did not change", name)
		}
		if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "no value") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The line is the line of the file as it was written.
	_, err := ParseYAML([]byte(plainManifest+"\n\ngaps:\n"), "lines")
	if want := strings.Count(plainManifest, "\n") + 3; err == nil || !strings.Contains(err.Error(), "line "+strconv.Itoa(want)+":") {
		t.Errorf("the line of an empty member: %v, want line %d", err, want)
	}
}

// YAML reads 1.10 as the number 1.1 and no as false. Where the format has a text, a manifest
// writes a text.
func TestParseYAMLRefusesANumberForAText(t *testing.T) {
	for name, text := range map[string]string{
		"the version without quotes": strings.Replace(plainManifest, `upds: "1.1"`, "upds: 1.1", 1),
		"a truth value for a call":   strings.Replace(plainManifest, "call: demo.things.get", "call: true", 1),
		"a number in permissions":    strings.Replace(plainManifest, "[demo.things.get]", "[demo.things.get, 42]", 1),
		"a number for a tool's name": plainManifest + "aliases: {terraform: [example_thing, 7]}\n",
		"a number in a provider":     strings.Replace(plainManifest, "{name: example/example}", "{name: example/example, versions: 6.0}", 1),
		"a number in gaps":           plainManifest + "gaps: [12]\n",
	} {
		if text == plainManifest {
			t.Fatalf("%s: the manifest did not change", name)
		}
		if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "in quotes") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// What a condition compares with is data: a number stays a number, and a text is a text.
	for name, when := range map[string]string{"a number": "{attr: size, op: eq, value: 3}", "a truth value": "{attr: enabled, op: ne, value: false}", "a list": "{attr: tier, op: in, value: [1, two, 3.5]}"} {
		text := strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when: "+when+"\n", 1)
		if _, err := ParseYAML([]byte(text), name); err != nil {
			t.Errorf("%s as what a condition compares with: %v", name, err)
		}
	}
	// A day is written in quotes. Without them an older YAML reads a date and not a text, so it
	// is refused, like every word that readers of YAML do not all read alike.
	day := func(d string) string {
		return strings.Replace(plainManifest, "  method: documentation\n", "  method: documentation\n  last_reviewed: "+d+"\n", 1)
	}
	if m, err := ParseYAML([]byte(day(`"2026-12-30"`)), "a day in quotes"); err != nil || m.Provenance.LastReviewed != "2026-12-30" || len(Validate(m)) != 0 {
		t.Errorf("a day in quotes: %v, %+v", err, m)
	}
	if _, err := ParseYAML([]byte(day("2026-12-30")), "a day without quotes"); err == nil || !strings.Contains(err.Error(), "some take it for a date") {
		t.Errorf("a day without quotes: %v", err)
	}
}

// White space of any kind is refused in a permission, not only the space bar's.
func TestValidateRefusesAnyWhiteSpaceInAPermission(t *testing.T) {
	m, err := ParseYAML([]byte(plainManifest), "plain")
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"a space": "demo.things.get demo.things.list", "a tab": "demo.things.get\tx", "a line feed": "demo.things.get\nx",
		"a carriage return": "demo.things.get\rx", "a no-break space": "demo.things.get\u00a0x", "a line separator": "demo.things.get\u2028x",
		"a next line": "demo.things.get\u0085x", "an ideographic space": "demo.things.get\u3000x", "nothing": "", "only a space": " ",
	} {
		m.Actions["read"].Operations[0].Permissions = []string{p}
		if errs := Validate(m); len(errs) != 1 || !strings.Contains(errs[0], "malformed permission") {
			t.Errorf("%s: %v", name, errs)
		}
	}
	m.Actions["read"].Operations[0].Permissions = []string{"iam.googleapis.com/workloadIdentityPools.create", "apps/deployments:patch@shop#web", "s3:Get*"}
	if errs := Validate(m); len(errs) > 0 {
		t.Errorf("permissions as platforms write them: %v", errs)
	}
}

// A manifest in JSON is read as strictly as one in YAML: Go's own decoder would take a member
// under another spelling, the last of two, and whatever follows the manifest.
func TestParseJSONLIsStrict(t *testing.T) {
	m, err := ParseYAML([]byte(plainManifest), "plain")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	line := string(b)
	if ms, err := ParseJSONL(strings.NewReader(line+"\n\n"+line+"\n"), "two lines"); err != nil || len(ms) != 2 {
		t.Fatalf("two manifests on two lines: %v, %v", ms, err)
	}
	for name, text := range map[string]string{
		"a member in capitals":         strings.Replace(line, `"permissions":`, `"Permissions":`, 1),
		"a member twice":               strings.Replace(line, `"platform":"gcp"`, `"platform":"gcp","platform":"aws"`, 1),
		"a member in two spellings":    strings.Replace(line, `"platform":"gcp"`, `"platform":"gcp","Platform":"aws"`, 1),
		"an unknown member":            strings.Replace(line, `"platform":"gcp"`, `"platform":"gcp","owner":"x"`, 1),
		"an unknown member of a call":  strings.Replace(line, `"call":"demo.things.get"`, `"call":"demo.things.get","retries":3`, 1),
		"a call's member in capitals":  strings.Replace(line, `"call":"demo.things.get"`, `"Call":"demo.things.get"`, 1),
		"a provider member in capital": strings.Replace(line, `"name":"example/example"`, `"Name":"example/example"`, 1),
		"two manifests on one line":    line + " " + line,
		"something after the manifest": line + ` "and more"`,
	} {
		if text == line {
			t.Fatalf("%s: the line did not change", name)
		}
		if _, err := ParseJSONL(strings.NewReader(text+"\n"), name); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

// What the schema says of a manifest, the reader says too.
func TestValidateHoldsToTheSchema(t *testing.T) {
	parse := func(text string) *Manifest {
		t.Helper()
		m, err := ParseYAML([]byte(text), "test")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if errs := Validate(parse(plainManifest)); len(errs) > 0 {
		t.Fatalf("the plain manifest: %v", errs)
	}
	conditional := func(when string) string {
		return strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when: "+when+"\n", 1)
	}
	for name, tc := range map[string]struct{ text, want string }{
		"no provider":                        {strings.Replace(plainManifest, "provider: {name: example/example}\n", "", 1), "provider"},
		"a provider with no name":            {strings.Replace(plainManifest, "{name: example/example}", "{source: registry.terraform.io/example/example}", 1), "provider"},
		"a provider with a blank name":       {strings.Replace(plainManifest, "{name: example/example}", `{name: "  "}`, 1), "provider"},
		"an unknown update strategy":         {plainManifest + "lifecycle: {update_strategy: sometimes}\n", "update_strategy"},
		"an unknown destructive action":      {plainManifest + "risk: {destructive_actions: [destroy]}\n", "destructive_actions"},
		"an unknown permission source":       {strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        permission_source: guessed\n", 1), "permission_source"},
		"none, and permissions all the same": {strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        permission_source: none\n", 1), "permission_source none"},
		"a day that is no day":               {strings.Replace(plainManifest, "  method: documentation\n", "  method: documentation\n  last_reviewed: \"30.12.2026\"\n", 1), "last_reviewed"},
		"a day that does not exist":          {strings.Replace(plainManifest, "  method: documentation\n", "  method: documentation\n  last_reviewed: \"2026-02-30\"\n", 1), "last_reviewed"},
		"in with one value":                  {conditional("{attr: tier, op: in, value: archive}"), "list"},
		"exists with a value":                {conditional("{attr: tier, op: exists, value: archive}"), "takes no value"},
		"changed with a value":               {conditional("{attr: tier, op: changed, value: 3}"), "takes no value"},
		"a value deep in a condition":        {conditional("{any: [{attr: a, op: exists}, {not: {attr: b, op: truthy, value: true}}]}"), "takes no value"},
	} {
		if tc.text == plainManifest {
			t.Fatalf("%s: the manifest did not change", name)
		}
		errs := Validate(parse(tc.text))
		if len(errs) != 1 || !strings.Contains(errs[0], tc.want) {
			t.Errorf("%s: %v, want one problem that says %q", name, errs, tc.want)
		}
	}
	for name, text := range map[string]string{
		"each known update strategy": plainManifest + "lifecycle: {update_strategy: conditional, replace_triggers: [name]}\n",
		"known destructive actions":  plainManifest + "risk: {destructive_actions: [delete, update]}\n",
		"a day":                      strings.Replace(plainManifest, "  method: documentation\n", "  method: documentation\n  last_reviewed: \"2026-12-30\"\n", 1),
		"none, and no permissions":   strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: []\n        permission_source: none\n", 1) + "gaps: [\"no permission known for demo.things.get\"]\n",
		"in with a list":             conditional("{attr: tier, op: in, value: [archive, cold]}"),
		"eq with false":              conditional("{attr: enabled, op: eq, value: false}"),
		"ne with zero":               conditional("{attr: count, op: ne, value: 0}"),
	} {
		if errs := Validate(parse(text)); len(errs) > 0 {
			t.Errorf("%s: %v", name, errs)
		}
	}
}

// Where the schema says no, the reader says no: these passed the reader and failed the schema.
func TestTheReaderRefusesWhatTheSchemaRefuses(t *testing.T) {
	when := func(c string) string {
		return strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when: "+c+"\n", 1)
	}
	gaps := "gaps: [\"entry function not found\"]\n"
	noActions := strings.Replace(plainManifest, "actions:\n  read:\n    operations:\n      - call: demo.things.get\n        permissions: [demo.things.get]\n", "", 1)
	for name, tc := range map[string]struct{ text, want string }{
		"a value beside all":            {when("{all: [{attr: a, op: exists}], value: 1}"), "beside attr and op only"},
		"a value beside any":            {when("{any: [{attr: a, op: exists}], value: x}"), "beside attr and op only"},
		"a value beside not":            {when("{not: {attr: a, op: exists}, value: [1]}"), "beside attr and op only"},
		"an empty any beside not":       {when("{not: {attr: a, op: exists}, any: []}"), "exactly one of"},
		"an empty all beside a leaf":    {when("{attr: a, op: exists, all: []}"), "exactly one of"},
		"an empty all":                  {when("{all: []}"), "not empty"},
		"an action with no operations":  {strings.Replace(plainManifest, "  read:\n", "  create: {notes: nothing is said}\n  read:\n", 1), "lists its operations"},
		"gaps and no actions member":    {noActions + gaps, "the member is required"},
		"no actions member and no gaps": {noActions, "the member is required"},
	} {
		if tc.text == plainManifest || tc.text == gaps {
			t.Fatalf("%s: the manifest did not change", name)
		}
		m, err := ParseYAML([]byte(tc.text), name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if errs := Validate(m); len(errs) != 1 || !strings.Contains(errs[0], tc.want) {
			t.Errorf("%s: %v, want one problem that says %q", name, errs, tc.want)
		}
	}
	// An action with a list of no operations, and no action with a gap that says why, stay valid.
	for name, text := range map[string]string{
		"an empty list of operations": strings.Replace(plainManifest, "  read:\n", "  create: {operations: []}\n  read:\n", 1),
		"actions: {} with gaps":       noActions + "actions: {}\n" + gaps,
	} {
		m, err := ParseYAML([]byte(text), name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if errs := Validate(m); len(errs) > 0 {
			t.Errorf("%s: %v", name, errs)
		}
	}
	// A member that takes one of a few words, written as an empty text: not left out, and none
	// of the words. In YAML and in JSON.
	for name, text := range map[string]string{
		"an empty update_strategy":   plainManifest + "lifecycle: {update_strategy: \"\"}\n",
		"an empty permission_source": strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        permission_source: \"\"\n", 1),
		"an empty last_reviewed":     strings.Replace(plainManifest, "  method: documentation\n", "  method: documentation\n  last_reviewed: \"\"\n", 1),
	} {
		if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "written and empty") {
			t.Errorf("%s in YAML: %v", name, err)
		}
	}
	plain, _ := ParseYAML([]byte(plainManifest), "plain")
	b, _ := json.Marshal(plain)
	line := string(b)
	for name, text := range map[string]string{
		"an empty update_strategy":   strings.Replace(line, `"platform":"gcp"`, `"platform":"gcp","lifecycle":{"update_strategy":""}`, 1),
		"an empty permission_source": strings.Replace(line, `"call":"demo.things.get"`, `"call":"demo.things.get","permission_source":""`, 1),
		"an empty last_reviewed":     strings.Replace(line, `"method":"documentation"`, `"method":"documentation","last_reviewed":""`, 1),
	} {
		if text == line {
			t.Fatalf("%s: the line did not change", name)
		}
		if _, err := ParseJSONL(strings.NewReader(text+"\n"), name); err == nil || !strings.Contains(err.Error(), "written and empty") {
			t.Errorf("%s in JSON: %v", name, err)
		}
	}
}

// A manifest is a few levels deep. One that is nested deeper than a reader follows is refused,
// in YAML as in JSON, and takes nothing down with it.
func TestAManifestNestedTooDeepIsRefused(t *testing.T) {
	// The document is level 1, actions 2, read 3, operations 4, the operation 5, when 6: its
	// value is at level 7. n lists inside each other end at level 6+n.
	nested := func(n int) string {
		return strings.Replace(plainManifest, "        permissions: [demo.things.get]\n",
			"        permissions: [demo.things.get]\n        when: {attr: a, op: in, value: "+strings.Repeat("[", n)+"1"+strings.Repeat("]", n)+"}\n", 1)
	}
	if _, err := ParseYAML([]byte(nested(94)), "100 levels"); err != nil {
		t.Errorf("a manifest of 100 levels: %v", err)
	}
	for _, n := range []int{95, 500, 5000} {
		if _, err := ParseYAML([]byte(nested(n)), "deep"); err == nil || !strings.Contains(err.Error(), "nested deeper") {
			t.Errorf("%d lists in each other: %v", n, err)
		}
	}
	m, err := ParseYAML([]byte(nested(94)), "100 levels")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(m)
	if _, err := ParseJSONL(bytes.NewReader(append(b, '\n')), "100 levels in JSON"); err != nil {
		t.Errorf("the same manifest in JSON: %v", err)
	}
	deep := strings.Replace(string(b), "[[", "[[[", 1)
	if _, err := ParseJSONL(strings.NewReader(deep+"\n"), "101 levels in JSON"); err == nil || !strings.Contains(err.Error(), "nested deeper") {
		t.Errorf("one level more in JSON: %v", err)
	}
}

// The walk that looks for what the decoder passes over follows the format's type. A member of a
// map that is called value is not the value a condition compares with, and a name is a text
// too.
func TestTheWalkFollowsTheType(t *testing.T) {
	for name, tc := range map[string]struct{ text, want string }{
		"null in a list under a name called value": {plainManifest + "aliases: {value: [example_thing, ~]}\n", "no value"},
		"null for a name called value":             {plainManifest + "aliases: {terraform: [example_thing], value: ~}\n", "no value"},
		"a number for a tool's name":               {plainManifest + "aliases: {1: [example_thing]}\n", "the name 1 is a number"},
		"a truth value for a tool's name":          {plainManifest + "aliases: {true: [example_thing]}\n", "the name true is a truth value"},
		"a number for an action's name":            {strings.Replace(plainManifest, "  read:\n", "  7:\n", 1), "the name 7 is a number"},
		"a tool with no name":                      {plainManifest + "aliases: {~: [example_thing]}\n", "a name is written as ~ or null, or left empty. A name is a text"},
		"a name that is null inside a value":       {conditional("{attr: a, op: eq, value: {null: 1}}"), "a name is written as ~ or null, or left empty. A name is a text"},
	} {
		if tc.text == plainManifest {
			t.Fatalf("%s: the manifest did not change", name)
		}
		if _, err := ParseYAML([]byte(tc.text), name); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error that says %q", name, err, tc.want)
		}
	}
	// A tool may be called anything that is a text, also value.
	m, err := ParseYAML([]byte(plainManifest+"aliases: {value: [example_thing], \"1\": [a]}\n"), "names")
	if err != nil || len(m.Aliases["value"]) != 1 || len(m.Aliases["1"]) != 1 {
		t.Errorf("tools called value and \"1\": %v, %+v", err, m)
	}
}

// One mapping holds one name once, in whatever spelling. The reader of JSON refuses a name in
// two spellings, and the reader of YAML does too: a manifest is valid in both forms or in
// neither, and what is packed into a bundle can be read back.
func TestANameInTwoSpellingsIsRefusedInYAMLToo(t *testing.T) {
	for name, text := range map[string]string{
		"two tools":                             plainManifest + "aliases: {terraform: [a_thing], Terraform: [b_thing]}\n",
		"inside what a condition compares with": strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when: {attr: a, op: eq, value: {a: 1, A: 2}}\n", 1),
	} {
		if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "two spellings") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same letters in the same case twice is the decoder's to refuse, as before.
	if _, err := ParseYAML([]byte(plainManifest+"aliases: {terraform: [a], terraform: [b]}\n"), "the same name twice"); err == nil {
		t.Error("the same name twice was read")
	}
	// Names that differ in more than case are two names.
	if _, err := ParseYAML([]byte(plainManifest+"aliases: {terraform: [a_thing], opentofu: [a_thing]}\n"), "two names"); err != nil {
		t.Errorf("two tools: %v", err)
	}
}

// conditional is the plain manifest with a condition on its one operation.
func conditional(when string) string {
	return strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when: "+when+"\n", 1)
}

// A manifest in YAML holds what a manifest in JSON holds. An anchor, an alias, a tag, a merge
// key and a name that is a list are YAML's own, and readers differ on them. All are refused,
// wherever they stand, with a word on which it was.
func TestAManifestIsWrittenOutInFull(t *testing.T) {
	for name, tc := range map[string]struct{ text, want string }{
		"an anchor":                   {strings.Replace(plainManifest, "permissions: [demo.things.get]", "permissions: &p [demo.things.get]", 1), "an anchor stands here (&p)"},
		"an alias":                    {"base: &base {name: example/example}\n" + strings.Replace(plainManifest, "provider: {name: example/example}", "provider: *base", 1), "an anchor stands here (&base)"},
		"a merge key":                 {strings.Replace(plainManifest, "provider: {name: example/example}", "provider: {<<: {name: example/example}}", 1), "a merge key (<<)"},
		"a merge key in a free map":   {plainManifest + "aliases:\n  <<: {terraform: [example_thing]}\n", "a merge key (<<)"},
		"a merge key inside a value":  {conditional("{attr: a, op: eq, value: {<<: {b: 1}, c: 2}}"), "a merge key (<<)"},
		"a tag of YAML":               {strings.Replace(plainManifest, `upds: "1.1"`, "upds: !!str 1.1", 1), "a tag stands here"},
		"a tag of one's own":          {strings.Replace(plainManifest, "provider: {name: example/example}", "provider: !thing {name: example/example}", 1), "a tag stands here"},
		"a tag that is one mark":      {strings.Replace(plainManifest, "call: demo.things.get", "call: ! demo.things.get", 1), "a tag stands here"},
		"a tag on the document":       {"--- !manifest\n" + plainManifest, "a tag stands here"},
		"a tag inside a value":        {conditional("{attr: a, op: eq, value: !!binary aGk=}"), "a tag stands here"},
		"a tag on a name":             {plainManifest + "aliases: {!!str terraform: [example_thing]}\n", "a tag stands here"},
		"a name that is a list":       {plainManifest + "aliases: {? [a, b] : [example_thing]}\n", "a name here is a list or a mapping"},
		"a name that is a mapping":    {conditional("{attr: a, op: eq, value: {? {a: 1} : 2}}"), "a name here is a list or a mapping"},
		"an alias inside a value":     {conditional("{attr: a, op: in, value: [&x 1, *x]}"), "an anchor stands here (&x)"},
		"an alias with no anchor yet": {conditional("{attr: a, op: in, value: [*x]}"), ""},
	} {
		if tc.text == plainManifest {
			t.Fatalf("%s: the manifest did not change", name)
		}
		if _, err := ParseYAML([]byte(tc.text), name); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error that says %q", name, err, tc.want)
		}
	}
	// The marks of YAML's own that are texts when they stand in quotes, or as a value.
	for name, text := range map[string]string{
		"a name that is << in quotes":    plainManifest + "aliases: {\"<<\": [example_thing]}\n",
		"a text that begins with a mark": strings.Replace(plainManifest, "call: demo.things.get", "call: \"!important &anchor *alias\"", 1),
	} {
		if _, err := ParseYAML([]byte(text), name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A short text of aliases can stand for a document too large to read. It is refused for its
	// first anchor, before anything is made of it.
	bomb := "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n"
	for i := 1; i < 30; i++ {
		prev := "*a" + strconv.Itoa(i-1)
		bomb += "a" + strconv.Itoa(i) + ": &a" + strconv.Itoa(i) + " [" + strings.Repeat(prev+", ", 9) + prev + "]\n"
	}
	if _, err := ParseYAML([]byte(bomb+plainManifest), "aliases of aliases"); err == nil || !strings.Contains(err.Error(), "an anchor stands here") {
		t.Errorf("thirty lines that stand for ten to the thirtieth items: %v", err)
	}
}

// What stands before the manifest and would change how it is read: a byte order mark, and a
// directive. A directive that names YAML 1.1 makes some readers take no for a truth value.
func TestWhatStandsBeforeAManifest(t *testing.T) {
	for name, tc := range map[string]struct{ text, want string }{
		"a byte order mark":            {"\xef\xbb\xbf" + plainManifest, "byte order mark"},
		"UTF-16":                       {"\xff\xfeu\x00p\x00d\x00s\x00", "byte order mark"},
		"a directive for YAML 1.1":     {"%YAML 1.1\n---\n" + plainManifest, "a directive stands before the manifest (%YAML 1.1)"},
		"a directive for YAML 1.2":     {"%YAML 1.2\n---\n" + plainManifest, "a directive stands before the manifest (%YAML 1.2)"},
		"a directive after a comment":  {"# a manifest\n\n%TAG !e! tag:example.com,2000:\n---\n" + plainManifest, "a directive stands before the manifest"},
		"a byte that is no UTF-8":      {strings.Replace(plainManifest, "example/example", "example/\xff", 1), "not UTF-8"},
		"a directive with a line feed": {"%YAML 1.2\r\n---\r\n" + plainManifest, "(%YAML 1.2)"},
		// A line ends at a carriage return alone too. A comment that ends so hides no
		// directive after it.
		"after a comment that ends in a carriage return":  {"# c\r%YAML 1.1\r---\r" + strings.ReplaceAll(plainManifest, "\n", "\r"), "(%YAML 1.1)"},
		"a directive that ends in a carriage return only": {"%YAML 1.1\r---\n" + plainManifest, "(%YAML 1.1)."},
	} {
		if _, err := ParseYAML([]byte(tc.text), name); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error that says %q", name, err, tc.want)
		}
	}
	for name, text := range map[string]string{
		"a comment and a line of dashes before it": "# a manifest\n---\n" + plainManifest,
		"a percent sign inside a text":             strings.Replace(plainManifest, "call: demo.things.get", "call: demo.things.get\n        purpose: \"100\n%\"", 1),
		"lines that end with a carriage return":    strings.ReplaceAll(plainManifest, "\n", "\r\n"),
	} {
		if _, err := ParseYAML([]byte(text), name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Older YAML, and the YAML library, end a line at three characters of Unicode's own. Newer YAML
// does not. After a # the rest of the line is a comment, so what follows such a character is
// content to one reader and comment to the other: a permission can stand there that only one of
// them sees. The characters are refused wherever they stand.
func TestALineBreakOfUnicodesOwnIsRefused(t *testing.T) {
	for name, mark := range map[string]string{"the next-line mark": "\u0085", "the line separator": "\u2028", "the paragraph separator": "\u2029"} {
		for where, text := range map[string]string{
			"after a comment, before a permission": strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions:\n          - demo.things.get # x"+mark+"          - demo.things.setIamPolicy\n", 1),
			"after a comment, before a member":     strings.Replace(plainManifest, "platform: gcp\n", "platform: gcp # x"+mark+"gaps: [a]\n", 1),
			"inside a text without quotes":         strings.Replace(plainManifest, "call: demo.things.get", "call: demo.things.get\n        purpose: a"+mark+"b", 1),
			"inside a text in quotes":              strings.Replace(plainManifest, "call: demo.things.get", "call: demo.things.get\n        purpose: \"a"+mark+"b\"", 1),
			"before a directive":                   "# c" + mark + "%YAML 1.1\n---\n" + plainManifest,
			"at the very end":                      plainManifest + mark,
		} {
			if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "a line break of Unicode's own") {
				t.Errorf("%s %s: %v", name, where, err)
			}
		}
	}
	// The line the refusal names is the line of the file.
	_, err := ParseYAML([]byte(plainManifest+"gaps: [a] # x\u2028\n"), "line")
	if want := strings.Count(plainManifest, "\n") + 1; err == nil || !strings.Contains(err.Error(), "line "+strconv.Itoa(want)+":") || !strings.Contains(err.Error(), "U+2028") {
		t.Errorf("the line of the character: %v, want line %d", err, want)
	}
	// In a file whose lines end in a carriage return alone, the line is still the file's line.
	_, err = ParseYAML([]byte(strings.ReplaceAll(plainManifest, "\n", "\r")+"gaps: [a] # x\u2029\r"), "line")
	if want := strings.Count(plainManifest, "\n") + 1; err == nil || !strings.Contains(err.Error(), "line "+strconv.Itoa(want)+":") {
		t.Errorf("the line of the character in a file of carriage returns: %v, want line %d", err, want)
	}
	// Written as an escape inside double quotes it is a character of a text like any other.
	m, err := ParseYAML([]byte(strings.Replace(plainManifest, "call: demo.things.get", "call: demo.things.get\n        purpose: \"a\\u2028b\\Nc\"", 1)), "escapes")
	if err != nil || m.Operations("read")[0].Purpose != "a\u2028b\u0085c" {
		t.Errorf("the characters written as escapes: %v", err)
	}
}

// A byte order mark belongs at the beginning of a text, where this format has none. In the middle
// the YAML library takes it for a character of a word, and a reader that passes it over sees
// what follows: before a # that decides whether a comment begins. It is refused anywhere.
func TestAByteOrderMarkInTheMiddleIsRefused(t *testing.T) {
	for name, text := range map[string]string{
		"before a # inside a list": strings.Replace(plainManifest, "[demo.things.get]", "[demo.things.get,\n          \ufeff# , demo.things.setIamPolicy\n          ]", 1),
		"inside a word":            strings.Replace(plainManifest, "example/example", "exam\ufeffple/example", 1),
		"inside a text in quotes":  strings.Replace(plainManifest, "call: demo.things.get", "call: \"demo.\ufeffthings.get\"", 1),
		"inside a comment":         plainManifest + "# a comment \ufeff\n",
		"at the very end":          plainManifest + "\ufeff",
	} {
		if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "a byte order mark (U+FEFF) in its middle") {
			t.Errorf("%s: %v", name, err)
		}
	}
	m, err := ParseYAML([]byte(strings.Replace(plainManifest, "call: demo.things.get", "call: demo.things.get\n        purpose: \"a\\uFEFFb\"", 1)), "an escape")
	if err != nil || m.Operations("read")[0].Purpose != "a\ufeffb" {
		t.Errorf("the character written as an escape: %v", err)
	}
}

// A file with no manifest in it says so.
func TestAFileWithNoManifestSaysSo(t *testing.T) {
	for name, text := range map[string]string{"an empty file": "", "comments alone": "# nothing here\n\n# and nothing here\n", "blank lines": "\n\n"} {
		if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "the file holds no manifest") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A manifest written on one long line has as many values on that line as it has items. Finding
// where each begins must not start from the line's beginning each time: that takes the square
// of the line's length, and a file of a few hundred kilobytes would hold a reader for minutes.
func TestAManifestOnOneLongLineIsReadInTimeThatGrowsWithItsLength(t *testing.T) {
	for name, item := range map[string]string{"of ASCII": "a", "with other characters": "\u00e9"} {
		text := plainManifest + "gaps: [" + strings.Repeat(item+", ", 150000) + item + "]\n"
		began := time.Now()
		m, err := ParseYAML([]byte(text), name)
		if err != nil || len(m.Gaps) != 150001 {
			t.Fatalf("a long line %s: %v", name, err)
		}
		// Far more than it takes: about a tenth of a second. Counting from the line's beginning
		// for each item took more than a minute.
		if took := time.Since(began); took > 20*time.Second {
			t.Errorf("a line of %d bytes %s took %s", len(text), name, took)
		}
	}
	// And the place that is found is the right one, on a line with characters of several bytes.
	if _, err := ParseYAML([]byte(plainManifest+"gaps: [\u00e9\u00e9, \u4e2d\u6587, ! tagged]\n"), "a tag after characters of several bytes"); err == nil || !strings.Contains(err.Error(), "a tag stands here") {
		t.Errorf("a tag that is one mark, after characters of several bytes: %v", err)
	}
	if _, err := ParseYAML([]byte(plainManifest+"gaps: [\u00e9\u00e9, \u4e2d\u6587, \"! no tag\"]\n"), "a text in quotes after characters of several bytes"); err != nil {
		t.Errorf("a text in quotes that begins with the mark: %v", err)
	}
}

// What a word without quotes is. The core schema of YAML 1.2 decides it, and a word that some
// reader of YAML takes for something else is disputed: it is refused without quotes.
func TestWhatAWordWithoutQuotesIs(t *testing.T) {
	for w, words := range map[word][]string{
		wordNull:   {"", "~", "null", "Null", "NULL"},
		wordTruth:  {"true", "True", "TRUE", "false", "False", "FALSE"},
		wordNumber: {"0", "-0", "7", "-12", "10", "100", "3.5", "-0.25", "0.0", "1.0e+3", "2.5E-3", "-1.25e+10", "12345678901234567890"},
		wordDisputed: {
			// what looks like a number and is none that every reader knows
			"010", "-010", "00", "08", "+1", "+0", "0o17", "0o18", "0x1f", "0x1F", "0X1F", "-0x1f", "0b101", "0b12", "-0b1", "1_000", "1,000", "1_0.5", "1:30", "-1:30", "12:30:45", "1:30.5", "12:60", "1:2a",
			".5", "-.5", "+.5", "..5", "1.", "-1.", "1.e3", "1.5e3", "1e3", "1E3", "1e+3", "1e-3", "-1e3", "1e", ".", "+.", "..", "...", ".inf", "-.inf", "+.INF", ".Inf", ".nan", ".NaN", ".NAN",
			".e3", ".e+5", "-.E-1", ".foo", ".deb",
			"8.12.0", "1.2.3", "10.0.0.1", "1-2", "2026-12", "12-30-2026", "4x4", "3f", "0xdeadbeef", "2026-12-30x",
			// what some reader takes for a truth value or null: one library takes them in any spelling
			"y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO", "on", "On", "ON", "off", "Off", "OFF",
			"tRUE", "tRue", "fALSE", "nULL", "nUll", "yEs", "yeS", "oN", "oFF", "nO",
			// what one library takes for a name of its own kind
			":create", "::1", ":\"quoted\"", ":",
			// infinity and not-a-number in any spelling
			".iNf", "-.InF", "+.inF", ".nAn", ".Nan", "+.nan",
			// dates, alone and with whatever a time can be to some reader
			"-2026-12-30 10:00:00", "2026-12-30", "2026-1-5", "2001-12-14t21:59:43.10-05:00", "2001-12-14 21:59:43.10 -5", "2001-12-14T21:59:43Z", "2001-12-14 21:59:43",
			"2026-12-30T1:2:3Z", "2026-12-30 1:2:3", "2026-1-2t1:2:3.5+02:00", "2026-12-30T10:30", "2026-12-30 was a day",
			// marks of YAML's own
			"<<", "=",
		},
		wordText: {
			"nope", "yesterday", "online", "none", "None", "nil", "NaN", "nan", "inf", "Infinity", ".infinity", ".nano", ".env", ".git", ".x-y", "truely", "nullable", "yy", "a:", "a:b:",
			"v1", "v8.12.0", "1.2.3-beta", "0xfg", "e3", "--1", "-", "+", "-x", "1 000", "１２", "a:b", "s3:CreateBucket", "1080p", "2xlarge", "eu-west-1a", "feed", "x86",
			">= 6.0.0", "~>", "<", "==", "a=b", "<<<",
		},
	} {
		for _, s := range words {
			if got, _ := wordOf(s); got != w {
				t.Errorf("wordOf(%q) = %d, want %d", s, got, w)
			}
		}
	}
}

// A word that readers of YAML do not all read alike is refused without quotes, wherever it
// stands: as a text, as a name, and inside what a condition compares with. In quotes it is a
// text with exactly its letters.
func TestAWordThatReadersDisputeIsRefusedWithoutQuotes(t *testing.T) {
	for _, w := range []string{"no", "on", "Yes", "y", "tRUE", "nULL", ":create", "2026-12-30", "1_000", "0b101", "1:30", "010", "0x1f", "0o17", "1e3", "+1", ".5", "1.", "8.12.0", ".inf", ".nan", ".iNf", "<<", "="} {
		for name, text := range map[string]string{
			"for a text":                   strings.Replace(plainManifest, "call: demo.things.get", "call: "+w, 1),
			"in a list of texts":           strings.Replace(plainManifest, "[demo.things.get]", "[demo.things.get, "+w+"]", 1),
			"as a tool's name":             plainManifest + "aliases:\n  ? " + w + "\n  : [example_thing]\n",
			"as what a condition compares": conditional("{attr: a, op: eq, value: " + w + "}"),
			"in a list inside a condition": conditional("{attr: a, op: in, value: [x, " + w + "]}"),
			"under not":                    conditional("{not: {attr: a, op: eq, value: {b: " + w + "}}}"),
		} {
			// A word that begins with a colon is no word at all inside brackets: the library
			// refuses the text before the word is looked at.
			if _, err := ParseYAML([]byte(text), name); err == nil || !(strings.Contains(err.Error(), w) || w[0] == ':' && strings.Contains(err.Error(), "yaml:")) {
				t.Errorf("%s %s: %v", w, name, err)
			}
		}
		quoted := strings.Replace(plainManifest, "call: demo.things.get", "call: \""+w+"\"", 1) + "aliases: {'" + w + "': [\"" + w + "\"]}\n"
		quoted = strings.Replace(quoted, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when: {attr: a, op: eq, value: \""+w+"\"}\n", 1)
		m, err := ParseYAML([]byte(quoted), "in quotes")
		if err != nil || m.Operations("read")[0].Call != w || m.Operations("read")[0].When.Value != w || len(m.Aliases[w]) != 1 || m.Aliases[w][0] != w {
			t.Errorf("%s in quotes: %v", w, err)
		}
	}
	// The refusal says what the word is taken for, and what to do.
	if _, err := ParseYAML([]byte(conditional("{attr: mode, op: eq, value: no}")), "no"); err == nil || !strings.Contains(err.Error(), "some take it for a truth value") || !strings.Contains(err.Error(), "in quotes") {
		t.Errorf("the word no as what a condition compares with: %v", err)
	}
	if _, err := ParseYAML([]byte(conditional("{attr: mode, op: eq, value: 010}")), "010"); err == nil || !strings.Contains(err.Error(), "some take it for a number, and not all for the same one") {
		t.Errorf("010 as what a condition compares with: %v", err)
	}
}

// A day with a time whose numbers have one digit is a time to the YAML library and no date to
// YAML 1.1. It is refused without quotes like every day.
func TestADayWithATimeIsRefusedWithoutQuotes(t *testing.T) {
	for _, w := range []string{"2026-12-30T1:2:3Z", "2026-12-30 1:2:3", "2026-1-2t1:2:3.5+02:00", "2001-12-14T21:59:43Z"} {
		if _, err := ParseYAML([]byte(conditional("{attr: a, op: eq, value: "+w+"}")), w); err == nil || !strings.Contains(err.Error(), "some take it for a date") {
			t.Errorf("%s as what a condition compares with: %v", w, err)
		}
		m, err := ParseYAML([]byte(conditional("{attr: a, op: eq, value: \""+w+"\"}")), w)
		if err != nil || m.Operations("read")[0].When.Value != w {
			t.Errorf("%s in quotes: %v", w, err)
		}
	}
}

// What a schema is held against is the text as the reader of manifests reads it: what the reader
// refuses for the text alone, this refuses too.
func TestYAMLDataRefusesWhatTheReaderRefusesForTheText(t *testing.T) {
	if v, err := YAMLData([]byte(plainManifest)); err != nil || v.(map[string]any)["upds"] != "1.1" {
		t.Fatalf("the plain manifest as data: %v, %v", v, err)
	}
	for name, text := range map[string]string{
		"a second document":           plainManifest + "---\nsecond: document\n",
		"a line of dashes at the end": plainManifest + "---\n",
		"a name in two spellings":     plainManifest + "aliases: {terraform: [a], Terraform: [b]}\n",
		"a name twice":                plainManifest + "platform: aws\n",
		"an anchor":                   strings.Replace(plainManifest, "[demo.things.get]", "&p [demo.things.get]", 1),
		"a directive":                 "%YAML 1.2\n---\n" + plainManifest,
		"a word readers dispute":      strings.Replace(plainManifest, "call: demo.things.get", "call: no", 1),
		"nothing":                     "",
		"more than a manifest holds":  plainManifest + "# " + strings.Repeat("x", maxManifestBytes),
	} {
		if _, err := YAMLData([]byte(text)); err == nil {
			t.Errorf("%s was read as data", name)
		}
	}
}

// A truth value is written true or false, without quotes. The decoder also takes yes and on, as
// YAML 1.1 did, and a reader of YAML 1.2 takes those for texts.
func TestATruthValueIsWrittenAsOne(t *testing.T) {
	with := func(word string) string {
		return strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        destructive: "+word+"\n", 1)
	}
	for _, word := range []string{"true", "True", "TRUE"} {
		if m, err := ParseYAML([]byte(with(word)), word); err != nil || !m.Operations("read")[0].Destructive {
			t.Errorf("destructive: %s: %v", word, err)
		}
	}
	for _, word := range []string{"false", "False", "FALSE"} {
		if m, err := ParseYAML([]byte(with(word)), word); err != nil || m.Operations("read")[0].Destructive {
			t.Errorf("destructive: %s: %v", word, err)
		}
	}
	for _, word := range []string{"yes", "on", "y", "Yes", "no", "off", "1", "0", `"true"`, "'false'", "tRUE"} {
		if _, err := ParseYAML([]byte(with(word)), word); err == nil {
			t.Errorf("destructive: %s was read", word)
		}
	}
	if _, err := ParseYAML([]byte(with("yes")), "yes"); err == nil || !strings.Contains(err.Error(), "yes stands where true or false is expected") {
		t.Errorf("the word yes for a truth value: %v", err)
	}
}

// What a condition compares with is the same data in YAML as in JSON: a number is a number as
// JSON holds it, also inside a list, and whatever stands in quotes is a text.
func TestWhatAConditionComparesWithIsWhatJSONHas(t *testing.T) {
	const inJSON = `{"upds":"1.1","resource":"gcp/demo/thing","platform":"gcp","permission_model":"gcp-iam","provider":{"name":"example/example"},` +
		`"actions":{"read":{"operations":[{"call":"demo.things.get","permissions":["demo.things.get"],"when":{"attr":"a","op":"in","value":%s}}]}},"provenance":{"method":"documentation"}}`
	for inYAML, same := range map[string]string{
		`[80, 443]`:                                `[80, 443]`,
		`[1, -2, 3.5, 1.0e+3, 1.0E-2, -0, 0.0]`:    `[1, -2, 3.5, 1000, 0.01, 0, 0]`,
		`["no", 'yes', "on", "off"]`:               `["no", "yes", "on", "off"]`,
		`["2026-12-30", "1_000", '0b101', "1:30"]`: `["2026-12-30", "1_000", "0b101", "1:30"]`,
		`[true, False, TRUE]`:                      `[true, false, true]`,
		`[~, null, NULL, "null", "", '~']`:         `[null, null, null, "null", "", "~"]`,
		`["3", '3', 3, "010", "1e3"]`:              `["3", "3", 3, "010", "1e3"]`,
		`[[1, [2]], {a: 1, b: [x, 2]}]`:            `[[1, [2]], {"a": 1, "b": ["x", 2]}]`,
		`[{"1": one, "no": 2, "true": 3}]`:         `[{"1": "one", "no": 2, "true": 3}]`,
		`[word, a:b, s3:CreateBucket, v1.2.3, v1]`: `["word", "a:b", "s3:CreateBucket", "v1.2.3", "v1"]`,
		`[12345678901234567890]`:                   `[12345678901234567890]`,
		`[]`:                                       `[]`,
		`[{}]`:                                     `[{}]`,
	} {
		fromYAML, err := ParseYAML([]byte(conditional("{attr: a, op: in, value: "+inYAML+"}")), inYAML)
		if err != nil {
			t.Errorf("%s: %v", inYAML, err)
			continue
		}
		fromJSON, err := ParseJSONL(strings.NewReader(strings.Replace(inJSON, "%s", same, 1)), same)
		if err != nil || len(fromJSON) != 1 {
			t.Fatalf("%s: %v", same, err)
		}
		a, b := fromYAML.Operations("read")[0].When.Value, fromJSON[0].Operations("read")[0].When.Value
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s in YAML is %#v, and %s in JSON is %#v", inYAML, a, same, b)
		}
	}
	// A block of text is a text, with its line breaks.
	block := strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when:\n          attr: a\n          op: eq\n          value: |\n            010\n            no\n", 1)
	if m, err := ParseYAML([]byte(block), "a block"); err != nil || m.Operations("read")[0].When.Value != "010\nno\n" {
		t.Errorf("a block of text as what a condition compares with: %v", err)
	}
	// A value deep in a condition is read the same way.
	m, err := ParseYAML([]byte(conditional("{all: [{attr: a, op: exists}, {any: [{not: {attr: b, op: eq, value: [7]}}]}]}")), "nested")
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Operations("read")[0].When.All[1].Any[0].Not.Value; !reflect.DeepEqual(got, []any{float64(7)}) {
		t.Errorf("a value under all, any and not: %#v", got)
	}
	// A number too large for 64-bit floating point is refused, in the one form that can say it.
	if _, err := ParseYAML([]byte(conditional("{attr: a, op: eq, value: 1.0e+999}")), "too large"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("1.0e+999: %v", err)
	}
}

// A second document is refused, also an empty one. A file that breaks off is reported as that.
func TestWhatFollowsTheManifest(t *testing.T) {
	if _, err := ParseYAML([]byte(plainManifest+"---\n"), "a line of dashes at the end"); err == nil || !strings.Contains(err.Error(), "also when nothing follows it") {
		t.Errorf("a line of --- at the end: %v", err)
	}
	if _, err := ParseYAML([]byte(plainManifest+"---\n{broken: [\n"), "a second document that breaks off"); err == nil || strings.Contains(err.Error(), "holds more") {
		t.Errorf("a second document that cannot be read is reported as a second document: %v", err)
	}
	if _, err := ParseYAML([]byte(plainManifest+"...\n"), "the end-of-document mark"); err != nil {
		t.Errorf("a manifest that ends with the mark for the end of a document: %v", err)
	}
}

// What upds writes as YAML, it reads: a manifest whose texts are words that readers dispute, and
// whose numbers are large or small, comes back as it was.
func TestAManifestWrittenAsYAMLIsReadBack(t *testing.T) {
	words := []string{"no", "on", "Yes", "y", "oFF", ":create", "::1", ".e+5", "2026-12-30", "2026-12-30T1:2:3Z", "1_000", "1,000", "0b101", "1:30", "010", "0x1f", "0o17", "1e3", "+1", ".5", "1.", ".inf", ".nan", "<<", "=", "~", "null", "true", "False",
		"a\u2028b", "a\u2029b", "a\u0085b", "a\ufeffb", "\ufeff", "\u2028",
		"7", "-12", "3.5", "", " a text with spaces around it ", "8.12.0", "s3:CreateBucket", "a: b", "# no comment", "line\nbreak", "\u00e9t\u00e9", "- item", "{", "[", "!tag", "&anchor", "*alias", "%YAML", "---", "..."}
	m := &Manifest{
		UPDS: "1.1", Resource: "gcp/demo/thing", Platform: "gcp", PermissionModel: "gcp-iam",
		Provider:   &Provider{Name: "example/example"},
		Aliases:    map[string][]string{},
		Actions:    map[string]*Action{"read": {}},
		Provenance: Provenance{Method: MethodDocumentation, LastReviewed: "2026-12-30"},
	}
	numbers := []any{float64(0), float64(7), float64(-12), 3.5, 1e21, 1e22, 1.5e300, 2.5e-7, 1e-9, float64(1 << 53), 123456789012345680000.0}
	for _, w := range words {
		if w != "" {
			m.Aliases[w] = []string{w}
		}
		m.Actions["read"].Operations = append(m.Actions["read"].Operations, &Operation{
			Call: "call " + w, Purpose: w, Permissions: []string{"demo.things.get"},
			When: &Condition{Attr: "a", Op: OpIn, Value: []any{w, map[string]any{"k": []any{w, true, false, nil}}}},
		})
	}
	m.Actions["read"].Operations = append(m.Actions["read"].Operations, &Operation{Call: "numbers", Permissions: []string{"demo.things.get"}, When: &Condition{Attr: "a", Op: OpIn, Value: numbers}})
	text, err := YAML(m)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseYAML(text, "written by upds")
	if err != nil {
		t.Fatalf("what upds wrote, it does not read: %v\n%s", err, text)
	}
	back.Origin = ""
	if !reflect.DeepEqual(m, back) {
		a, _ := json.Marshal(m)
		b, _ := json.Marshal(back)
		t.Errorf("written and read back, the manifest is another:\n%s\n%s", a, b)
	}
	if errs := Validate(back); len(errs) > 0 {
		t.Errorf("the manifest read back: %v", errs)
	}
}

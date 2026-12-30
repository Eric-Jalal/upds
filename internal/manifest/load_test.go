package manifest

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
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
		"through an alias":           strings.Replace(plainManifest, "provenance:\n  method: documentation\n", "provenance:\n  method: documentation\n  notes: &nothing ~\n  generator: *nothing\n", 1),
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
		"through a merge key":        strings.Replace(plainManifest, "provider: {name: example/example}", "provider: {<<: {name: example/example, versions: 6}}", 1),
	} {
		if text == plainManifest {
			t.Fatalf("%s: the manifest did not change", name)
		}
		if _, err := ParseYAML([]byte(text), name); err == nil || !strings.Contains(err.Error(), "in quotes") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// What a condition compares with is data: a number stays a number, and a text is a text.
	for name, when := range map[string]string{"a number": "{attr: size, op: eq, value: 3}", "a truth value": "{attr: on, op: ne, value: false}", "a list": "{attr: tier, op: in, value: [1, two, 3.5]}"} {
		text := strings.Replace(plainManifest, "        permissions: [demo.things.get]\n", "        permissions: [demo.things.get]\n        when: "+when+"\n", 1)
		if _, err := ParseYAML([]byte(text), name); err != nil {
			t.Errorf("%s as what a condition compares with: %v", name, err)
		}
	}
	// A day without quotes is a text in YAML 1.2. An older YAML read it as a date, and the reader
	// here still tags it so. It is taken, and held to being a day like a quoted one.
	day := func(d string) string {
		return strings.Replace(plainManifest, "  method: documentation\n", "  method: documentation\n  last_reviewed: "+d+"\n", 1)
	}
	if m, err := ParseYAML([]byte(day("2026-12-30")), "a day without quotes"); err != nil || m.Provenance.LastReviewed != "2026-12-30" || len(Validate(m)) != 0 {
		t.Errorf("a day without quotes: %v, %+v", err, m)
	}
	// Words that an older YAML read as truth values are texts.
	if _, err := ParseYAML([]byte(strings.Replace(plainManifest, "call: demo.things.get", "call: demo.things.get\n        purpose: yes", 1)), "yes"); err != nil {
		t.Errorf("the word yes as a purpose: %v", err)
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
// map that is called value is not the value a condition compares with, a date is taken only
// where a day belongs, and a name is a text too.
func TestTheWalkFollowsTheType(t *testing.T) {
	for name, tc := range map[string]struct{ text, want string }{
		"null in a list under a name called value": {plainManifest + "aliases: {value: [example_thing, ~]}\n", "no value"},
		"null for a name called value":             {plainManifest + "aliases: {terraform: [example_thing], value: ~}\n", "no value"},
		"a date for a provider's versions":         {strings.Replace(plainManifest, "{name: example/example}", "{name: example/example, versions: 2026-01-01}", 1), "a date where a text"},
		"a date for a call":                        {strings.Replace(plainManifest, "call: demo.things.get", "call: 2001-01-01", 1), "a date where a text"},
		"a date in permissions":                    {strings.Replace(plainManifest, "[demo.things.get]", "[2001-01-01]", 1), "a date where a text"},
		"a number for a tool's name":               {plainManifest + "aliases: {1: [example_thing]}\n", "the name 1 is a number"},
		"a truth value for a tool's name":          {plainManifest + "aliases: {true: [example_thing]}\n", "the name true is a truth value"},
		"a number for an action's name":            {strings.Replace(plainManifest, "  read:\n", "  7:\n", 1), "the name 7 is a number"},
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

// A merge key brings in the members of one mapping or of a list of them. What comes in that way
// is held to the format like what is written out.
func TestWhatAMergeKeyBringsInIsChecked(t *testing.T) {
	for name, tc := range map[string]struct{ text, want string }{
		"a number through a list of mappings": {strings.Replace(plainManifest, "provider: {name: example/example}", "provider: {<<: [{name: example/example, versions: 6}]}", 1), "in quotes"},
		"a number through the second of two":  {strings.Replace(plainManifest, "provider: {name: example/example}", "provider: {<<: [{name: example/example}, {versions: 6}]}", 1), "in quotes"},
		"null through a list of mappings":     {strings.Replace(plainManifest, "provider: {name: example/example}", "provider: {<<: [{name: example/example, source: ~}]}", 1), "no value"},
		"null through an anchor in a list":    {"base: &base {name: example/example, source: ~}\n" + strings.Replace(plainManifest, "provider: {name: example/example}", "provider: {<<: [*base]}", 1), ""},
		"a number through one mapping":        {strings.Replace(plainManifest, "provider: {name: example/example}", "provider: {<<: {name: example/example, versions: 6}}", 1), "in quotes"},
	} {
		_, err := ParseYAML([]byte(tc.text), name)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error that says %q", name, err, tc.want)
		}
	}
	// What is merged in and fits is taken.
	m, err := ParseYAML([]byte(strings.Replace(plainManifest, "provider: {name: example/example}", "provider: {<<: [{name: example/example}, {versions: \">= 6.0\"}]}", 1)), "merged")
	if err != nil || m.Provider.Name != "example/example" || m.Provider.Versions != ">= 6.0" {
		t.Errorf("a provider merged from two mappings: %v, %+v", err, m)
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

// A merge key may stand in a map of the format too, as in actions and in aliases. What it
// brings in is taken where it fits and refused where it does not, with a message about what is
// wrong and not about the merge key.
func TestAMergeKeyInAMap(t *testing.T) {
	text := strings.Replace(plainManifest, "actions:\n  read:\n", "actions:\n  <<: {create: {operations: [{call: demo.things.create, permissions: [demo.things.create]}]}}\n  read:\n", 1)
	m, err := ParseYAML([]byte(text), "merged actions")
	if err != nil || len(m.Operations("create")) != 1 || len(m.Operations("read")) != 1 {
		t.Fatalf("an action brought in by a merge key: %v, %+v", err, m)
	}
	if errs := Validate(m); len(errs) > 0 {
		t.Errorf("the merged manifest: %v", errs)
	}
	if m, err := ParseYAML([]byte(plainManifest+"aliases:\n  <<: [{terraform: [example_thing]}, {opentofu: [example_thing]}]\n"), "merged aliases"); err != nil || len(m.Aliases) != 2 {
		t.Errorf("tools brought in by a merge key: %v", err)
	}
	for name, tc := range map[string]struct{ text, want string }{
		"a number in a merged action": {strings.Replace(plainManifest, "actions:\n  read:\n", "actions:\n  <<: {create: {operations: [{call: 7, permissions: [demo.things.create]}]}}\n  read:\n", 1), "7 is a number"},
		"null in merged aliases":      {plainManifest + "aliases:\n  <<: [{terraform: [example_thing, ~]}]\n", "no value"},
	} {
		if _, err := ParseYAML([]byte(tc.text), name); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error that says %q", name, err, tc.want)
		}
	}
}

// What an alias stands for is as deep as if it were written out. YAML and JSON agree at the
// limit: the hundredth level may be reached through an alias.
func TestAnAliasAddsNoLevel(t *testing.T) {
	// The value of the first operation's condition is a list with an anchor. The second
	// operation's condition nests lists down to level 99 and puts the alias at level 100.
	two := func(n int) string {
		return strings.Replace(plainManifest, "        permissions: [demo.things.get]\n",
			"        permissions: [demo.things.get]\n        when: {attr: a, op: in, value: &deep [1]}\n"+
				"      - call: demo.things.list\n        permissions: [demo.things.list]\n        when: {attr: b, op: in, value: "+strings.Repeat("[", n)+"*deep"+strings.Repeat("]", n)+"}\n", 1)
	}
	if _, err := ParseYAML([]byte(two(93)), "the alias at level 100"); err != nil {
		t.Errorf("a list at the hundredth level, reached through an alias: %v", err)
	}
	if _, err := ParseYAML([]byte(two(94)), "the alias at level 101"); err == nil || !strings.Contains(err.Error(), "nested deeper") {
		t.Errorf("one level more: %v", err)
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

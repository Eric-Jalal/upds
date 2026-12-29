package manifest

import (
	"reflect"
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

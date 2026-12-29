package risk

import "testing"

func TestAWildcardIsTheMostSevereClass(t *testing.T) {
	for _, c := range []struct{ platform, permission string }{{"aws", "s3:*"}, {"aws", "lambda:*"}, {"aws", "ssm:Get*"}, {"gcp", "compute.*"}, {"azure", "Microsoft.Storage/*"}, {"other", "a.b?"}} {
		if got := Classify(c.platform, c.permission); got != Wildcard {
			t.Errorf("%s %s: %q, want %q", c.platform, c.permission, got, Wildcard)
		}
	}
	if got := Classify("aws", "s3:GetObject"); got != "" {
		t.Errorf("a named ordinary action is classed %q", got)
	}
}

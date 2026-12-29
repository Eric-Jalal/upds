package main

import (
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/broker"
)

// What every grant of a target carries is held against Google's list when a policy is checked. A
// name the list does not have is said there, with what follows if it is no permission.
func TestCheckNamesExtraPermissionsGoogleDoesNotList(t *testing.T) {
	gcp := func(extra ...string) *broker.Target {
		return &broker.Target{Name: "prod", Platform: "gcp", Extra: extra}
	}
	note := unlistedExtra(gcp("storage.objects.get", "run.domainmappings.create", "orgpolicy.policy.set"))
	if !strings.Contains(note, "not in Google's list of permissions: run.domainmappings.create.") || !strings.Contains(note, "refuses every grant of this target") ||
		strings.Contains(note, "storage.objects.get") || strings.Contains(note, "orgpolicy") {
		t.Errorf("the note: %q", note)
	}
	if note := unlistedExtra(gcp("storage.objects.get")); note != "" {
		t.Errorf("a target whose extra permissions are all listed: %q", note)
	}
	if note := unlistedExtra(&broker.Target{Name: "prod", Platform: "aws", Extra: []string{"run.domainmappings.create"}}); note != "" {
		t.Errorf("a target on another platform: %q", note)
	}
}

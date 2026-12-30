package plugindir

import (
	"strings"
	"testing"
)

func TestFits(t *testing.T) {
	for _, c := range []struct {
		names string
		want  bool
	}{
		{"", true},
		{"registry.terraform.io", true},
		{"registry.terraform.io/hashicorp/google", true},
		{"registry.terraform.io/hashicorp/google/5.0.0", true},
		{"registry.terraform.io/hashicorp/google/5.0.0/linux_amd64", true},
		{"node_modules", false},                                                // a host has a dot
		{".venv", false},                                                       // and does not begin with one
		{".terraform/providers", false},                                        //
		{"registry.terraform.io/hashicorp/google/latest", false},               // a version begins with a digit
		{"registry.terraform.io/hashicorp/google/5.0.0/linux", false},          // a platform is two words
		{"registry.terraform.io/hashicorp/google/5.0.0/linux_amd64_v2", false}, // and not three
		{"registry.terraform.io/hashicorp/google/5.0.0/linux_amd64/x", false},  // a package's place is five names
		{"registry.terraform.io//google", false},                               // no name is empty
	} {
		var names []string
		if c.names != "" {
			names = strings.Split(c.names, "/")
		}
		if got := Fits(names); got != c.want {
			t.Errorf("Fits(%q) = %v, want %v", c.names, got, c.want)
		}
	}
}

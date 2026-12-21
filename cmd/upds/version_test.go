package main

import "testing"

func TestModuleVersion(t *testing.T) {
	for in, want := range map[string]string{
		"":                                     "dev",
		"(devel)":                              "dev",
		"v1.0.0":                               "v1.0.0",
		"v1.0.1-0.20261221112857-7f2ccaad5d27": "v1.0.1-0.20261221112857-7f2ccaad5d27",
	} {
		if got := moduleVersion(in); got != want {
			t.Errorf("moduleVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

package urlmatch

import "testing"

func TestSplitCustomVerb(t *testing.T) {
	got := Split("v1/projects/{*}/topics/{*}:setIamPolicy")
	want := []string{"v1", "projects", "{*}", "topics", "{*}", ":setIamPolicy"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		name, template, pattern string
		ok                      bool
	}{
		{"flat path", "v1/projects/{*}/topics/{*}", "v1/projects/{projectsId}/topics/{topicsId}", true},
		{"reserved expansion", "v1/projects/p/locations/l/services/s", "v1/{+name}", true},
		{"custom verb must agree", "v1/projects/{*}/topics/{*}:getIamPolicy", "v1/{+resource}:setIamPolicy", false},
		{"custom verb", "v1/projects/{*}/topics/{*}:setIamPolicy", "v1/{+resource}:setIamPolicy", true},
		{"literal mismatch", "v1/projects/{*}/topics/{*}", "v1/projects/{projectsId}/subscriptions/{s}", false},
		{"wildcard as full name", "v1/{*}", "v1/projects/{p}/topics/{t}", true},
		{"compute", "compute/v1/projects/{*}/zones/{*}/instances", "compute/v1/projects/{project}/zones/{zone}/instances", true},
	}
	for _, c := range cases {
		_, ok := Match(Split(c.template), Split(c.pattern))
		if ok != c.ok {
			t.Errorf("%s: got %v want %v", c.name, ok, c.ok)
		}
	}
}

func TestSpecificBeatsGeneric(t *testing.T) {
	path := Split("v1/projects/p/topics/t")
	specific, ok1 := Match(path, Split("v1/projects/{projectsId}/topics/{topicsId}"))
	generic, ok2 := Match(path, Split("v1/{+name}"))
	if !ok1 || !ok2 || specific <= generic {
		t.Errorf("specific %d (%v) should beat generic %d (%v)", specific, ok1, generic, ok2)
	}
}

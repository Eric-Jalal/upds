package github

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// review is one answer to a deployment protection rule, as the stand-in for GitHub received it.
type review struct {
	Repo, Run string
	Body      map[string]string
}

func (f *fake) reviewHandlers(mux *http.ServeMux) {
	mux.HandleFunc("POST /repos/{owner}/{repo}/actions/runs/{run}/deployment_protection_rule", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer inst-token" {
			http.Error(w, `{"message":"no"}`, 401)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.asked++
		var body map[string]string
		if err := json.Unmarshal(raw, &body); err != nil {
			http.Error(w, `{"message":"Problems parsing JSON"}`, 400)
			return
		}
		if f.refuse != 0 {
			status := f.refuse
			f.refuse = 0
			http.Error(w, `{"message":"refused"}`, status)
			return
		}
		// As GitHub's page has it: the environment is required, the state is one of two words,
		// and a comment is required when there is no state.
		state, hasState := body["state"]
		if body["environment_name"] == "" || (hasState && state != "approved" && state != "rejected") || (!hasState && body["comment"] == "") {
			http.Error(w, `{"message":"Validation Failed"}`, 422)
			return
		}
		f.reviews = append(f.reviews, review{Repo: r.PathValue("owner") + "/" + r.PathValue("repo"), Run: r.PathValue("run"), Body: body})
		w.WriteHeader(http.StatusNoContent)
	})
}

func (f *fake) runHandlers(mux *http.ServeMux) {
	mux.HandleFunc("GET /repos/{owner}/{repo}/actions/runs/{run}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer inst-token" {
			http.Error(w, `{"message":"no"}`, 401)
			return
		}
		switch r.PathValue("run") {
		case "9001":
			// As GitHub's page lists it, among the many other members of a run.
			io.WriteString(w, `{"id": 9001, "name": "deploy", "run_number": 12, "run_attempt": 3, "event": "push", "status": "waiting"}`)
		case "9002":
			io.WriteString(w, `{"id": 9002, "name": "deploy"}`)
		default:
			http.Error(w, `{"message":"Not Found"}`, 404)
		}
	})
}

func TestRunAttempt(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	if got, err := a.RunAttempt(ctx, "acme/infra", 9001); err != nil || got != 3 {
		t.Fatalf("the attempt of run 9001: %d %v", got, err)
	}
	for name, tc := range map[string]struct {
		repo string
		run  int64
	}{
		"an answer that names no attempt": {"acme/infra", 9002},
		"a run GitHub does not know":      {"acme/infra", 9003},
		"no run":                          {"acme/infra", 0},
		"a repository with a path":        {"acme/infra/../x", 9001},
	} {
		if got, err := a.RunAttempt(ctx, tc.repo, tc.run); err == nil || got != 0 {
			t.Errorf("%s: %d %v", name, got, err)
		}
	}
}

// The example of GitHub's own page on validating webhook deliveries: the secret "It's a Secret
// to Everybody" and the payload "Hello, World!".
func TestSigned(t *testing.T) {
	secret, body := []byte("It's a Secret to Everybody"), []byte("Hello, World!")
	const header = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
	if !Signed(secret, body, header) {
		t.Fatal("the example of GitHub's page is not taken")
	}
	for name, tc := range map[string]struct {
		secret, body []byte
		header       string
	}{
		"another secret":                     {[]byte("It's a Secret to Nobody"), body, header},
		"a body that was changed":            {secret, []byte("Hello, World?"), header},
		"a digest that was changed":          {secret, body, "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e18"},
		"no prefix":                          {secret, body, strings.TrimPrefix(header, "sha256=")},
		"the older header's hash":            {secret, body, "sha1=" + strings.TrimPrefix(header, "sha256=")},
		"a short digest":                     {secret, body, "sha256=7571"},
		"no digits":                          {secret, body, "sha256=zz"},
		"no header":                          {secret, body, ""},
		"no secret":                          {nil, body, header},
		"an empty secret and its own digest": {[]byte{}, body, "sha256=2bbcfa9524f3218c7a34b30e6936f8b1a4516cb097f1a85a1c7d98b5977ec769"},
	} {
		if Signed(tc.secret, tc.body, tc.header) {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestCallbackRun(t *testing.T) {
	a, _ := newApp(t)
	good := a.API + "/repos/acme/infra/actions/runs/9001/deployment_protection_rule"
	if run, err := a.CallbackRun(good, "acme/infra"); err != nil || run != 9001 {
		t.Fatalf("the run of %s: %d, %v", good, run, err)
	}
	// A run has up to eighteen digits: the bound the approval service has for the run of a
	// token, and for the names of its own records.
	longest := a.API + "/repos/acme/infra/actions/runs/999999999999999999/deployment_protection_rule"
	if run, err := a.CallbackRun(longest, "acme/infra"); err != nil || run != 999999999999999999 {
		t.Fatalf("the run of %s: %d, %v", longest, run, err)
	}
	for name, tc := range map[string]struct{ callback, repo string }{
		"a run of nineteen digits": {a.API + "/repos/acme/infra/actions/runs/1000000000000000000/deployment_protection_rule", "acme/infra"},
		"another host":             {"https://api.github.example/repos/acme/infra/actions/runs/9001/deployment_protection_rule", "acme/infra"},
		"another repository":       {a.API + "/repos/acme/other/actions/runs/9001/deployment_protection_rule", "acme/infra"},
		"a repository that is not": {good, "acme"},
		"more path":                {good + "/more", "acme/infra"},
		"a query":                  {good + "?x=1", "acme/infra"},
		"no run":                   {a.API + "/repos/acme/infra/actions/runs//deployment_protection_rule", "acme/infra"},
		"a run that is no number":  {a.API + "/repos/acme/infra/actions/runs/90x1/deployment_protection_rule", "acme/infra"},
		"a run with a sign":        {a.API + "/repos/acme/infra/actions/runs/-9001/deployment_protection_rule", "acme/infra"},
		"a run with a zero first":  {a.API + "/repos/acme/infra/actions/runs/09001/deployment_protection_rule", "acme/infra"},
		"a run too long":           {a.API + "/repos/acme/infra/actions/runs/92233720368547758089/deployment_protection_rule", "acme/infra"},
		"another path":             {a.API + "/repos/acme/infra/actions/runs/9001/approve", "acme/infra"},
		"the path through dots":    {a.API + "/repos/acme/infra/../other/actions/runs/9001/deployment_protection_rule", "acme/infra"},
		"nothing":                  {"", "acme/infra"},
	} {
		if run, err := a.CallbackRun(tc.callback, tc.repo); err == nil {
			t.Errorf("%s: the run %d was read", name, run)
		}
	}
}

func TestReviewDeployment(t *testing.T) {
	a, f := newApp(t)
	ctx := context.Background()
	if err := a.ReviewDeployment(ctx, "acme/infra", 9001, "production", "approved", "upds: granted"); err != nil {
		t.Fatal(err)
	}
	if err := a.ReviewDeployment(ctx, "acme/infra", 9002, "production", "rejected", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.ReviewDeployment(ctx, "acme/infra", 9003, "production", "", "waiting for an approval"); err != nil {
		t.Fatal(err)
	}
	want := []review{
		{"acme/infra", "9001", map[string]string{"environment_name": "production", "state": "approved", "comment": "upds: granted"}},
		{"acme/infra", "9002", map[string]string{"environment_name": "production", "state": "rejected"}},
		{"acme/infra", "9003", map[string]string{"environment_name": "production", "comment": "waiting for an approval"}},
	}
	if len(f.reviews) != len(want) {
		t.Fatalf("%d reviews reached GitHub: %+v", len(f.reviews), f.reviews)
	}
	for i, w := range want {
		got := f.reviews[i]
		if got.Repo != w.Repo || got.Run != w.Run || len(got.Body) != len(w.Body) {
			t.Errorf("review %d: %+v, want %+v", i, got, w)
		}
		for k, v := range w.Body {
			if got.Body[k] != v {
				t.Errorf("review %d: %s is %q, want %q", i, k, got.Body[k], v)
			}
		}
	}
	// What is no review is not sent at all.
	sent, asked := len(f.reviews), f.asked
	for name, tc := range map[string]struct {
		repo                string
		run                 int64
		env, state, comment string
	}{
		"no environment":             {"acme/infra", 9001, "", "approved", ""},
		"no run":                     {"acme/infra", 0, "production", "approved", ""},
		"a state of its own":         {"acme/infra", 9001, "production", "maybe", ""},
		"neither a state nor a word": {"acme/infra", 9001, "production", "", ""},
		"a repository with a path":   {"acme/infra/../x", 9001, "production", "approved", ""},
	} {
		if err := a.ReviewDeployment(ctx, tc.repo, tc.run, tc.env, tc.state, tc.comment); err == nil {
			t.Errorf("%s: sent", name)
		}
	}
	if len(f.reviews) != sent || f.asked != asked {
		t.Errorf("GitHub was asked %d times, and took %d reviews, for what is no review", f.asked-asked, len(f.reviews)-sent)
	}
	// What GitHub refuses comes back as its status.
	f.refuse = 422
	err := a.ReviewDeployment(ctx, "acme/infra", 9001, "production", "approved", "")
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != 422 {
		t.Errorf("a review GitHub refuses: %v", err)
	}
}

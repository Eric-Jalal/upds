package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The command a test hands to `upds run` is this test binary itself, told by a variable in its
// environment to act as that command: it writes a line and ends with the status it was given.
// Told by another variable, it is the upds command.
func TestMain(m *testing.M) {
	if os.Getenv("UPDS_TEST_AS_UPDS") != "" {
		// This test binary stands in for the upds command itself, with the arguments it was
		// given: a workflow's steps then run the real code.
		main()
		os.Exit(0)
	}
	if status := os.Getenv("UPDS_TEST_COMMAND_EXIT"); status != "" {
		os.Stdout.WriteString("the command ran\n")
		if marker := os.Getenv("UPDS_TEST_MARKER"); marker != "" {
			// What the command finds while it runs: the record of the request it runs under.
			_, err := os.Stat(os.Getenv("UPDS_TEST_RECORD"))
			_ = os.WriteFile(marker, []byte(fmt.Sprintf("record there: %v", err == nil)), 0o600)
		}
		code := 0
		for _, c := range status {
			code = code*10 + int(c-'0')
		}
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// testBroker answers the three calls a run makes, and writes them down.
type testBroker struct {
	mu      sync.Mutex
	srv     *httptest.Server
	created map[string]any // the body of the request that was made
	token   string
	status  string // what the request becomes
	done    int
	calls   []string
	// stuck makes the broker fail every call that ends a request.
	stuck bool
}

func newTestBroker(t *testing.T, status string) *testBroker {
	t.Helper()
	b := &testBroker{status: status}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.calls = append(b.calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/requests":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &b.created)
			b.token = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "req1", "poll_token": "poll1", "approve_url": b.srv.URL + "/r/req1",
				"permissions": []string{"apps/deployments:patch@shop#web"}, "platform": "kubernetes", "risky": 0, "grantee": "User:ci"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/requests/req1":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": b.status, "platform": "kubernetes", "denied_by": "alex",
				"granted": []string{"apps/deployments:patch@shop#web"}, "expires": "2027-01-12T10:35:00Z"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/requests/req1/done":
			if r.Header.Get("Authorization") != "Bearer poll1" {
				w.WriteHeader(404)
				return
			}
			if b.stuck {
				w.WriteHeader(500)
				return
			}
			b.done++
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "revoked"})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(b.srv.Close)
	return b
}

// runArgs are the arguments of `upds run` for a plan, with the runner's token in a file.
func runArgs(t *testing.T, b *testBroker, extra ...string) []string {
	t.Helper()
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("the-runner-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The record goes into the test's own directory, as a run's does into its project's.
	args := []string{"../../internal/derive/testdata/kubernetes-plan.json", "--broker", b.srv.URL, "--target", "prod", "--token-file", token, "--wait-iam", "0",
		"-o", filepath.Join(dir, "request.json")}
	args = append(args, extra...)
	return append(args, "--", os.Args[0])
}

func TestRunAlwaysEndsTheGrant(t *testing.T) {
	// The command succeeds.
	b := newTestBroker(t, "granted")
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	var out bytes.Buffer
	if err := cmdRun(runArgs(t, b), &out); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if b.done != 1 || !strings.Contains(out.String(), "request req1 is revoked") {
		t.Errorf("the grant was ended %d time(s):\n%s", b.done, out.String())
	}
	if b.token != "the-runner-token" {
		t.Errorf("the broker got the token %q", b.token)
	}
	// The request was made before the command ran, and ended after it.
	if got := strings.Join(b.calls, ", "); !strings.HasPrefix(got, "POST /api/v1/requests, GET /api/v1/requests/req1") || !strings.HasSuffix(got, "POST /api/v1/requests/req1/done") {
		t.Errorf("calls: %s", got)
	}

	// The command fails: the grant is ended all the same, and the command's status is this one's.
	b = newTestBroker(t, "granted")
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "3")
	err := cmdRun(runArgs(t, b), &bytes.Buffer{})
	var ec exitCode
	if !errors.As(err, &ec) || ec.code != 3 {
		t.Errorf("a command that ends with 3 gave %v", err)
	}
	if b.done != 1 {
		t.Errorf("after a failed command the grant was ended %d time(s)", b.done)
	}

	// The command cannot be started at all: the grant that was made for it is ended.
	b = newTestBroker(t, "granted")
	args := runArgs(t, b)
	args[len(args)-1] = filepath.Join(t.TempDir(), "no-such-command")
	if err := cmdRun(args, &bytes.Buffer{}); err == nil {
		t.Error("a command that does not exist gave no error")
	}
	if b.done != 1 {
		t.Errorf("after a command that could not start the grant was ended %d time(s)", b.done)
	}
}

func TestRunDoesNotRunWithoutAGrant(t *testing.T) {
	b := newTestBroker(t, "denied")
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	var out bytes.Buffer
	err := cmdRun(runArgs(t, b), &out)
	var ec exitCode
	if !errors.As(err, &ec) || ec.code != exitDenied || !strings.Contains(ec.msg, "denied by alex") {
		t.Errorf("a denied request gave %v", err)
	}
	if strings.Contains(out.String(), "the command ran") {
		t.Error("the command ran although the request was denied")
	}
	for name, args := range map[string][]string{
		"no command":       {"plan.json", "--broker", b.srv.URL, "--target", "prod"},
		"nothing after --": {"plan.json", "--broker", b.srv.URL, "--target", "prod", "--"},
	} {
		if err := cmdRun(args, &bytes.Buffer{}); !errors.As(err, &ec) || ec.code != exitUsage {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The record of the request is there while the command runs, and gone when the grant was ended.
// A grant that could not be ended is said loudly, and its record stays: the next request in the
// directory, or upds done, ends it.
func TestRunKeepsTheRecordUntilTheGrantIsEnded(t *testing.T) {
	b := newTestBroker(t, "granted")
	args := runArgs(t, b)
	record := args[slices.Index(args, "-o")+1]
	marker := filepath.Join(filepath.Dir(record), "marker")
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	t.Setenv("UPDS_TEST_MARKER", marker)
	t.Setenv("UPDS_TEST_RECORD", record)
	if err := cmdRun(args, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if seen, _ := os.ReadFile(marker); string(seen) != "record there: true" {
		t.Errorf("while the command ran: %q", seen)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Errorf("after the grant was ended the record is still there: %v", err)
	}

	// The broker cannot be told that the run is over. The command's own status stays the
	// status, and the record stays for the next one to end the grant.
	b = newTestBroker(t, "granted")
	b.stuck = true
	args = runArgs(t, b)
	record = args[slices.Index(args, "-o")+1]
	t.Setenv("UPDS_TEST_RECORD", record)
	var out bytes.Buffer
	if err := cmdRun(args, &out); err != nil {
		t.Errorf("a command that worked, with a grant that could not be ended: %v", err)
	}
	if !strings.Contains(out.String(), "WARNING: the grant of request req1 could not be ended") {
		t.Errorf("no warning:\n%s", out.String())
	}
	raw, err := os.ReadFile(record)
	if err != nil || !strings.Contains(string(raw), `"id": "req1"`) {
		t.Errorf("the record of a grant that was not ended: %s, %v", raw, err)
	}
	// The next request in that directory hands the record to the broker.
	b.stuck = false
	if err := cmdRun(args, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if prev, _ := json.Marshal(b.created["previous"]); string(prev) != `{"id":"req1","poll_token":"poll1"}` {
		t.Errorf("the next request names as the one before it: %s", prev)
	}
}

// What Atlantis tells a step about its run goes to the broker as reported, with what was added
// by hand.
func TestRunReportsWhatAtlantisSays(t *testing.T) {
	b := newTestBroker(t, "granted")
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	for k, v := range map[string]string{
		"PULL_NUM": "42", "PULL_URL": "https://github.com/acme/infra/pull/42", "HEAD_COMMIT": "0123abcd", "HEAD_BRANCH_NAME": "more-replicas",
		"USER_NAME": "alex", "PULL_AUTHOR": "carol", "BASE_REPO_OWNER": "acme", "BASE_REPO_NAME": "infra", "PROJECT_NAME": "shop", "WORKSPACE": "default",
	} {
		t.Setenv(k, v)
	}
	if err := cmdRun(runArgs(t, b, "--atlantis", "--reported", "workspace=prod"), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(b.created["reported"])
	want := `{"author":"carol","branch":"more-replicas","commenter":"alex","commit":"0123abcd","project":"shop","pull_request":"42",` +
		`"pull_request_url":"https://github.com/acme/infra/pull/42","repository":"acme/infra","runner":"atlantis","workspace":"prod"}`
	if string(got) != want {
		t.Errorf("reported:\n%s\nwant:\n%s", got, want)
	}
	// Without the flags nothing is reported.
	b = newTestBroker(t, "granted")
	if err := cmdRun(runArgs(t, b), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, has := b.created["reported"]; has {
		t.Errorf("something was reported without being asked: %v", b.created["reported"])
	}
}

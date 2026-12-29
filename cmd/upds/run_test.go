package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The command a test hands to `upds run` is this test binary itself, told by a variable in its
// environment to act as that command: it writes a line and ends with the status it was given.
// Told by another variable, it is the upds command.
// trapMode is the command of the signal test, where the system has signals of this kind.
var trapMode func()

func TestMain(m *testing.M) {
	if os.Getenv("UPDS_TEST_AS_UPDS") != "" {
		// This test binary stands in for the upds command itself, with the arguments it was
		// given: a workflow's steps then run the real code.
		main()
		os.Exit(0)
	}
	if os.Getenv("UPDS_TEST_TRAP") != "" && trapMode != nil {
		trapMode() // the command of the signal test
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
	// onPoll is called when the request's state is asked for, before the answer.
	onPoll func()
	// onDone is called when the request is ended, before the answer.
	onDone func()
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
			if b.onPoll != nil {
				b.onPoll()
			}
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
			if b.onDone != nil {
				b.onDone()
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
	// The command leaves a mark when it runs. Its own output does not come through this
	// test's buffer, so the mark is a file.
	marker := filepath.Join(t.TempDir(), "ran")
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	t.Setenv("UPDS_TEST_MARKER", marker)
	var out bytes.Buffer
	err := cmdRun(runArgs(t, b), &out)
	var ec exitCode
	if !errors.As(err, &ec) || ec.code != exitDenied || !strings.Contains(ec.msg, "denied by alex") {
		t.Errorf("a denied request gave %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Error("the command ran although the request was denied")
	}
	// The same mark is there when the command does run: the check above can fail.
	granted := newTestBroker(t, "granted")
	if err := cmdRun(runArgs(t, granted), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("a command that ran left no mark: %v", err)
	}

	// The plan file is changed while the request waits for its approval. What was approved is
	// the file as it was, so nothing is run, and the grant that was made is ended.
	b = newTestBroker(t, "granted")
	plan := filepath.Join(t.TempDir(), "tf.plan")
	if err := os.WriteFile(plan, []byte("the plan the approver was shown"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.onPoll = func() { _ = os.WriteFile(plan, []byte("another plan, put there meanwhile"), 0o600) }
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	err = cmdRun(runArgs(t, b, "--plan-file", plan), &bytes.Buffer{})
	if !errors.As(err, &ec) || ec.code != 1 || !strings.Contains(ec.msg, "is not the plan that was approved, so nothing is run") {
		t.Errorf("a plan that changed while the request waited: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Error("the command ran on a plan that is not the one that was approved")
	}
	if b.done != 1 {
		t.Errorf("the grant for the plan that changed was ended %d time(s)", b.done)
	}
	// A setting in the environment that cannot be read is said, not passed over. The tests give
	// --wait-iam themselves, which replaces the setting, so it is taken out for this one.
	t.Setenv("UPDS_WAIT_IAM", "off")
	args := runArgs(t, newTestBroker(t, "granted"))
	if err := cmdRun(args, &bytes.Buffer{}); err != nil {
		t.Errorf("a setting that cannot be read, replaced on the command line: %v", err)
	}
	at := slices.Index(args, "--wait-iam")
	if err := cmdRun(slices.Delete(slices.Clone(args), at, at+2), &bytes.Buffer{}); !errors.As(err, &ec) || ec.code != exitUsage || !strings.Contains(ec.msg, "UPDS_WAIT_IAM=off is not a length of time") {
		t.Errorf("UPDS_WAIT_IAM=off: %v", err)
	}
	t.Setenv("UPDS_WAIT_IAM", "")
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

// Under Atlantis the record of a request is kept outside the pull request's clone, in a file
// named after the repository, the pull request, the project and the workspace. The names come
// from outside, so they are made safe for a path.
func TestRecordOfAnAtlantisProject(t *testing.T) {
	state := t.TempDir()
	t.Setenv("UPDS_STATE_DIR", state)
	for k, v := range map[string]string{"BASE_REPO_OWNER": "acme", "BASE_REPO_NAME": "infra", "PULL_NUM": "42", "PROJECT_NAME": "", "REPO_REL_DIR": "stacks/shop", "WORKSPACE": "default"} {
		t.Setenv(k, v)
	}
	first := recordPath("", true)
	if dir, name := filepath.Split(first); dir != filepath.Join(state, "atlantis", "acme", "infra", "42", "stacks_shop")+string(filepath.Separator) ||
		!regexp.MustCompile(`^default-[0-9a-f]{12}\.json$`).MatchString(name) {
		t.Errorf("the record of a project with no name: %s", first)
	}
	if recordPath("", true) != first {
		t.Error("the same project gets another record the second time")
	}
	// Two directories whose names look alike once they are made safe for a path. They must not
	// share a record: the project that held the other's record would end the other's grant.
	t.Setenv("REPO_REL_DIR", "envs/prod_eu")
	one := recordPath("", true)
	t.Setenv("REPO_REL_DIR", "envs_prod/eu")
	other := recordPath("", true)
	if one == other || filepath.Dir(one) != filepath.Dir(other) {
		t.Errorf("two projects with names that look alike: %s and %s", one, other)
	}
	// So with a project's name and without, in the same directory.
	t.Setenv("PROJECT_NAME", "envs_prod_eu")
	if named := recordPath("", true); named == one || named == other {
		t.Errorf("a named project shares a record: %s", named)
	}
	t.Setenv("PROJECT_NAME", "../../../../etc")
	t.Setenv("WORKSPACE", "..")
	t.Setenv("PULL_NUM", "")
	got := recordPath("", true)
	if rel, err := filepath.Rel(state, got); err != nil || strings.HasPrefix(rel, "..") ||
		filepath.Dir(got) != filepath.Join(state, "atlantis", "acme", "infra", "_", ".._.._.._.._etc") || !strings.HasPrefix(filepath.Base(got), "_-") {
		t.Errorf("names that try to leave the state directory: %s", got)
	}
	// A record that is older than any grant can be is cleared away when a new one is written.
	stale := filepath.Join(state, "atlantis", "acme", "infra", "7", "shop", "default-000000000000.json")
	fresh := filepath.Join(state, "atlantis", "acme", "infra", "8", "shop", "default-000000000000.json")
	for _, f := range []string{stale, fresh} {
		if err := writeRequestRecord(f, requestRecord{ID: "old"}); err != nil {
			t.Fatal(err)
		}
	}
	long := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(stale, long, long); err != nil {
		t.Fatal(err)
	}
	pruneRecords(got)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("a record of three days ago is still there: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("a record of today was cleared away: %v", err)
	}
	// A file that is named wins, and without --atlantis the record is where it always was.
	if recordPath("here.json", true) != "here.json" || recordPath("", false) != ".upds-request.json" {
		t.Errorf("the record: %s, %s", recordPath("here.json", true), recordPath("", false))
	}
}

// Google's provider runs terraform as the service account named in
// GOOGLE_IMPERSONATE_SERVICE_ACCOUNT. The wait for a grant asks as that account too.
func TestTheWaitAsksAsTheIdentityTerraformRunsAs(t *testing.T) {
	var asked []string
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		asked = append(asked, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(raw))
		if r.Header.Get("Authorization") != "Bearer the-servers-own-token" {
			w.WriteHeader(401)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/serviceAccounts/terraform-apply@shop-prod.iam.gserviceaccount.com:generateAccessToken") {
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": "Permission iam.serviceAccounts.getAccessToken denied"}})
			return
		}
		// The first token has run out already. The ones after it last.
		ends := time.Now().Add(time.Hour)
		if len(asked) == 1 {
			ends = time.Now().Add(-time.Minute)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"accessToken": "the-deploy-accounts-token", "expireTime": ends.Format(time.RFC3339)})
	}))
	defer google.Close()
	before := iamCredentialsBase
	iamCredentialsBase = google.URL + "/v1/"
	defer func() { iamCredentialsBase = before }()
	t.Setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "the-servers-own-token")

	// The client the wait uses carries the deploy account's token, not the server's own.
	seen := ""
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Get("Authorization") }))
	defer api.Close()
	t.Setenv("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT", "terraform-apply@shop-prod.iam.gserviceaccount.com")
	client, err := gcpGranteeClient(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(api.URL); err != nil || seen != "Bearer the-deploy-accounts-token" {
		t.Errorf("the wait asks with %q, %v", seen, err)
	}
	if !strings.Contains(asked[0], `"scope":["https://www.googleapis.com/auth/cloud-platform"]`) {
		t.Errorf("asked Google: %v", asked)
	}
	// A wait can outlast a token. One that has run out is asked for again, and one that lasts
	// is used again.
	if len(asked) != 2 {
		t.Errorf("a token that had run out: Google was asked %d time(s)", len(asked))
	}
	if _, err := client.Get(api.URL); err != nil || len(asked) != 2 {
		t.Errorf("a token that lasts: Google was asked %d time(s), %v", len(asked), err)
	}
	// With no such account named, it is the identity at hand.
	t.Setenv("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT", "")
	if client, err = gcpGranteeClient(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(api.URL); err != nil || seen != "Bearer the-servers-own-token" {
		t.Errorf("with no account to become, the wait asks with %q, %v", seen, err)
	}
	// An account the identity may not become, and a name that is no service account's.
	t.Setenv("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT", "someone-else@shop-prod.iam.gserviceaccount.com")
	if _, err := gcpGranteeClient(context.Background()); err == nil || !strings.Contains(err.Error(), "getAccessToken denied") {
		t.Errorf("an account that may not be become: %v", err)
	}
	t.Setenv("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT", "terraform-apply@shop-prod.iam.gserviceaccount.com/../other")
	if _, err := gcpGranteeClient(context.Background()); err == nil || len(asked) != 3 {
		t.Errorf("a name that is no service account's: %v, and Google was asked %d time(s)", err, len(asked))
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

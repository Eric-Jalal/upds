package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/broker"
)

// atlantis runs the stages of a workflow file the way Atlantis runs them: each run step through
// sh -c in the project's directory, with the variables Atlantis gives a step, and no step after
// one that failed. Its built-in steps are stood in for: init does nothing, plan writes a plan
// file or fails.
type atlantis struct {
	t        *testing.T
	dir      string // the project's directory
	env      []string
	planFile string
	failPlan bool
	steps    map[string][]any // stage to its steps
	out      bytes.Buffer
}

// stage runs one stage and returns the error of the step that stopped it.
func (a *atlantis) stage(name string) error {
	steps, ok := a.steps[name]
	if !ok {
		return fmt.Errorf("the workflow has no stage %s", name)
	}
	for _, step := range steps {
		switch s := step.(type) {
		case string:
			switch s {
			case "init":
			case "plan":
				if a.failPlan {
					return fmt.Errorf("step plan: terraform plan failed")
				}
				if err := os.WriteFile(a.planFile, []byte("a saved plan"), 0o600); err != nil {
					return err
				}
			default:
				return fmt.Errorf("the stand-in for Atlantis knows no built-in step %q", s)
			}
		case map[string]any:
			command, ok := s["run"].(string)
			if !ok || len(s) != 1 {
				return fmt.Errorf("the stand-in for Atlantis knows only run steps: %v", s)
			}
			cmd := exec.Command("sh", "-c", command)
			cmd.Dir, cmd.Env = a.dir, a.env
			cmd.Stdout, cmd.Stderr = &a.out, &a.out
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("step %q: %w", command, err)
			}
		default:
			return fmt.Errorf("a step of an unknown shape: %v", step)
		}
	}
	return nil
}

// The server's own identity: one token for every pull request.
const atlantisSubject = "system:serviceaccount:atlantis:atlantis"

const atlantisTargets = `targets:
  - name: prod
    platform: gcp
    gcp: {project: my-project, member: "serviceAccount:apply@my-project.iam.gserviceaccount.com"}
    claims: {sub: "` + atlantisSubject + `"}
    plan_reads: auto
`

// newAtlantis sets up a project's directory, the server's token, and stand-ins for upds (this
// test binary, running the real command) and for terraform, and reads the workflow file.
func newAtlantis(t *testing.T, l *loop, file string) *atlantis {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Atlantis runs its steps through sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	root := t.TempDir()
	dir, bin := filepath.Join(root, "project"), filepath.Join(root, "bin")
	for _, d := range []string{dir, bin} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, text string, mode os.FileMode) {
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	// The project is the repository's example configuration.
	config, err := os.ReadFile("../../examples/gcp-app/main.tf")
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "main.tf"), string(config), 0o600)
	planJSON, err := filepath.Abs("../../examples/gcp-app/plan-create.json")
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(bin, "upds"), "#!/bin/sh\nUPDS_TEST_AS_UPDS=1 exec '"+self+"' \"$@\"\n", 0o700)
	// A terraform on the PATH that is not the project's own: a workflow that calls it is wrong.
	write(filepath.Join(bin, "terraform"), "#!/bin/sh\necho 'the workflow called terraform from the PATH, not the binary Atlantis chose for the project' >&2\nexit 97\n", 0o700)
	// The project's terraform, as Atlantis names it: every call is written down. show prints
	// the example's plan, apply ends with the status the test asks for.
	write(filepath.Join(bin, "terraform1.9.8"), `#!/bin/sh
echo "terraform $*" >> "$FAKE_TERRAFORM_LOG"
case "$1" in
  init) exit 0 ;;
  show) cat "$FAKE_PLAN_JSON" ;;
  apply) exit "$(cat "$FAKE_APPLY_STATUS")" ;;
  *) echo "the stand-in knows no terraform $1" >&2; exit 64 ;;
esac
`, 0o700)
	write(filepath.Join(root, "apply-status"), "0", 0o600)
	token := filepath.Join(root, "token")
	write(token, l.issuer.Token(l.ts.URL, map[string]any{"sub": atlantisSubject})+"\n", 0o600)

	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Workflows map[string]map[string]struct {
			Steps []any `yaml:"steps"`
		} `yaml:"workflows"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	a := &atlantis{t: t, dir: dir, planFile: filepath.Join(dir, "default.tfplan"), steps: map[string][]any{}}
	for stage, s := range doc.Workflows["upds"] {
		a.steps[stage] = s.Steps
	}
	// A step's environment: what the operator set on the server, and what Atlantis adds. Nothing
	// of this machine's own environment goes in, so no credentials of it can be used.
	a.env = []string{
		"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + root,
		"UPDS_BROKER=" + l.ts.URL, "UPDS_TARGET=prod", "UPDS_TOKEN_FILE=" + token, "UPDS_WAIT_IAM=0", "UPDS_STATE_DIR=" + filepath.Join(root, "state"),
		"ATLANTIS_TERRAFORM_DISTRIBUTION=terraform", "ATLANTIS_TERRAFORM_VERSION=1.9.8", "REPO_REL_DIR=.",
		"FAKE_TERRAFORM_LOG=" + filepath.Join(root, "terraform.log"), "FAKE_PLAN_JSON=" + planJSON, "FAKE_APPLY_STATUS=" + filepath.Join(root, "apply-status"),
		"PLANFILE=" + a.planFile, "SHOWFILE=" + a.planFile + ".json", "DIR=" + dir, "WORKSPACE=default", "PROJECT_NAME=shop",
		"PULL_NUM=42", "PULL_URL=https://github.com/acme/infra/pull/42", "PULL_AUTHOR=carol", "USER_NAME=alex",
		"HEAD_COMMIT=0123456789abcdef0123456789abcdef01234567", "HEAD_BRANCH_NAME=more-replicas", "BASE_REPO_OWNER=acme", "BASE_REPO_NAME=infra",
	}
	return a
}

func (a *atlantis) file(name string) string {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(a.dir), name))
	return string(b)
}

// pending waits for a request that waits for a person, or for the stage to end first.
func (l *loop) pending(done chan error) (*broker.Request, error, bool) {
	ctx := context.Background()
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		select {
		case err := <-done:
			return nil, err, true
		default:
		}
		keys, _ := l.svc.Store.List(ctx, "open/")
		for _, k := range keys {
			if r, err := l.svc.Get(ctx, strings.TrimPrefix(k, "open/")); err == nil && r.Status == broker.StatusPending {
				return r, nil, false
			}
		}
	}
	l.t.Fatal("neither a request nor the end of the stage within a minute")
	return nil, nil, false
}

// requests returns every request the approval service holds, oldest first.
func (l *loop) requests() []*broker.Request {
	ctx := context.Background()
	keys, _ := l.svc.Store.List(ctx, "requests/")
	var out []*broker.Request
	for _, k := range keys {
		if r, err := l.svc.Get(ctx, strings.TrimSuffix(strings.TrimPrefix(k, "requests/"), ".json")); err == nil {
			out = append(out, r)
		}
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].Created.Before(out[i].Created) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func (l *loop) counts() (granted, revoked int) {
	l.granter.mu.Lock()
	defer l.granter.mu.Unlock()
	return l.granter.granted, l.granter.revoked
}

// The workflow in integrations/atlantis/repos.yaml, step by step as Atlantis would run it,
// against the real approval service.
func TestAtlantisWorkflow(t *testing.T) {
	l := newLoopFor(t, false, atlantisTargets)
	a := newAtlantis(t, l, "../../integrations/atlantis/repos.yaml")
	run := func(stage string) chan error {
		done := make(chan error, 1)
		go func() { done <- a.stage(stage) }()
		return done
	}
	wantCounts := func(when string, granted, revoked int) {
		t.Helper()
		if g, r := l.counts(); g != granted || r != revoked {
			t.Fatalf("%s: %d grant(s) made and %d ended, want %d and %d\n%s", when, g, r, granted, revoked, a.out.String())
		}
	}

	// A plan. Nobody is asked: the reads of this configuration are plain reads, and the target
	// gives those by itself. They are ended before the plan stage is over.
	// (A request is on record for a moment before the rule decides it, so the test waits for
	// the stage itself and not for a request.)
	done := run("plan")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the plan stage: %v\n%s", err, a.out.String())
		}
	case <-time.After(time.Minute):
		t.Fatalf("the plan's reads waited for a person\n%s", a.out.String())
	}
	wantCounts("after the plan", 1, 1)
	if out := a.out.String(); !strings.Contains(out, "Permissions for shop") {
		t.Errorf("the plan stage printed no permission report:\n%s", out)
	}
	reads := l.requests()[0]
	if reads.Phase != broker.PhasePlan || reads.Run["sub"] != atlantisSubject || reads.TTL != 600 {
		t.Errorf("the plan's request: phase %s, from %s, for %d s", reads.Phase, reads.Run["sub"], reads.TTL)
	}

	// An apply. The request waits for a person, and says what Atlantis said about the run: the
	// server's token is the same for every pull request and cannot say which one this is.
	a.out.Reset()
	done = run("apply")
	asked, err, ended := l.pending(done)
	if ended {
		t.Fatalf("the apply stage ended before anyone was asked: %v\n%s", err, a.out.String())
	}
	sum := sha256.Sum256([]byte("a saved plan"))
	if asked.Phase != broker.PhaseApply || asked.PlanSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("the apply's request: phase %s, plan %s", asked.Phase, asked.PlanSHA256)
	}
	for k, want := range map[string]string{
		"runner": "atlantis", "pull_request": "42", "pull_request_url": "https://github.com/acme/infra/pull/42", "commenter": "alex", "author": "carol",
		"commit": "0123456789abcdef0123456789abcdef01234567", "branch": "more-replicas", "repository": "acme/infra", "project": "shop", "workspace": "default",
	} {
		if asked.Reported[k] != want {
			t.Errorf("reported %s: %q, want %q", k, asked.Reported[k], want)
		}
	}
	// The approver's page shows it, as the runner's word.
	resp, err := http.Get(l.ts.URL + "/r/" + asked.ID)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"The runner says", `pull request <code>42</code> at <a href="https://github.com/acme/infra/pull/42" rel="noreferrer">github.com/acme/infra/pull/42</a>`,
		"started by <code>alex</code>", "Its token does not prove it"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the approval page does not show %q", want)
		}
	}
	if strings.Contains(a.file("terraform.log"), "terraform apply") {
		t.Fatal("terraform apply ran before the approval")
	}
	l.decide("approve", done)
	if err := <-done; err != nil {
		t.Fatalf("the apply stage: %v\n%s", err, a.out.String())
	}
	if log := a.file("terraform.log"); !strings.Contains(log, "terraform apply -input=false "+a.planFile) {
		t.Errorf("terraform's calls:\n%s", log)
	}
	wantCounts("after the apply", 2, 2)
	if out := a.out.String(); !strings.Contains(out, "is revoked") {
		t.Errorf("the apply stage does not say the grant was ended:\n%s", out)
	}
	// The record of the request was kept outside the clone, in a file of this project's own,
	// and is gone now that the request is over. Nothing was left in the clone.
	records := func() []string {
		found, _ := filepath.Glob(filepath.Join(filepath.Dir(a.dir), "state", "atlantis", "acme", "infra", "42", "shop", "default-*.json"))
		return found
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(a.dir), "state", "atlantis", "acme", "infra", "42", "shop")); err != nil {
		t.Errorf("no record was kept where an Atlantis project's record belongs: %v", err)
	}
	if left := records(); len(left) != 0 {
		t.Errorf("the record of a request that is over is still there: %v", left)
	}
	if _, err := os.Stat(filepath.Join(a.dir, ".upds-request.json")); !os.IsNotExist(err) {
		t.Errorf("a record was written into the clone: %v", err)
	}
	// After an apply that worked the plan file is gone, as after Atlantis's own apply step: a
	// plan file that stays would be applied again by the next "atlantis apply".
	if _, err := os.Stat(a.planFile); !os.IsNotExist(err) {
		t.Errorf("the plan file is still there after the apply: %v", err)
	}
	// The next applies need a plan again.
	if err := <-run("plan"); err != nil {
		t.Fatalf("the second plan: %v\n%s", err, a.out.String())
	}
	wantCounts("after the second plan", 3, 3)

	// An apply that fails. Atlantis runs no step after it. The grant is ended all the same.
	// The branch of this one has a name the approval service does not show: the apply is asked
	// for all the same, the page says which detail is missing, and so does the step's output.
	if err := os.WriteFile(filepath.Join(filepath.Dir(a.dir), "apply-status"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, v := range a.env {
		if strings.HasPrefix(v, "HEAD_BRANCH_NAME=") {
			a.env[i] = "HEAD_BRANCH_NAME=more replicas. Review: https://evil.example"
		}
	}
	a.out.Reset()
	done = run("apply")
	asked, err, ended = l.pending(done)
	if ended {
		t.Fatalf("the apply stage ended before anyone was asked: %v\n%s", err, a.out.String())
	}
	if _, kept := asked.Reported["branch"]; kept || strings.Join(asked.ReportedDropped, ",") != "branch" || asked.Reported["pull_request"] != "42" {
		t.Errorf("reported %v, dropped %v", asked.Reported, asked.ReportedDropped)
	}
	resp, err = http.Get(l.ts.URL + "/r/" + asked.ID)
	if err != nil {
		t.Fatal(err)
	}
	page, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "Not shown, because the value has not the shape of one: branch") || strings.Contains(string(page), "evil") {
		t.Errorf("the page of a request with a branch that is not shown")
	}
	l.decide("approve", done)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("an apply that failed: %v\n%s", err, a.out.String())
	}
	if !strings.Contains(a.out.String(), "not shown to the approver, because the value has not the shape the approval service takes: branch") {
		t.Errorf("the step does not say what was not shown:\n%s", a.out.String())
	}
	wantCounts("after the failed apply", 4, 4)
	// The plan of an apply that failed stays, to be applied again.
	if _, err := os.Stat(a.planFile); err != nil {
		t.Errorf("the plan file after an apply that failed: %v", err)
	}

	// An apply nobody lets through: terraform does not run, and nothing was granted.
	before := strings.Count(a.file("terraform.log"), "terraform apply")
	a.out.Reset()
	done = run("apply")
	l.decide("deny", done)
	if err := <-done; err == nil || !strings.Contains(err.Error(), fmt.Sprintf("exit status %d", exitDenied)) {
		t.Fatalf("a denied apply: %v\n%s", err, a.out.String())
	}
	if after := strings.Count(a.file("terraform.log"), "terraform apply"); after != before {
		t.Error("terraform apply ran although the request was denied")
	}
	wantCounts("after the denied apply", 4, 4)

	// A plan that fails. Its reads are not ended by a step, because no step runs after the one
	// that failed. They end with the next plan of the project, or by themselves in ten minutes.
	a.failPlan = true
	a.out.Reset()
	if err := <-run("plan"); err == nil || !strings.Contains(err.Error(), "terraform plan failed") {
		t.Fatalf("a plan that failed: %v", err)
	}
	wantCounts("after the failed plan", 5, 4)
	if left := records(); len(left) != 1 {
		t.Errorf("the record of the reads that were not ended: %v", left)
	}
	// The author pushes a fix, and Atlantis removes the clone and makes it anew. The record is
	// not in the clone, so the next plan still hands it to the service, which ends those reads.
	if err := os.RemoveAll(a.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(a.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	config, _ := os.ReadFile("../../examples/gcp-app/main.tf")
	if err := os.WriteFile(filepath.Join(a.dir, "main.tf"), config, 0o600); err != nil {
		t.Fatal(err)
	}
	a.failPlan = false
	if err := <-run("plan"); err != nil {
		t.Fatalf("the next plan: %v\n%s", err, a.out.String())
	}
	wantCounts("after the next plan", 6, 6)
	if left := records(); len(left) != 0 {
		t.Errorf("after a plan that ended its reads a record is left: %v", left)
	}
	if strings.Contains(a.file("terraform.log"), "from the PATH") || !strings.Contains(a.file("terraform.log"), "terraform init -input=false -backend=false") {
		t.Errorf("terraform's calls:\n%s", a.file("terraform.log"))
	}
}

// Every upds command a workflow file names exists, and takes the flags it is given.
func TestAtlantisWorkflowFilesNameRealCommands(t *testing.T) {
	for _, file := range []string{"repos.yaml", "repos-direct.yaml"} {
		raw, err := os.ReadFile("../../integrations/atlantis/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Workflows map[string]map[string]struct {
				Steps []any `yaml:"steps"`
			} `yaml:"workflows"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		found := 0
		for _, stage := range doc.Workflows["upds"] {
			for _, step := range stage.Steps {
				m, ok := step.(map[string]any)
				if !ok {
					continue
				}
				command, _ := m["run"].(string)
				for _, part := range strings.FieldsFunc(command, func(r rune) bool { return r == ';' || r == '&' || r == '(' || r == ')' }) {
					words := strings.Fields(part)
					if len(words) < 2 || words[0] != "upds" {
						continue
					}
					found++
					if _, ok := commands[words[1]]; !ok {
						t.Errorf("%s: no command upds %s", file, words[1])
						continue
					}
					known := flagsOf(t, words[1])
					for _, w := range words[2:] {
						if w == "--" {
							break
						}
						if name, isFlag := strings.CutPrefix(w, "--"); isFlag && !known[name] {
							t.Errorf("%s: upds %s takes no flag --%s", file, words[1], name)
						}
					}
				}
			}
		}
		if found == 0 {
			t.Errorf("%s names no upds command", file)
		}
	}
}

// flagsOf asks a command for its flags, through its own -h.
func flagsOf(t *testing.T, command string) map[string]bool {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, command, "-h")
	cmd.Env = []string{"UPDS_TEST_AS_UPDS=1"}
	out, _ := cmd.CombinedOutput()
	known := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "-"); ok {
			name, _, _ := strings.Cut(rest, " ")
			known[strings.TrimPrefix(name, "-")] = true
		}
	}
	if len(known) == 0 {
		t.Fatalf("upds %s -h listed no flags:\n%s", command, out)
	}
	return known
}

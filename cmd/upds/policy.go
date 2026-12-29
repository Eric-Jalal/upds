package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// cmdPolicy proposes a new broker policy (approvers, targets, admins) from a pipeline. The
// broker's admins approve it on their phones; it applies with no restart.
func cmdPolicy(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "propose" {
		return exitCode{exitUsage, "policy: upds policy propose <policy.yaml> --broker URL"}
	}
	fs := flag.NewFlagSet("policy propose", flag.ContinueOnError)
	brokerURL := fs.String("broker", os.Getenv("UPDS_BROKER"), "broker URL (or UPDS_BROKER)")
	wait := fs.Duration("wait", 30*time.Minute, "how long to wait for the admins' decision (0: propose and stop)")
	audience := fs.String("audience", "", "OIDC token audience (default: the broker URL)")
	tokenEnv := fs.String("token-env", "", "read the CI's OIDC token from this variable (GitLab id_tokens); default: GitHub Actions")
	pos, err := parseArgs(fs, args[1:])
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) != 1 || *brokerURL == "" {
		return exitCode{exitUsage, "policy propose: give the policy file and --broker"}
	}
	base := strings.TrimSuffix(*brokerURL, "/")
	if u, err := url.Parse(base); err != nil || (u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") {
		return exitCode{exitUsage, "policy propose: --broker must be an https URL"}
	}
	raw, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	// The broker checks who changed this file since the policy in force: it needs the file's
	// path in the repository (and refuses a path that does not hold this text).
	path := repoPath(pos[0])
	if path == "" {
		fmt.Fprintln(os.Stderr, "upds: the policy file is not inside the repository, so its path is not sent; a broker with a GitHub App refuses the proposal")
	}
	aud := *audience
	if aud == "" {
		aud = base
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	token, err := ciToken(ctx, aud, *tokenEnv, "")
	if err != nil {
		return err
	}
	var created map[string]any
	body := map[string]string{"policy": string(raw)}
	if path != "" {
		body["path"] = path
	}
	// The broker reads who changed the file on GitHub before it answers: allow it time.
	propose := func() error {
		return callWithin(ctx, 3*time.Minute, http.MethodPost, base+"/api/v1/policy/proposals", token, body, &created)
	}
	err = propose()
	if err != nil && path != "" && strings.Contains(err.Error(), `unknown field "path"`) {
		// A broker older than this upds: propose without the path.
		fmt.Fprintln(os.Stderr, "upds: the broker does not take the file's path yet; proposing without it")
		delete(body, "path")
		err = propose()
	}
	if err != nil {
		return err
	}
	if str(created["status"]) == "unchanged" {
		fmt.Fprintf(stdout, "upds: the policy in force (version %s) is this file already\n", str(created["version"]))
		return nil
	}
	rec := requestRecord{Broker: base, ID: str(created["id"]), PollToken: str(created["poll_token"])}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		fmt.Fprintf(stdout, "::add-mask::%s\n", rec.PollToken)
	}
	from, _ := created["from_version"].(float64)
	notes, _ := created["notes"].([]any)
	link := str(created["approve_url"])
	fmt.Fprintf(stdout, "upds: proposed policy version %d to %s, %d change(s):\n", int(from)+1, base, len(notes))
	loosens := 0
	for _, n := range notes {
		m, _ := n.(map[string]any)
		mark := "  "
		if w, _ := m["weakens"].(bool); w {
			mark = "! "
			loosens++
		}
		fmt.Fprintf(stdout, "  %s%s\n", mark, str(m["text"]))
	}
	fmt.Fprintf(stdout, "upds: the admins approve on their phones: %s\n", link)
	announceProposal(link, int(from)+1, len(notes), loosens)
	if *wait <= 0 {
		return nil
	}
	doc, err := poll(ctx, rec, *wait, stdout)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		withdraw(rec)
		return exitCode{exitDenied, "stopped waiting; the proposal was withdrawn"}
	}
	if err != nil {
		return err
	}
	switch str(doc["status"]) {
	case "applied":
		fmt.Fprintf(stdout, "upds: policy version %s is in force\n", str(doc["version"]))
		return nil
	case "denied":
		return exitCode{exitDenied, "denied by " + str(doc["denied_by"])}
	case "failed":
		return exitCode{1, "approved, but the broker could not apply it: " + str(doc["error"])}
	}
	return exitCode{exitDenied, "proposal " + str(doc["status"]) + ": " + str(doc["outcome"])}
}

// repoPath is a file's path from the root of the repository that holds it ("" outside it): the
// root is git's top level from the file's own directory, else GITHUB_WORKSPACE, else the current
// directory.
func repoPath(file string) string {
	abs, err := filepath.Abs(file)
	if err != nil {
		return ""
	}
	root := ""
	if out, err := exec.Command("git", "-C", filepath.Dir(abs), "rev-parse", "--show-toplevel").Output(); err == nil {
		root = strings.TrimSpace(string(out))
	}
	if root == "" {
		root = os.Getenv("GITHUB_WORKSPACE")
	}
	if root == "" {
		root, _ = os.Getwd()
	}
	// Both resolved, so a symlinked checkout (macOS /tmp, /var) compares as one.
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	if a, err := filepath.EvalSymlinks(abs); err == nil {
		abs = a
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return ""
	}
	return filepath.ToSlash(rel)
}

// announceProposal makes the link easy to find in CI.
func announceProposal(link string, version, changes, loosens int) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return
	}
	fmt.Printf("::notice title=upds policy change::version %d, %d change(s), %d loosen it: %s\n", version, changes, loosens, link)
	if f := os.Getenv("GITHUB_STEP_SUMMARY"); f != "" {
		if w, err := os.OpenFile(f, os.O_APPEND|os.O_WRONLY, 0); err == nil {
			fmt.Fprintf(w, "### upds: policy version %d waits for the admins\n\n%d change(s), %d loosen the policy. [Review and approve](%s)\n", version, changes, loosens, link)
			w.Close()
		}
	}
}

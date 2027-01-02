package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/redact"
	"github.com/Eric-Jalal/upds/internal/tftypes"
)

const exitDenied = 5 // the approver denied the request, or nobody decided in time

// requestRecord is what `upds request` leaves for `upds done`.
type requestRecord struct {
	Broker    string `json:"broker"`
	ID        string `json:"id"`
	PollToken string `json:"poll_token"`
	// Claimed is the target a request was taken over for at its gate (--claim). Empty: the
	// job made the request itself.
	Claimed string `json:"claimed,omitempty"`
	// Trying are poll tokens of claims that have had no answer yet, the latest last. They are
	// written down before the claim is sent: if the service takes it and the answer is lost,
	// one of them is what the request answers to. With none of them known, nobody could end it.
	Trying []string `json:"trying,omitempty"`
	// Audience is what the job's own token is made out to, where that is not the address of
	// the approval service. It is for asking which request the tokens above hold.
	Audience string `json:"audience,omitempty"`
}

// empty reports a record that holds nothing: there is none, or it is no record.
func (r requestRecord) empty() bool { return r.ID == "" && len(r.Trying) == 0 }

// tokens are the poll tokens the record has.
func (r requestRecord) tokens() []string {
	if r.PollToken == "" {
		return r.Trying
	}
	return append([]string{r.PollToken}, r.Trying...)
}

// readRecord reads the record a job has. A file that is not there, or that is no record, holds
// nothing. One that is there and cannot be read is an error: it may hold a request.
func readRecord(path string) (rec requestRecord, err error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return rec, err
	}
	if json.Unmarshal(raw, &rec) != nil || rec.Broker == "" || rec.empty() {
		return requestRecord{}, nil
	}
	return rec, nil
}

// requestFlags are what `upds request` and `upds run` take to ask the broker.
type requestFlags struct {
	brokerURL, target, phase, planFile, typesFrom, types, ttl, audience, tokenEnv, tokenFile, out *string
	wait, waitIAM                                                                                 *time.Duration
	// envErr is a setting in the environment that could not be read.
	envErr error
	fs     *flag.FlagSet
	// approvedPath and approvedSum are the file whose hash the approver is shown, and that hash.
	approvedPath, approvedSum string
	pr                        *int
	atlantis                  *bool
	reported                  keyValues
	// gate asks and returns, claim takes over what a run asked with gate (a target with a gate).
	gate, claim *bool
}

func (f *requestFlags) register(fs *flag.FlagSet) {
	f.fs = fs
	f.brokerURL = fs.String("broker", os.Getenv("UPDS_BROKER"), "broker URL (or UPDS_BROKER)")
	f.target = fs.String("target", os.Getenv("UPDS_TARGET"), "broker target (or UPDS_TARGET)")
	f.phase = fs.String("phase", "apply", "apply: grant what the plan needs; plan: grant the reads a plan needs, before planning")
	f.planFile = fs.String("plan-file", "", "the saved plan the apply will use (tf.plan); its SHA-256 is shown to the approver")
	f.typesFrom = fs.String("types-from", ".", "plan phase: configuration directory to read resource types from")
	f.types = fs.String("types", "", "plan phase: comma-separated resource types instead of --types-from")
	f.ttl = fs.String("ttl", "", "grant length (default: the target's)")
	f.wait = fs.Duration("wait", 30*time.Minute, "how long to wait for approval")
	f.audience = fs.String("audience", "", "OIDC token audience (default: the broker URL)")
	f.tokenEnv = fs.String("token-env", "", "read the CI's OIDC token from this variable (GitLab id_tokens); default: GitHub Actions")
	f.tokenFile = fs.String("token-file", "", "read the runner's OIDC token from this file (a projected Kubernetes service account token)")
	waitIAM, err := envDuration("UPDS_WAIT_IAM", 5*time.Minute)
	f.envErr = err
	f.waitIAM = fs.Duration("wait-iam", waitIAM, "Google Cloud: after the grant, wait until it is in effect for the identity terraform runs as (0 to skip; or UPDS_WAIT_IAM)")
	f.out = fs.String("o", "", "where to keep the request for upds done (default: .upds-request.json, or with --atlantis a file per project under UPDS_STATE_DIR or ~/.upds)")
	f.pr = fs.Int("pr", 0, "the pull request of the /upds comment flow (a target with require_lock)")
	f.atlantis = fs.Bool("atlantis", false, "report the pull request, commit and commenter from Atlantis's variables")
	fs.Var(&f.reported, "reported", "name=value the runner reports about the run and its token does not prove (repeatable): pull_request, commit, commenter, ...")
	f.gate = fs.Bool("gate", false, "a target with a gate: ask and return at once. GitHub holds the job that names the gate's environment and starts it when the request is granted")
	f.claim = fs.Bool("claim", false, "a target with a gate: take over the request this run made with --gate, in the job that names the gate's environment (with --plan-file, and no plan JSON)")
}

// envDuration is a duration from the environment, or the default when the variable is not set.
// A value that is no duration is an error: read as unset, a setting such as 30 or off would be
// ignored without a word.
func envDuration(name string, otherwise time.Duration) (time.Duration, error) {
	v := os.Getenv(name)
	if v == "" {
		return otherwise, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return otherwise, fmt.Errorf("%s=%s is not a length of time such as 0, 30s or 5m", name, v)
	}
	return d, nil
}

// given reports whether a flag was written on the command line.
func (f *requestFlags) given(name string) bool {
	found := false
	f.fs.Visit(func(fl *flag.Flag) { found = found || fl.Name == name })
	return found
}

// record is where the request is kept while it lives: the file given with -o, or a file of
// the Atlantis project's own outside its clone, or .upds-request.json in this directory.
func (f *requestFlags) record() string { return recordPath(*f.out, *f.atlantis) }

// recordPath is where a request's record is kept.
//
// Under Atlantis it is not kept in the project's directory. Atlantis removes and clones that
// directory again when the pull request gets a new commit, and a record that went with it could
// not be handed to the broker by the next request. It is kept under UPDS_STATE_DIR (or ~/.upds),
// in a file named after the repository, the pull request, the project and the workspace.
func recordPath(explicit string, atlantis bool) string {
	if explicit != "" {
		return explicit
	}
	if atlantis {
		if p := atlantisRecord(); p != "" {
			return p
		}
	}
	return ".upds-request.json"
}

func atlantisRecord() string {
	state := os.Getenv("UPDS_STATE_DIR")
	if state == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		state = filepath.Join(home, ".upds")
	}
	// Project and directory both go in: two projects may share a directory, and a project may
	// have no name.
	parts := []string{os.Getenv("BASE_REPO_OWNER"), os.Getenv("BASE_REPO_NAME"), os.Getenv("PULL_NUM"),
		os.Getenv("PROJECT_NAME"), os.Getenv("REPO_REL_DIR"), os.Getenv("WORKSPACE")}
	project := parts[3]
	if project == "" {
		project = parts[4]
	}
	// The names are made safe for a path, which can make two different names alike: envs/prod_eu
	// and envs_prod/eu. A digest of the names as they were keeps two projects from ever sharing
	// a record. One that held the other's record would end the other's grant.
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return filepath.Join(state, "atlantis", pathPart(parts[0]), pathPart(parts[1]), pathPart(parts[2]),
		pathPart(project), pathPart(parts[5])+"-"+hex.EncodeToString(sum[:6])+".json")
}

// pruneRecords removes the records of Atlantis projects that are older than any grant can be.
// A pull request that was closed after a plan that failed leaves one behind.
func pruneRecords(file string) {
	root := file
	for filepath.Base(root) != "atlantis" && root != filepath.Dir(root) {
		root = filepath.Dir(root)
	}
	if filepath.Base(root) != "atlantis" {
		return
	}
	old := time.Now().Add(-48 * time.Hour)
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") || path == file {
			return nil
		}
		if info, err := d.Info(); err == nil && info.ModTime().Before(old) {
			_ = os.Remove(path)
		}
		return nil
	})
}

// pathPart makes one name of a path from text that comes from outside: letters, digits, dots,
// dashes and underscores stay, everything else becomes an underscore, and a name of dots alone
// or of nothing is an underscore too.
func pathPart(s string) string {
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			b[i] = '_'
		}
	}
	if strings.Trim(string(b), ".") == "" {
		return "_"
	}
	return string(b)
}

// planUnchanged reports whether the file whose hash the approver was shown is still that file.
// Between the request and the approval other things run on the same machine.
func (f *requestFlags) planUnchanged() error {
	if f.approvedPath == "" {
		return nil
	}
	now, err := os.ReadFile(f.approvedPath)
	if err != nil {
		return fmt.Errorf("the plan that was approved can no longer be read, so nothing is run: %w", err)
	}
	if sum := sha256.Sum256(now); hex.EncodeToString(sum[:]) != f.approvedSum {
		return fmt.Errorf("%s changed while the request waited: it is not the plan that was approved, so nothing is run", f.approvedPath)
	}
	return nil
}

// keyValues is a repeatable name=value flag.
type keyValues map[string]string

func (k *keyValues) String() string { return "" }

func (k *keyValues) Set(v string) error {
	name, value, ok := strings.Cut(v, "=")
	if !ok || name == "" {
		return fmt.Errorf("%q: want name=value", v)
	}
	if *k == nil {
		*k = keyValues{}
	}
	(*k)[name] = value
	return nil
}

// fromAtlantis is what Atlantis tells a custom step about the run it belongs to.
func fromAtlantis() map[string]string {
	out := map[string]string{"runner": "atlantis"}
	for name, env := range map[string]string{
		"pull_request": "PULL_NUM", "pull_request_url": "PULL_URL", "commit": "HEAD_COMMIT", "branch": "HEAD_BRANCH_NAME",
		"commenter": "USER_NAME", "author": "PULL_AUTHOR", "project": "PROJECT_NAME", "workspace": "WORKSPACE",
	} {
		if v := os.Getenv(env); v != "" {
			out[name] = v
		}
	}
	// The approval page links only to https. A pull request at another kind of address is
	// still named by its number.
	if !strings.HasPrefix(out["pull_request_url"], "https://") {
		delete(out, "pull_request_url")
	}
	if owner, name := os.Getenv("BASE_REPO_OWNER"), os.Getenv("BASE_REPO_NAME"); owner != "" && name != "" {
		out["repository"] = owner + "/" + name
	}
	return out
}

func cmdRequest(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	var f requestFlags
	f.register(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_, err = f.ask(ctx, pos, stdout)
	return err
}

// ask sends the request to the broker and waits until the grant is in effect. It returns the
// request's record as soon as there is one, also with an error: a caller that goes on to run
// something has to end the request whatever came after.
func (f *requestFlags) ask(ctx context.Context, pos []string, stdout io.Writer) (rec requestRecord, err error) {
	brokerURL, target, phase, planFile, typesFrom, types, ttl := f.brokerURL, f.target, f.phase, f.planFile, f.typesFrom, f.types, f.ttl
	audience, tokenEnv, pr := f.audience, f.tokenEnv, f.pr
	out := f.record()
	if f.envErr != nil && !f.given("wait-iam") {
		// A setting that cannot be read is said. One the command line replaces does no harm.
		return rec, exitCode{exitUsage, f.envErr.Error()}
	}
	if *brokerURL == "" || *target == "" {
		return rec, exitCode{exitUsage, "request: --broker and --target are required"}
	}
	base := strings.TrimSuffix(*brokerURL, "/")
	if u, err := url.Parse(base); err != nil || (u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") {
		return rec, exitCode{exitUsage, "request: --broker must be an https URL"}
	}
	switch {
	case *f.gate && *f.claim:
		return rec, exitCode{exitUsage, "request: --gate asks and --claim takes over what was asked. One job does one of the two"}
	case (*f.gate || *f.claim) && *phase != "apply":
		return rec, exitCode{exitUsage, "request: --gate and --claim are for the apply. The reads of a plan are waited for by the job that asks: leave the flag out"}
	case *f.gate && *planFile == "":
		return rec, exitCode{exitUsage, "request: --gate needs --plan-file. The approval service keeps the saved plan, and the job that applies gets exactly it"}
	case *f.claim:
		return f.take(ctx, base, pos, stdout)
	}
	body := map[string]any{"target": *target, "phase": *phase}
	if *pr > 0 {
		body["pr"] = *pr
	}
	said := map[string]string{}
	if *f.atlantis {
		said = fromAtlantis()
	}
	for k, v := range f.reported {
		said[k] = v
	}
	if len(said) > 0 {
		body["reported"] = said
	}
	if *ttl != "" {
		body["ttl"] = *ttl
	}
	if *f.gate {
		// The approval service makes this the request of the run at the target's gate, and
		// refuses it for a target that has none: nothing would start the job that applies.
		body["gate"] = true
	}
	switch *phase {
	case "apply":
		if len(pos) != 1 {
			return rec, exitCode{exitUsage, "request: give the plan JSON (terraform show -json tf.plan > plan.json)"}
		}
		raw, err := os.ReadFile(pos[0])
		if err != nil {
			return rec, err
		}
		reduced, err := redact.Plan(raw)
		if err != nil {
			return rec, err
		}
		hashed := raw
		if *planFile != "" {
			if hashed, err = os.ReadFile(*planFile); err != nil {
				return rec, err
			}
			if *f.gate && len(hashed) > maxKeptPlan {
				// Said before anybody is asked to approve a request whose plan the job
				// that applies could never get.
				return rec, exitCode{exitUsage, fmt.Sprintf("request: the saved plan has %d MiB, and the approval service keeps a plan of up to %d MiB for the job that applies. Ask without --gate, and let this job wait and apply", len(hashed)>>20, maxKeptPlan>>20)}
			}
		} else {
			fmt.Fprintln(os.Stderr, "upds: no --plan-file: the approver sees the hash of the plan JSON, not of the saved plan")
		}
		f.approvedPath = pos[0]
		if *planFile != "" {
			f.approvedPath = *planFile
		}
		sum := sha256.Sum256(hashed)
		f.approvedSum = hex.EncodeToString(sum[:])
		body["plan"] = json.RawMessage(reduced)
		body["plan_sha256"] = hex.EncodeToString(sum[:])
	case "plan":
		var found tftypes.Types
		if *types != "" {
			found.Resources = strings.Split(*types, ",")
		} else if found, err = tftypes.Scan(*typesFrom); err != nil {
			return rec, err
		}
		if len(found.Resources)+len(found.Data) == 0 {
			return rec, fmt.Errorf("no resource or data source types found in %s", *typesFrom)
		}
		body["types"] = found.Resources
		body["data_types"] = found.Data
	default:
		return rec, exitCode{exitUsage, "request: --phase is plan or apply"}
	}

	// The job's earlier request (the plan phase) is chained to this one, proved by its poll token;
	// the broker revokes its grant when this one is granted, denied or ended.
	prev, err := readRecord(out)
	switch {
	case err != nil:
		return rec, fmt.Errorf("the record of this job's earlier request: %w", err)
	case len(prev.Trying) > 0 && !*f.gate:
		// (With --gate nothing is written to the record.)
		return rec, exitCode{exitUsage, fmt.Sprintf("request: %s has a claim that got no answer, and a request may have been taken by it. Run upds done first, or keep this one elsewhere with -o", out)}
	case prev.Claimed != "" && prev.Claimed != *target && !*f.gate:
		// Requests of two targets are not chained. Written over, the grant of the one this job
		// took over would stay with nobody left to end it.
		return rec, exitCode{exitUsage, fmt.Sprintf("request: %s holds request %s, which was taken over for target %s, by this job or by an earlier one on this machine. End it with upds done, or keep this one elsewhere with -o", out, prev.ID, prev.Claimed)}
	case prev.ID != "" && prev.Broker == base:
		body["previous"] = map[string]string{"id": prev.ID, "poll_token": prev.PollToken}
	}
	aud := *audience
	if aud == "" {
		aud = base
	}
	token, err := ciToken(ctx, aud, *tokenEnv, *f.tokenFile)
	if err != nil {
		return rec, err
	}
	// The call that makes the request is not cut short by a stop signal. Cut short, the broker
	// could hold a request whose id nobody here ever learned, and nobody could withdraw it.
	var created map[string]any
	if err := call(context.WithoutCancel(ctx), http.MethodPost, base+"/api/v1/requests", token, body, &created); err != nil {
		return rec, err
	}
	rec = requestRecord{Broker: base, ID: str(created["id"]), PollToken: str(created["poll_token"])}
	if ctx.Err() != nil {
		return rec, exitCode{exitDenied, "stopped before the request was sent on; " + withdraw(rec, "it")}
	}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		fmt.Fprintf(stdout, "::add-mask::%s\n", rec.PollToken)
	}
	environment := ""
	if g, _ := created["gate"].(map[string]any); g != nil {
		environment = str(g["environment"])
	}
	if *f.gate && environment == "" {
		// An approval service from before gates: it made a request that waits for this job,
		// and nothing would ever start the job that applies. Said now, and the request taken back.
		return requestRecord{}, exitCode{1, "the approval service made no request for the gate, so no job is held for it. " + withdraw(rec, "The request") + ". Is the service older than this upds?"}
	}
	if !*f.gate {
		// With --gate the request is not kept here. It belongs to the job that applies, which
		// takes it over with its own token. A record left in this job would let a later upds
		// done withdraw it, and one swept into an artifact would hand its token around. The
		// record of the plan's reads, if there is one, stays, and upds done ends those.
		if err := writeRequestRecord(out, rec); err != nil {
			return rec, err
		}
		if *f.atlantis {
			pruneRecords(out)
		}
	}
	if list, _ := created["reported_dropped"].([]any); len(list) > 0 {
		dropped := toStrings(list)
		fmt.Fprintf(stdout, "upds: not shown to the approver, because the value has not the shape the approval service takes: %s\n", strings.Join(dropped, ", "))
	}
	if list, _ := created["unlisted"].([]any); len(list) > 0 {
		// Said in the run's own output: if the grant is refused later, this is the likely cause.
		fmt.Fprintf(stdout, "upds: %d permission(s) are not in Google's list of permissions: %s. If one of them is no permission, Google refuses the whole grant after the approval\n",
			len(list), strings.Join(toStrings(list), ", "))
	}
	if list, _ := created["above_project"].([]any); len(list) > 0 {
		// Said before anyone decides, and whatever is decided: the grant will not hold these.
		fmt.Fprintf(stdout, "upds: %d permission(s) apply above the project and are left out of the grant: %s. The change gets them from somewhere else, or fails\n",
			len(list), strings.Join(toStrings(list), ", "))
	}
	link := str(created["approve_url"])
	perms, _ := created["permissions"].([]any)
	fmt.Fprintf(stdout, "upds: asked %s for %d %s permissions (%v risky) on target %s, granted to %s\n",
		base, len(perms), str(created["platform"]), created["risky"], *target, str(created["grantee"]))
	if *f.gate {
		// A rule of the policy may have decided the request at once, and the grant may have
		// failed: then there is nothing to keep a plan for, and that is what is said.
		switch status := str(created["status"]); status {
		case "pending", "granting", "granted":
		case "failed":
			return requestRecord{}, exitCode{1, "approved, but the broker could not grant: " + str(created["error"])}
		default:
			return requestRecord{}, exitCode{exitDenied, "request " + status}
		}
		// The saved plan goes to the approval service, which keeps it sealed and hands it to
		// the job that applies and to nobody else. It is not left as an artifact of the run.
		if err := keepPlan(ctx, rec, *planFile); err != nil {
			// Said as it went: a request that could not be withdrawn still stands, and can
			// still be approved.
			return requestRecord{}, fmt.Errorf("the approval service did not take the saved plan, and %s: %w", withdraw(rec, "the request"), err)
		}
		if ctx.Err() != nil {
			// Told to stop while the plan was on its way. Nothing of the request stays in
			// this job that could take it back later.
			return requestRecord{}, exitCode{exitDenied, "stopped while the plan was sent; " + withdraw(rec, "the request")}
		}
		fmt.Fprintf(stdout, "upds: the approval service keeps the plan %.12s, sealed, for the job that applies\n", f.approvedSum)
	}
	if *f.gate && str(created["status"]) != "pending" {
		// A rule of the policy decided at once: nobody has to be asked.
		fmt.Fprintf(stdout, "upds: the request is %s already. GitHub starts the job that names the environment %s when it has asked about it\n", str(created["status"]), environment)
		return requestRecord{}, nil
	}
	fmt.Fprintf(stdout, "upds: approve on your phone: %s\n", link)
	announce(link, len(perms), *target)
	if *f.gate {
		fmt.Fprintf(stdout, "upds: not waiting here. GitHub holds the job that names the environment %s, and starts it when the request is granted\n", environment)
		return requestRecord{}, nil
	}
	return rec, f.await(ctx, rec, stdout)
}

// take hands the request this run made with --gate over to this job, which GitHub has let into
// the gate's environment. The job proves that with its own token, and names the plan it is about
// to apply: the service hands nothing over for another plan than the approved one. From here on
// the request is this job's, to wait for and to end.
func (f *requestFlags) take(ctx context.Context, base string, pos []string, stdout io.Writer) (rec requestRecord, err error) {
	if len(pos) != 0 {
		return rec, exitCode{exitUsage, "request: --claim takes over a request that was made already. Give no plan JSON, only --plan-file"}
	}
	if *f.planFile == "" {
		return rec, exitCode{exitUsage, "request: --claim needs --plan-file: the saved plan this job is about to apply, or where to put the one the approval service keeps"}
	}
	// A job that holds the plan names its digest, and nothing is handed over for another plan.
	// A job that holds none gets the plan the approval service keeps.
	body := map[string]any{"target": *f.target}
	raw, err := os.ReadFile(*f.planFile)
	held := err == nil
	switch {
	case held:
		sum := sha256.Sum256(raw)
		f.approvedPath, f.approvedSum = *f.planFile, hex.EncodeToString(sum[:])
		body["plan_sha256"] = f.approvedSum
	case !errors.Is(err, os.ErrNotExist):
		return rec, err
	}
	if !held {
		// The service will send the plan, and a request is taken once. So it is made sure now
		// that the plan can be written where it has to go.
		if err := room(*f.planFile); err != nil {
			return rec, fmt.Errorf("the plan could not be written to %s, so nothing is taken over: %w", *f.planFile, err)
		}
	}
	// What the job holds already, by its record.
	//
	// A request it took over for this target: the step is run again, or upds run follows upds
	// request. The service gives it back by the token it answers to. It is not ended and taken
	// anew: ended, it is gone.
	//
	// Any other request, such as one for the reads of a plan: its record is not written over,
	// because its grant would stay behind with nobody left who could end it. And it is not
	// ended here either: a claim that is refused has changed nothing.
	earlier, err := readRecord(f.record())
	ours := earlier.Broker == base && earlier.Claimed == *f.target
	switch {
	case err != nil:
		return rec, fmt.Errorf("the record of this job's earlier request: %w", err)
	case earlier.empty() || ours:
	case earlier.Broker != base:
		return rec, exitCode{exitUsage, fmt.Sprintf("request: %s holds a request of another approval service (%s). End it with upds done, or keep this one elsewhere with -o", f.record(), earlier.Broker)}
	case earlier.Claimed != "":
		return rec, exitCode{exitUsage, fmt.Sprintf("request: %s holds request %s, which this job took over for target %s. End it with upds done, or keep the one that is taken over now elsewhere with -o", f.record(), earlier.ID, earlier.Claimed)}
	default:
		return rec, exitCode{exitUsage, fmt.Sprintf("request: %s holds request %s, which this job made before. End it with upds done, or keep the one that is taken over elsewhere with -o", f.record(), earlier.ID)}
	}
	aud := *f.audience
	if aud == "" {
		aud = base
	}
	token, err := ciToken(ctx, aud, *f.tokenEnv, *f.tokenFile)
	if err != nil {
		return rec, err
	}
	// The job makes a poll token up for this claim and sends its digest. The tokens of its
	// record go along as what it holds: they can get it a request back, and never take one. The
	// record lies in the job's folder, often in the checkout, and a token that somebody else put
	// there must not become the one a request answers to.
	fresh, err := newPollToken()
	if err != nil {
		return rec, err
	}
	body["poll_hash"] = digestOf(fresh)
	known := earlier.tokens()
	if len(known) > 0 {
		var hashes []string
		for _, t := range known {
			hashes = append(hashes, digestOf(t))
		}
		body["held_hashes"] = hashes
	}
	// Written down before it is sent. A record that cannot be written stops the job here, with
	// nothing taken. And a claim that is taken and whose answer is lost is not lost itself.
	trying := earlier
	trying.Broker, trying.Claimed, trying.Audience = base, *f.target, *f.audience
	trying.Trying = append(slices.Clone(earlier.Trying), fresh)
	if n := len(trying.Trying); n > maxTrying {
		trying.Trying = trying.Trying[n-maxTrying:]
	}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		fmt.Fprintf(stdout, "::add-mask::%s\n", fresh)
	}
	if err := writeRequestRecord(f.record(), trying); err != nil {
		return rec, fmt.Errorf("the record of the request could not be written, so nothing is taken over: %w", err)
	}
	// Not cut short by a stop signal: whether the request was taken would not be known.
	var taken map[string]any
	if err := tryAgain("the claim", func() error {
		return call(context.WithoutCancel(ctx), http.MethodPost, base+"/api/v1/gate/claim", token, body, &taken)
	}); err != nil {
		if refused(err) {
			// Nothing was taken by this claim. The record goes back to what it was.
			if earlier.empty() {
				os.Remove(f.record())
			} else if werr := writeRequestRecord(f.record(), earlier); werr != nil {
				fmt.Fprintln(os.Stderr, "upds: the record could not be put back:", werr)
			}
			return rec, err
		}
		return rec, fmt.Errorf("the claim got no answer, so the request of this run may have been taken by it. Run the step again, or end it with upds done: %w", err)
	}
	poll := fresh
	if h := str(taken["held_hash"]); h != "" {
		i := slices.IndexFunc(known, func(t string) bool { return digestOf(t) == h })
		if i < 0 {
			return rec, fmt.Errorf("the approval service answered with a token this job does not have")
		}
		poll = known[i]
	}
	rec = requestRecord{Broker: base, ID: str(taken["id"]), PollToken: poll, Claimed: *f.target, Audience: *f.audience}
	if err := writeRequestRecord(f.record(), rec); err != nil {
		// The record still has the token the request answers to, by which upds done finds it.
		return rec, fmt.Errorf("the record of request %s could not be written: %w", rec.ID, err)
	}
	if earlier.ID != "" && earlier.ID != rec.ID {
		// The record was of a request another run took over, left behind by a job that never
		// ended it. Its token is here and its job is gone, so it is ended now.
		if status, err := endRequest(earlier); err != nil {
			fmt.Fprintf(os.Stderr, "upds: request %s, which an earlier run left in %s, could not be ended: %v. Its grant runs out by itself\n", earlier.ID, f.record(), err)
		} else {
			fmt.Fprintf(stdout, "upds: request %s, which an earlier run left in %s, is %s\n", earlier.ID, f.record(), status)
		}
	}
	if approved := str(taken["plan_sha256"]); held && approved != f.approvedSum {
		// The service refuses a claim for another plan than the approved one. This is the
		// same look from this side: nothing is run under a grant for any other plan, nor
		// when the service does not say which plan was approved.
		return rec, fmt.Errorf("the plan in %s has the SHA-256 %s, and the approved plan has %q. Nothing is run", *f.planFile, f.approvedSum, approved)
	}
	perms, _ := taken["permissions"].([]any)
	fmt.Fprintf(stdout, "upds: took over request %s of this run: %d %s permissions on target %s, granted to %s\n",
		rec.ID, len(perms), str(taken["platform"]), *f.target, str(taken["grantee"]))
	if !held {
		// From here on the request is this job's, and whoever called ends it whatever comes.
		if err := f.fetchPlan(ctx, rec, str(taken["plan_sha256"]), stdout); err != nil {
			return rec, err
		}
	}
	if str(taken["status"]) == "pending" {
		// GitHub did not hold this job: the environment has no rule of the approval service.
		fmt.Fprintf(stdout, "upds: the request is not decided yet, so this job waits here. Approve on your phone: %s\n", str(taken["approve_url"]))
	}
	return rec, f.await(ctx, rec, stdout)
}

// newPollToken makes a poll token up: 32 bytes of the system's randomness.
func newPollToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// maxKeptPlan is the largest saved plan the approval service keeps for a request at a gate
// (broker.MaxKeptPlan: a test holds the two together).
const maxKeptPlan = 31 << 20

// maxTrying is how many claims without an answer a record remembers.
const maxTrying = 8

// claimTries is how often a call at the gate is made when the service cannot be reached or
// fails: the first time and two more.
const claimTries = 3

// claimPause is the time between two tries.
var claimPause = 2 * time.Second

// refused reports an answer of the approval service that says no. Asked again it would say the
// same. Anything else, a connection that broke or a failure of the service, may go away.
func refused(err error) bool {
	var answer *httpError
	return errors.As(err, &answer) && answer.status < 500
}

// tryAgain makes a call at the gate, and makes it again when no answer came or the service failed.
func tryAgain(what string, do func() error) error {
	var err error
	for try := 0; try < claimTries; try++ {
		if try > 0 {
			time.Sleep(claimPause)
		}
		if err = do(); err == nil || refused(err) {
			return err
		}
		if try+1 < claimTries {
			fmt.Fprintf(os.Stderr, "upds: %s got no answer, asking again: %v\n", what, err)
		}
	}
	return err
}

// digestOf is the SHA-256 of a poll token, in hexadecimal digits: how the service knows it.
func digestOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// held asks the approval service which request of this run the tokens of a record hold, and
// takes none. It is for a record whose claim got no answer.
func (r requestRecord) held(ctx context.Context, tokenEnv, tokenFile string) (requestRecord, error) {
	aud := r.Audience
	if aud == "" {
		aud = r.Broker
	}
	token, err := ciToken(ctx, aud, tokenEnv, tokenFile)
	if err != nil {
		return requestRecord{}, err
	}
	var hashes []string
	for _, t := range r.Trying {
		hashes = append(hashes, digestOf(t))
	}
	var taken map[string]any
	if err := tryAgain("the question", func() error {
		return call(ctx, http.MethodPost, r.Broker+"/api/v1/gate/claim", token, map[string]any{"target": r.Claimed, "held_hashes": hashes}, &taken)
	}); err != nil {
		return requestRecord{}, err
	}
	for _, t := range r.Trying {
		if digestOf(t) == str(taken["held_hash"]) {
			return requestRecord{Broker: r.Broker, ID: str(taken["id"]), PollToken: t, Claimed: r.Claimed}, nil
		}
	}
	return requestRecord{}, fmt.Errorf("the approval service answered with a token this job does not have")
}

// room makes sure that a file can be written at a path, and leaves nothing there.
func room(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".part-*")
	if err != nil {
		return err
	}
	tmp.Close()
	return os.Remove(tmp.Name())
}

// keepPlan sends the saved plan of a request at a gate to the approval service.
func keepPlan(ctx context.Context, rec requestRecord, planFile string) error {
	plan, err := os.ReadFile(planFile)
	if err != nil {
		return err
	}
	// Not cut short by a stop signal, like the call that made the request.
	_, _, err = rawCall(context.WithoutCancel(ctx), http.MethodPost, rec.Broker+"/api/v1/requests/"+rec.ID+"/plan", rec.PollToken, plan)
	return err
}

// fetchPlan gets the saved plan the approval service keeps for the request this job took over,
// and writes it where --plan-file says, for its owner alone. The plan has to have the digest the
// request was approved with.
func (f *requestFlags) fetchPlan(ctx context.Context, rec requestRecord, approved string, stdout io.Writer) error {
	var plan []byte
	if err := tryAgain("the plan", func() (err error) {
		plan, _, err = rawCall(ctx, http.MethodGet, rec.Broker+"/api/v1/requests/"+rec.ID+"/plan", rec.PollToken, nil)
		return err
	}); err != nil {
		return fmt.Errorf("the saved plan could not be fetched: %w", err)
	}
	sum := sha256.Sum256(plan)
	if got := hex.EncodeToString(sum[:]); approved == "" || got != approved {
		return fmt.Errorf("the plan the approval service sent has the digest %s, and the approved plan %s. Nothing is run", got, approved)
	}
	if err := writeWhole(*f.planFile, plan); err != nil {
		return err
	}
	f.approvedPath, f.approvedSum = *f.planFile, approved
	fmt.Fprintf(stdout, "upds: the approved plan %.12s is in %s\n", approved, *f.planFile)
	return nil
}

// writeWhole writes a file for its owner alone, whole or not at all: beside its place first, and
// moved there when every byte is written. A file that was cut short on its way to the disk is
// never found under the name, where a later step would take it for the plan. It is not written
// over a file that appeared meanwhile.
func writeWhole(path string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".part-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(content)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if _, serr := os.Lstat(path); serr == nil {
			err = fmt.Errorf("%s appeared while the plan was fetched, and is not written over", path)
		} else if !errors.Is(serr, os.ErrNotExist) {
			err = serr
		}
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// await waits until the request is decided, and until its grant is in effect.
func (f *requestFlags) await(ctx context.Context, rec requestRecord, stdout io.Writer) error {
	wait, waitIAM := f.wait, f.waitIAM
	doc, err := poll(ctx, rec, *wait, stdout)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return exitCode{exitDenied, "stopped waiting; " + withdraw(rec, "the request")}
	}
	if err != nil {
		return err
	}
	switch str(doc["status"]) {
	case "granted":
	case "denied":
		return exitCode{exitDenied, "denied by " + str(doc["denied_by"])}
	case "failed":
		return exitCode{1, "approved, but the broker could not grant: " + str(doc["error"])}
	default:
		return exitCode{exitDenied, "request " + str(doc["status"])}
	}
	granted, _ := doc["granted"].([]any)
	fmt.Fprintf(stdout, "upds: granted %d permissions until %s\n", len(granted), str(doc["expires"]))
	if ng, _ := doc["not_granted"].([]any); len(ng) > 0 {
		fmt.Fprintf(stdout, "upds: %d permissions apply above the project and were not granted\n", len(ng))
	}
	if str(doc["platform"]) == "gcp" && *waitIAM > 0 && str(doc["project"]) != "" {
		return waitInEffect(ctx, str(doc["project"]), toStrings(granted), *waitIAM, stdout)
	}
	if str(doc["platform"]) == "aws" {
		// IAM changes reach every region within seconds; give them a moment.
		time.Sleep(10 * time.Second)
	}
	return nil
}

// announce makes the link easy to find in CI.
func announce(link string, n int, target string) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return
	}
	fmt.Printf("::notice title=upds approval needed::%d permissions for %s: %s\n", n, target, link)
	if f := os.Getenv("GITHUB_STEP_SUMMARY"); f != "" {
		if w, err := os.OpenFile(f, os.O_APPEND|os.O_WRONLY, 0); err == nil {
			fmt.Fprintf(w, "### upds: approval needed\n\n%d permissions for target `%s`. [Review and approve](%s)\n", n, target, link)
			w.Close()
		}
	}
}

func poll(ctx context.Context, rec requestRecord, wait time.Duration, stdout io.Writer) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	approvals := 0
	for {
		var doc map[string]any
		err := call(ctx, http.MethodGet, rec.Broker+"/api/v1/requests/"+rec.ID+"?wait=20", rec.PollToken, nil, &doc)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			fmt.Fprintln(os.Stderr, "upds: broker unreachable, retrying:", err)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(5 * time.Second):
			}
			continue
		}
		if list, _ := doc["approvals"].([]any); len(list) > approvals {
			for _, a := range list[approvals:] {
				m, _ := a.(map[string]any)
				fmt.Fprintf(stdout, "upds: approved by %s (%s)\n", str(m["approver"]), str(m["method"]))
			}
			approvals = len(list)
		}
		if s := str(doc["status"]); s != "pending" && s != "granting" {
			return doc, nil
		}
	}
}

func waitInEffect(ctx context.Context, project string, perms []string, timeout time.Duration, stdout io.Writer) error {
	// As the identity terraform is going to run as, which is not always the one at hand.
	client, err := gcpGranteeClient(ctx)
	if err != nil {
		return err
	}
	missing, err := grant.NewGCP(client).Wait(ctx, project, perms, timeout)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return exitCode{1, fmt.Sprintf("after %s this identity still lacks %d permissions (%s): is it the grantee?", timeout, len(missing), strings.Join(missing[:min(3, len(missing))], ", "))}
	}
	fmt.Fprintln(stdout, "upds: the grant is in effect for this identity")
	return nil
}

// withdraw takes a request back, and says what became of that in words that go into the message
// of whoever called: "<what> was withdrawn", or that it could not be, and why. A request that
// could not be withdrawn still stands.
func withdraw(rec requestRecord, what string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var doc map[string]any
	if err := call(ctx, http.MethodPost, rec.Broker+"/api/v1/requests/"+rec.ID+"/done", rec.PollToken, nil, &doc); err != nil {
		return fmt.Sprintf("%s could not be withdrawn (%v)", what, err)
	}
	return what + " was withdrawn"
}

func cmdDone(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("done", flag.ContinueOnError)
	record := fs.String("record", "", "the file upds request wrote (default: .upds-request.json, or with --atlantis the project's own file)")
	atlantis := fs.Bool("atlantis", false, "end the request of this Atlantis project")
	tokenEnv := fs.String("token-env", "", "for a claim that got no answer: the variable that holds the job's OIDC token (default: GitHub Actions)")
	tokenFile := fs.String("token-file", "", "for a claim that got no answer: the file that holds the job's OIDC token")
	if _, err := parseArgs(fs, args); err != nil {
		return exitCode{exitUsage, ""}
	}
	in := recordPath(*record, *atlantis)
	raw, err := os.ReadFile(in)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stdout, "upds: no request to end")
		return nil
	}
	if err != nil {
		return err
	}
	var rec requestRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.empty() {
		return fmt.Errorf("%s is not an upds request record", in)
	}
	if len(rec.Trying) > 0 {
		// A claim got no answer. If the service took it, a request is held by its token, and
		// it is found by that.
		found, err := rec.held(context.Background(), *tokenEnv, *tokenFile)
		switch {
		case refused(err):
			fmt.Fprintf(stdout, "upds: the claim that got no answer holds no request: %v\n", err)
		case err != nil:
			return fmt.Errorf("a claim of this job got no answer, and whether it took a request could not be asked: %w", err)
		default:
			status, err := endRequest(found)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "upds: request %s is %s\n", found.ID, status)
		}
	}
	if rec.ID != "" {
		status, err := endRequest(rec)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "upds: request %s is %s\n", rec.ID, status)
	}
	// The request is over, and its record lets nobody do anything any more.
	forgetRecord(in, rec)
	return nil
}

// writeRequestRecord writes a record over what its file holds, whole or not at all. The record
// lets its holder end the request, and get the plan of one that was taken over. It is kept for
// its owner alone.
func writeRequestRecord(path string, rec requestRecord) error {
	b, _ := json.MarshalIndent(rec, "", "  ")
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".part-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(b, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// ciToken gets an OIDC ID token for the audience from the CI system.
func ciToken(ctx context.Context, audience, env, file string) (string, error) {
	if file != "" {
		// A projected token is replaced from time to time, so it is read when it is needed.
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("the runner's token: %w", err)
		}
		if v := strings.TrimSpace(string(b)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s is empty: project a service account token with audience %s", file, audience)
	}
	if env != "" {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s is empty: configure an ID token with audience %s", env, audience)
	}
	reqURL, reqTok := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqTok == "" {
		return "", errors.New("no CI identity token: in GitHub Actions grant `permissions: id-token: write`; elsewhere pass --token-env or --token-file")
	}
	u, err := url.Parse(reqURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	var out struct {
		Value string `json:"value"`
	}
	if err := call(ctx, http.MethodGet, u.String(), reqTok, nil, &out); err != nil {
		return "", fmt.Errorf("GitHub OIDC token: %w", err)
	}
	return out.Value, nil
}

// call sends JSON with a bearer token and decodes the JSON answer, waiting up to a minute.
func call(ctx context.Context, method, u, bearer string, body, into any) error {
	return callWithin(ctx, time.Minute, method, u, bearer, body, into)
}

// callWithin is call with its own time limit.
func callWithin(ctx context.Context, limit time.Duration, method, u, bearer string, body, into any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	cctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, method, u, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("User-Agent", "upds/"+version)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(raw))
		}
		return &httpError{status: resp.StatusCode, text: fmt.Sprintf("%s: HTTP %d: %s", redactURL(u), resp.StatusCode, e.Error)}
	}
	return json.Unmarshal(raw, into)
}

// httpError is an answer of the service that is no success, with its status.
type httpError struct {
	status int
	text   string
}

func (e *httpError) Error() string { return e.text }

// rawCall sends bytes (or nothing) with a bearer token and returns the answer's bytes, for saved
// plans.
func rawCall(ctx context.Context, method, u, bearer string, body []byte) ([]byte, http.Header, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(cctx, method, u, rd)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("User-Agent", "upds/"+version)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return nil, nil, fmt.Errorf("%s: HTTP %d: %s", redactURL(u), resp.StatusCode, e.Error)
	}
	return raw, resp.Header, nil
}

func redactURL(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func toStrings(list []any) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, str(v))
	}
	return out
}

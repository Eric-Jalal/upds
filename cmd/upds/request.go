package main

import (
	"bytes"
	"context"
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
}

func cmdRequest(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	brokerURL := fs.String("broker", os.Getenv("UPDS_BROKER"), "broker URL (or UPDS_BROKER)")
	target := fs.String("target", os.Getenv("UPDS_TARGET"), "broker target (or UPDS_TARGET)")
	phase := fs.String("phase", "apply", "apply: grant what the plan needs; plan: grant the reads a plan needs, before planning")
	planFile := fs.String("plan-file", "", "the saved plan the apply will use (tf.plan); its SHA-256 is shown to the approver")
	typesFrom := fs.String("types-from", ".", "plan phase: configuration directory to read resource types from")
	types := fs.String("types", "", "plan phase: comma-separated resource types instead of --types-from")
	ttl := fs.String("ttl", "", "grant length (default: the target's)")
	wait := fs.Duration("wait", 30*time.Minute, "how long to wait for approval")
	audience := fs.String("audience", "", "OIDC token audience (default: the broker URL)")
	tokenEnv := fs.String("token-env", "", "read the CI's OIDC token from this variable (GitLab id_tokens); default: GitHub Actions")
	waitIAM := fs.Duration("wait-iam", 5*time.Minute, "Google Cloud: after the grant, wait until it is in effect for this identity (0 to skip)")
	out := fs.String("o", ".upds-request.json", "where to keep the request for upds done")
	pr := fs.Int("pr", 0, "the pull request of the /upds comment flow (a target with require_lock)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if *brokerURL == "" || *target == "" {
		return exitCode{exitUsage, "request: --broker and --target are required"}
	}
	base := strings.TrimSuffix(*brokerURL, "/")
	if u, err := url.Parse(base); err != nil || (u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") {
		return exitCode{exitUsage, "request: --broker must be an https URL"}
	}
	body := map[string]any{"target": *target, "phase": *phase}
	if *pr > 0 {
		body["pr"] = *pr
	}
	if *ttl != "" {
		body["ttl"] = *ttl
	}
	switch *phase {
	case "apply":
		if len(pos) != 1 {
			return exitCode{exitUsage, "request: give the plan JSON (terraform show -json tf.plan > plan.json)"}
		}
		raw, err := os.ReadFile(pos[0])
		if err != nil {
			return err
		}
		reduced, err := redact.Plan(raw)
		if err != nil {
			return err
		}
		hashed := raw
		if *planFile != "" {
			if hashed, err = os.ReadFile(*planFile); err != nil {
				return err
			}
		} else {
			fmt.Fprintln(os.Stderr, "upds: no --plan-file: the approver sees the hash of the plan JSON, not of the saved plan")
		}
		sum := sha256.Sum256(hashed)
		body["plan"] = json.RawMessage(reduced)
		body["plan_sha256"] = hex.EncodeToString(sum[:])
	case "plan":
		var found tftypes.Types
		if *types != "" {
			found.Resources = strings.Split(*types, ",")
		} else if found, err = tftypes.Scan(*typesFrom); err != nil {
			return err
		}
		if len(found.Resources)+len(found.Data) == 0 {
			return fmt.Errorf("no resource or data source types found in %s", *typesFrom)
		}
		body["types"] = found.Resources
		body["data_types"] = found.Data
	default:
		return exitCode{exitUsage, "request: --phase is plan or apply"}
	}

	// The job's earlier request (the plan phase) is chained to this one, proved by its poll token;
	// the broker revokes its grant when this one is granted, denied or ended.
	if raw, err := os.ReadFile(*out); err == nil {
		var prev requestRecord
		if json.Unmarshal(raw, &prev) == nil && prev.Broker == base && prev.ID != "" {
			body["previous"] = map[string]string{"id": prev.ID, "poll_token": prev.PollToken}
		}
	}
	aud := *audience
	if aud == "" {
		aud = base
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	token, err := ciToken(ctx, aud, *tokenEnv)
	if err != nil {
		return err
	}
	var created map[string]any
	if err := call(ctx, http.MethodPost, base+"/api/v1/requests", token, body, &created); err != nil {
		return err
	}
	rec := requestRecord{Broker: base, ID: str(created["id"]), PollToken: str(created["poll_token"])}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		fmt.Fprintf(stdout, "::add-mask::%s\n", rec.PollToken)
	}
	if err := writeRequestRecord(*out, rec); err != nil {
		return err
	}
	link := str(created["approve_url"])
	perms, _ := created["permissions"].([]any)
	fmt.Fprintf(stdout, "upds: asked %s for %d %s permissions (%v risky) on target %s, granted to %s\n",
		base, len(perms), str(created["platform"]), created["risky"], *target, str(created["grantee"]))
	fmt.Fprintf(stdout, "upds: approve on your phone: %s\n", link)
	announce(link, len(perms), *target)

	doc, err := poll(ctx, rec, *wait, stdout)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		withdraw(rec)
		return exitCode{exitDenied, "stopped waiting; the request was withdrawn"}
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
	client, err := gcpClient(ctx)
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

func withdraw(rec requestRecord) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var doc map[string]any
	if err := call(ctx, http.MethodPost, rec.Broker+"/api/v1/requests/"+rec.ID+"/done", rec.PollToken, nil, &doc); err != nil {
		fmt.Fprintln(os.Stderr, "upds: could not withdraw the request:", err)
	}
}

func cmdDone(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("done", flag.ContinueOnError)
	in := fs.String("record", ".upds-request.json", "the file upds request wrote")
	if _, err := parseArgs(fs, args); err != nil {
		return exitCode{exitUsage, ""}
	}
	raw, err := os.ReadFile(*in)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stdout, "upds: no request to end")
		return nil
	}
	if err != nil {
		return err
	}
	var rec requestRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.ID == "" {
		return fmt.Errorf("%s is not an upds request record", *in)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var doc map[string]any
	if err := call(ctx, http.MethodPost, rec.Broker+"/api/v1/requests/"+rec.ID+"/done", rec.PollToken, nil, &doc); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "upds: request %s is %s\n", rec.ID, str(doc["status"]))
	return nil
}

func writeRequestRecord(path string, rec requestRecord) error {
	b, _ := json.MarshalIndent(rec, "", "  ")
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// ciToken gets an OIDC ID token for the audience from the CI system.
func ciToken(ctx context.Context, audience, env string) (string, error) {
	if env != "" {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s is empty: configure an ID token with audience %s", env, audience)
	}
	reqURL, reqTok := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqTok == "" {
		return "", errors.New("no CI identity token: in GitHub Actions grant `permissions: id-token: write`; elsewhere pass --token-env")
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
		return fmt.Errorf("%s: HTTP %d: %s", redactURL(u), resp.StatusCode, e.Error)
	}
	return json.Unmarshal(raw, into)
}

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

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"github.com/Eric-Jalal/upds/internal/redact"
)

const lockUsage = `upds lock: hold a broker target for a pull request (the /upds comment flow)

  upds lock take    --pr N --head SHA                 hold the target for the pull request at that head
  upds lock plan    --pr N --head SHA --plan-file F   keep the plan at the broker (sealed), once, from the run that took the lock
  upds lock fetch   --pr N [-o tf.plan]             get the pull request's plan back, for /upds apply
  upds lock show                                    print the lock as JSON (null when free)
  upds lock release --pr N [--force]                let the target go (--force: whoever holds it)

--broker and --target default to UPDS_BROKER and UPDS_TARGET.
`

func cmdLock(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return exitCode{exitUsage, lockUsage}
	}
	sub := args[0]
	fs := flag.NewFlagSet("lock "+sub, flag.ContinueOnError)
	brokerURL := fs.String("broker", os.Getenv("UPDS_BROKER"), "broker URL (or UPDS_BROKER)")
	target := fs.String("target", os.Getenv("UPDS_TARGET"), "broker target (or UPDS_TARGET)")
	pr := fs.Int("pr", 0, "the pull request's number")
	head := fs.String("head", "", "the pull request's head commit (full SHA)")
	planFile := fs.String("plan-file", "", "the saved plan (tf.plan)")
	planJSON := fs.String("plan-json", "", "the saved plan as JSON (terraform show -json tf.plan): the broker derives the permissions an apply of it may need")
	force := fs.Bool("force", false, "release a lock another pull request holds")
	out := fs.String("o", "tf.plan", "fetch: where to write the plan")
	audience := fs.String("audience", "", "OIDC token audience (default: the broker URL)")
	tokenEnv := fs.String("token-env", "", "read the CI's OIDC token from this variable; default: GitHub Actions")
	if _, err := parseArgs(fs, args[1:]); err != nil {
		return exitCode{exitUsage, ""}
	}
	base := strings.TrimSuffix(*brokerURL, "/")
	if u, err := url.Parse(base); err != nil || base == "" || (u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") {
		return exitCode{exitUsage, "lock: --broker must be an https URL"}
	}
	if *target == "" {
		return exitCode{exitUsage, "lock: --target is required"}
	}
	body := map[string]any{"pr": *pr, "head_sha": *head}
	method, path := http.MethodPost, ""
	switch sub {
	case "take":
	case "plan", "fetch":
		return planTransfer(sub, base, *target, *pr, *head, *planFile, *planJSON, *out, *audience, *tokenEnv, stdout)
	case "show":
		method, body = http.MethodGet, nil
	case "release":
		body = map[string]any{"pr": *pr, "force": *force}
		path = "/release"
	default:
		return exitCode{exitUsage, lockUsage}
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
	var res struct {
		Lock json.RawMessage `json:"lock"`
	}
	var send any
	if body != nil {
		send = body
	}
	if err := call(ctx, method, base+"/api/v1/locks/"+url.PathEscape(*target)+path, token, send, &res); err != nil {
		return err
	}
	switch sub {
	case "show":
		fmt.Fprintf(stdout, "%s\n", res.Lock)
	case "release":
		fmt.Fprintf(stdout, "upds: target %s is free\n", *target)
	default:
		var l struct {
			PR      int    `json:"pr"`
			Expires string `json:"expires"`
		}
		json.Unmarshal(res.Lock, &l)
		fmt.Fprintf(stdout, "upds: target %s is held for pull request #%d until %s\n", *target, l.PR, l.Expires)
	}
	return nil
}

// planTransfer sends the saved plan to the broker (plan) or gets it back (fetch). The broker keeps
// it sealed: a plan holds sensitive values in the clear, so it is not left as a CI artifact.
func planTransfer(sub, base, target string, pr int, head, file, jsonFile, out, audience, tokenEnv string, stdout io.Writer) error {
	if audience == "" {
		audience = base
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	token, err := ciToken(ctx, audience, tokenEnv, "")
	if err != nil {
		return err
	}
	q := url.Values{"pr": {fmt.Sprint(pr)}}
	u := base + "/api/v1/locks/" + url.PathEscape(target) + "/plan?"
	if sub == "fetch" {
		plan, hdr, err := rawCall(ctx, http.MethodGet, u+q.Encode(), token, nil)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(plan)
		if got := hex.EncodeToString(sum[:]); got != hdr.Get("X-Plan-SHA256") {
			return fmt.Errorf("lock fetch: the plan's digest %s is not the one the broker recorded", got)
		}
		if err := os.WriteFile(out, plan, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "upds: the plan %.12s of pull request #%d is in %s\n", hdr.Get("X-Plan-SHA256"), pr, out)
		return nil
	}
	plan, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("lock plan: --plan-file: %w", err)
	}
	rawJSON, err := os.ReadFile(jsonFile)
	if err != nil {
		return fmt.Errorf("lock plan: --plan-json: %w", err)
	}
	reduced, err := redact.Plan(rawJSON) // sensitive values never leave the runner in it
	if err != nil {
		return err
	}
	q.Set("head_sha", head)
	var res struct {
		Lock struct {
			PlanSHA256          string `json:"plan_sha256"`
			PlanPermissionCount int    `json:"plan_permission_count"`
		} `json:"lock"`
	}
	body := map[string]any{"plan": plan, "plan_json": json.RawMessage(reduced)}
	if err := callWithin(ctx, 3*time.Minute, http.MethodPost, u+q.Encode(), token, body, &res); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "upds: the broker keeps the plan %s of pull request #%d (sealed), needing %d permissions; /upds apply applies exactly it\n",
		res.Lock.PlanSHA256, pr, res.Lock.PlanPermissionCount)
	return nil
}

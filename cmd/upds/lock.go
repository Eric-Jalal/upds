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
)

const lockUsage = `upds lock: hold a broker target for a pull request (the /upds comment flow)

  upds lock take    --pr N --head SHA                 hold the target for the pull request at that head
  upds lock plan    --pr N --head SHA --plan-file F   record the plan /upds plan made (and the run, GITHUB_RUN_ID)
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
	runID := fs.String("run-id", os.Getenv("GITHUB_RUN_ID"), "the run that made the plan (where the apply downloads it from)")
	force := fs.Bool("force", false, "release a lock another pull request holds")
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
	case "plan":
		raw, err := os.ReadFile(*planFile)
		if err != nil {
			return fmt.Errorf("lock plan: --plan-file: %w", err)
		}
		sum := sha256.Sum256(raw)
		body["plan_sha256"], body["run_id"] = hex.EncodeToString(sum[:]), *runID
		path = "/plan"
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
	token, err := ciToken(ctx, aud, *tokenEnv)
	if err != nil {
		return err
	}
	var out struct {
		Lock json.RawMessage `json:"lock"`
	}
	var send any
	if body != nil {
		send = body
	}
	if err := call(ctx, method, base+"/api/v1/locks/"+url.PathEscape(*target)+path, token, send, &out); err != nil {
		return err
	}
	switch sub {
	case "show":
		fmt.Fprintf(stdout, "%s\n", out.Lock)
	case "release":
		fmt.Fprintf(stdout, "upds: target %s is free\n", *target)
	default:
		var l struct {
			PR         int    `json:"pr"`
			PlanSHA256 string `json:"plan_sha256"`
			Expires    string `json:"expires"`
		}
		json.Unmarshal(out.Lock, &l)
		if sub == "plan" {
			fmt.Fprintf(stdout, "upds: target %s holds the plan %.12s of pull request #%d\n", *target, l.PlanSHA256, l.PR)
		} else {
			fmt.Fprintf(stdout, "upds: target %s is held for pull request #%d until %s\n", *target, l.PR, l.Expires)
		}
	}
	return nil
}

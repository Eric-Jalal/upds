package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/term"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// grantFlags are shared by grant, wait and exec.
type grantFlags struct {
	common
	extra    listFlag
	denyRisk bool
}

func (g *grantFlags) register(fs *flag.FlagSet) {
	g.common.register(fs)
	fs.Var(&g.extra, "extra", "an extra permission or action to include, e.g. for the state backend (repeatable)")
	fs.BoolVar(&g.denyRisk, "deny-risky", false, "refuse when the change needs a permission that can widen access or act as another identity")
}

// permissions derives the plan's apply permissions for one platform, plus the extras.
func (g *grantFlags) permissions(planPath, platform string) ([]string, error) {
	rep, err := g.derive(planPath)
	if err != nil {
		return nil, err
	}
	if len(rep.Missing) > 0 || len(rep.Gaps) > 0 {
		fmt.Fprintf(os.Stderr, "upds: warning: %d resource(s) without a declaration and %d with an incomplete one: the grant may be too small\n", len(rep.Missing), len(rep.Gaps))
	}
	set := rep.Permissions(false)[platform]
	set = append(set, g.extra...)
	set = dedupe(set)
	if g.denyRisk {
		var risky []string
		for _, p := range set {
			if risk.Classify(platform, p) != "" {
				risky = append(risky, p)
			}
		}
		if len(risky) > 0 {
			return nil, exitCode{exitRisky, "refusing (--deny-risky): " + strings.Join(risky, ", ")}
		}
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("the plan needs no %s permissions", platform)
	}
	return set, nil
}

func cmdGrant(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	var g grantFlags
	g.register(fs)
	project := fs.String("gcp-project", "", "Google Cloud project that receives the grant")
	member := fs.String("gcp-member", "", "the apply identity, e.g. serviceAccount:apply@p.iam.gserviceaccount.com")
	roleID := fs.String("gcp-role-id", "", "custom role that holds the granted permissions (default: upds_<apply identity>)")
	awsRole := fs.String("aws-role", "", "AWS role (name) that receives the grant")
	policyName := fs.String("aws-policy-name", "upds-grant", "inline policy the grant is written to")
	ttl := fs.Duration("ttl", time.Hour, "how long the grant lasts; it expires on its own")
	reason := fs.String("reason", "", "why, e.g. the pull request; stored with the grant")
	out := fs.String("o", "upds-grant.json", "where to write the grant record (revoke reads it)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) != 1 {
		return exitCode{exitUsage, "grant: give the plan JSON of the approved change"}
	}
	if (*project == "") == (*awsRole == "") {
		return exitCode{exitUsage, "grant: give either --gcp-project and --gcp-member, or --aws-role"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var rec *grant.Record
	if *project != "" {
		perms, err := g.permissions(pos[0], "gcp")
		if err != nil {
			return err
		}
		if *roleID == "" {
			*roleID = grant.DefaultRoleID(*member)
		}
		if _, other := grant.SplitProjectLevel(perms); len(other) > 0 {
			fmt.Fprintf(os.Stderr, "upds: warning: not granted (a project role cannot hold them, the apply identity needs them at organization, folder or billing level): %s\n", strings.Join(other, ", "))
		}
		req := grant.GCPRequest{Project: *project, Member: *member, RoleID: *roleID, Permissions: perms, TTL: *ttl, Reason: *reason}
		if err := req.Validate(); err != nil {
			return exitCode{exitUsage, err.Error()}
		}
		client, err := gcpClient(ctx)
		if err != nil {
			return err
		}
		if rec, err = grant.NewGCP(client).Grant(ctx, req); err != nil {
			return err
		}
	} else {
		actions, err := g.permissions(pos[0], "aws")
		if err != nil {
			return err
		}
		req := grant.AWSRequest{Role: *awsRole, PolicyName: *policyName, Actions: actions, TTL: *ttl, Reason: *reason}
		if err := req.Validate(); err != nil {
			return exitCode{exitUsage, err.Error()}
		}
		a, err := awsClients(ctx)
		if err != nil {
			return err
		}
		if rec, err = a.Grant(ctx, req); err != nil {
			return err
		}
	}
	if err := writeRecord(*out, rec); err != nil {
		return fmt.Errorf("grant %s is active but its record could not be written (%v); it expires at %s", rec.ID, err, rec.Expires.Format(time.RFC3339))
	}
	fmt.Fprintf(stdout, "granted %d permissions until %s (grant %s, record %s)\n", len(rec.Permissions), rec.Expires.Format(time.RFC3339), rec.ID, *out)
	return nil
}

func cmdRevoke(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	record := fs.String("record", "upds-grant.json", "grant record written by upds grant")
	if _, err := parseArgs(fs, args); err != nil {
		return exitCode{exitUsage, ""}
	}
	b, err := os.ReadFile(*record)
	if err != nil {
		return err
	}
	var rec grant.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		return fmt.Errorf("%s is not a grant record: %w", *record, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	switch rec.Platform {
	case "gcp":
		client, err := gcpClient(ctx)
		if err != nil {
			return err
		}
		n, err := grant.NewGCP(client).Revoke(ctx, &rec)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "revoked grant %s (%d binding(s) removed)\n", rec.ID, n)
	case "aws":
		a, err := awsClients(ctx)
		if err != nil {
			return err
		}
		if err := a.Revoke(ctx, &rec); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "revoked grant %s (inline policy %s removed from %s)\n", rec.ID, rec.PolicyName, rec.Role)
	default:
		return fmt.Errorf("grant record platform %q unknown", rec.Platform)
	}
	return nil
}

func cmdWait(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("wait", flag.ContinueOnError)
	var g grantFlags
	g.register(fs)
	project := fs.String("gcp-project", "", "Google Cloud project the grant was made in")
	timeout := fs.Duration("timeout", 5*time.Minute, "give up after this long")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) != 1 || *project == "" {
		return exitCode{exitUsage, "wait: give the plan JSON and --gcp-project; run it as the apply identity"}
	}
	perms, err := g.permissions(pos[0], "gcp")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout+time.Minute)
	defer cancel()
	client, err := gcpClient(ctx)
	if err != nil {
		return err
	}
	missing, err := grant.NewGCP(client).Wait(ctx, *project, perms, *timeout)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return exitCode{1, fmt.Sprintf("after %s the identity still lacks: %s", *timeout, strings.Join(missing, ", "))}
	}
	fmt.Fprintf(stdout, "all %d permissions are in effect\n", len(perms))
	return nil
}

func cmdExec(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	var g grantFlags
	g.register(fs)
	roleARN := fs.String("aws-role-arn", "", "assume this role with the plan's session policy (default: scope down the current session)")
	ttl := fs.Duration("ttl", 30*time.Minute, "lifetime of the scoped credentials (15m to 12h)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) < 2 {
		return exitCode{exitUsage, "exec: upds exec <plan.json> -- terraform apply tf.plan"}
	}
	actions, err := g.permissions(pos[0], "aws")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	a, err := awsClients(ctx)
	if err != nil {
		cancel()
		return err
	}
	creds, widened, err := a.Scoped(ctx, actions, *ttl, *roleARN)
	cancel()
	if err != nil {
		return err
	}
	if len(widened) > 0 {
		fmt.Fprintf(os.Stderr, "upds: the session policy was too long for AWS's limit; %d read-only actions of services that return no data were widened to service wildcards\n", len(widened))
	}
	cmd := exec.Command(pos[1], pos[2:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, os.Stderr
	cmd.Env = grant.ScopedEnv(os.Environ(), creds)
	// Terraform stops cleanly on one interrupt and quits at once, lock held, on a second. At a
	// terminal Ctrl-C already reaches the child (same process group), so upds must not repeat it.
	// Without a terminal (CI) the child gets its own process group and upds forwards each signal
	// once.
	interactive := isTerminal(os.Stdin)
	if !interactive {
		ownProcessGroup(cmd)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		for s := range signals {
			if interactive && s == os.Interrupt {
				continue
			}
			_ = cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	signal.Stop(signals)
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitCode{exitErr.ExitCode(), ""}
	}
	return err
}

// gcpClient uses GOOGLE_OAUTH_ACCESS_TOKEN when set (as Terraform does), else Application
// Default Credentials, which CI gets from workload identity federation.
func gcpClient(ctx context.Context) (*http.Client, error) {
	if tok := os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN"); tok != "" {
		return oauth2.NewClient(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: tok})), nil
	}
	client, err := google.DefaultClient(ctx, "https://www.googleapis.com/auth/cloud-platform")
	if err != nil {
		return nil, fmt.Errorf("Google Cloud credentials: %w", err)
	}
	return client, nil
}

func awsClients(ctx context.Context) (*grant.AWS, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("AWS credentials: %w", err)
	}
	return &grant.AWS{IAM: iam.NewFromConfig(cfg), STS: sts.NewFromConfig(cfg), Now: time.Now}, nil
}

// isTerminal reports whether f is a terminal (a character device such as /dev/null is not).
func isTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

func writeRecord(path string, rec *grant.Record) error {
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

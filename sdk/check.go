package sdk

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/Eric-Jalal/upds/internal/grant"
)

// Checker answers which of some permissions the identity running the plan lacks.
type Checker interface {
	Missing(ctx context.Context, permissions []string) ([]string, error)
}

// GCPChecker tests permissions on a project with testIamPermissions, which needs no permission
// itself. client carries the provider's own credentials.
func GCPChecker(client *http.Client, project string) Checker {
	return gcpChecker{g: grant.NewGCP(client), project: project}
}

type gcpChecker struct {
	g       *grant.GCP
	project string
}

func (c gcpChecker) Missing(ctx context.Context, perms []string) ([]string, error) {
	return c.g.Missing(ctx, c.project, perms)
}

// AWSChecker simulates the actions for a principal (a role or user ARN; for an assumed role,
// the role's ARN) with iam:SimulatePrincipalPolicy, which the planning identity must be allowed.
func AWSChecker(client *iam.Client, principalARN string) Checker {
	return awsChecker{c: client, arn: principalARN}
}

type awsChecker struct {
	c   *iam.Client
	arn string
}

func (a awsChecker) Missing(ctx context.Context, actions []string) ([]string, error) {
	var missing []string
	for start := 0; start < len(actions); start += 100 {
		end := min(start+100, len(actions))
		out, err := a.c.SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{
			PolicySourceArn: aws.String(a.arn), ActionNames: actions[start:end], ResourceArns: []string{"*"},
		})
		if err != nil {
			return nil, err
		}
		for _, r := range out.EvaluationResults {
			if string(r.EvalDecision) != "allowed" {
				missing = append(missing, aws.ToString(r.EvalActionName))
			}
		}
	}
	sort.Strings(missing)
	return missing, nil
}

// Cached remembers answers for the life of the provider process, so a plan with many resources
// asks about each permission once.
func Cached(c Checker) Checker { return &cached{inner: c, known: map[string]bool{}} }

type cached struct {
	inner Checker
	mu    sync.Mutex
	known map[string]bool // permission -> held
}

func (c *cached) Missing(ctx context.Context, perms []string) ([]string, error) {
	c.mu.Lock()
	var ask []string
	for _, p := range perms {
		if _, ok := c.known[p]; !ok {
			ask = append(ask, p)
		}
	}
	c.mu.Unlock()
	if len(ask) > 0 {
		missing, err := c.inner.Missing(ctx, ask)
		if err != nil {
			return nil, err
		}
		lacking := map[string]bool{}
		for _, p := range missing {
			lacking[p] = true
		}
		c.mu.Lock()
		for _, p := range ask {
			c.known[p] = !lacking[p]
		}
		c.mu.Unlock()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, p := range perms {
		if !c.known[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

// Mode is what a provider does with the result during plan, set by the person running it in
// UPDS_CHECK.
type Mode string

// Modes.
const (
	ModeOff     Mode = "off"     // say nothing
	ModeReport  Mode = "report"  // list what the apply needs, without checking the identity
	ModeWarn    Mode = "warn"    // list it and warn about what the identity lacks (default)
	ModeEnforce Mode = "enforce" // fail the plan when the identity lacks something
)

// ModeFromEnv reads UPDS_CHECK; unknown values mean warn.
func ModeFromEnv() Mode {
	switch m := Mode(strings.ToLower(os.Getenv("UPDS_CHECK"))); m {
	case ModeOff, ModeReport, ModeWarn, ModeEnforce:
		return m
	}
	return ModeWarn
}

// Result is the outcome for one planned change.
type Result struct {
	Address string
	Needs   []Need
	// Missing is nil when nothing was checked; CheckErr says why a check failed.
	Missing  []string
	Checked  bool
	CheckErr error
}

// Check evaluates the declaration and, unless mode is report or off, asks the checker.
func Check(ctx context.Context, d *Declarations, checker Checker, mode Mode, resourceType, address string, ch Change) (*Result, error) {
	if mode == ModeOff {
		return nil, nil
	}
	needs, err := d.Needs(resourceType, address, ch)
	if err != nil {
		return nil, err
	}
	r := &Result{Address: address, Needs: needs}
	if mode == ModeReport || checker == nil || len(needs) == 0 {
		return r, nil
	}
	r.Missing, r.CheckErr = checker.Missing(ctx, Permissions(needs))
	r.Checked = r.CheckErr == nil
	return r, nil
}

// Fails reports whether the apply will fail for lack of permissions, as far as the check knows.
func (r *Result) Fails() bool { return r != nil && r.Checked && len(r.Missing) > 0 }

// Summary is a one-line diagnostic summary.
func (r *Result) Summary() string {
	n := len(Permissions(r.Needs))
	switch {
	case r.Fails():
		return fmt.Sprintf("UPDS: applying %s needs %d permissions; this identity lacks %d", r.Address, n, len(r.Missing))
	case r.Checked:
		return fmt.Sprintf("UPDS: applying %s needs %d permissions; this identity holds them all", r.Address, n)
	}
	return fmt.Sprintf("UPDS: applying %s needs %d permissions", r.Address, n)
}

// Detail lists every permission with its reason, missing ones first.
func (r *Result) Detail() string {
	missing := map[string]bool{}
	for _, p := range r.Missing {
		missing[p] = true
	}
	reasons := map[string][]string{}
	risk := map[string]string{}
	undecided := map[string]bool{}
	for _, n := range r.Needs {
		why := n.Action + " " + n.Call
		if n.Purpose != "" {
			why += ": " + n.Purpose
		}
		reasons[n.Permission] = append(reasons[n.Permission], why)
		if n.Risk != "" {
			risk[n.Permission] = n.Risk
		}
		if n.Undecided {
			undecided[n.Permission] = true
		}
	}
	perms := Permissions(r.Needs)
	sort.SliceStable(perms, func(i, j int) bool {
		if missing[perms[i]] != missing[perms[j]] {
			return missing[perms[i]]
		}
		return (risk[perms[i]] != "") && (risk[perms[j]] == "")
	})
	var b strings.Builder
	for _, p := range perms {
		mark := "  "
		if missing[p] {
			mark = "✗ "
		} else if r.Checked {
			mark = "✓ "
		}
		b.WriteString(mark + p)
		var tags []string
		if risk[p] != "" {
			tags = append(tags, risk[p])
		}
		if undecided[p] {
			tags = append(tags, "only if needed at apply")
		}
		if len(tags) > 0 {
			b.WriteString(" [" + strings.Join(tags, ", ") + "]")
		}
		b.WriteString("\n      " + strings.Join(reasons[p], "\n      ") + "\n")
	}
	if r.CheckErr != nil {
		b.WriteString("\nThe identity could not be checked: " + r.CheckErr.Error() + "\n")
	}
	if r.Fails() {
		b.WriteString("\nThe apply will fail unless these are granted first (upds request asks an approver for exactly this set).\n")
	}
	return b.String()
}

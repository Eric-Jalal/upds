package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/policy"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/report"
)

// The site shows the tool's own output. This file runs the tool's packages on the example plans
// of the repository, and runs the grant code against a stand-in that writes down every request,
// so the API calls a page lists are the calls the code makes.

// call is one request the grant code sent.
type call struct {
	Step   string // grant or end
	Method string
	URL    string // with the public host, as the request would reach the platform
	Body   string // pretty JSON, long lists cut
	Note   string // what the call is for
}

type example struct {
	GCP      *report.Doc
	AWS      *report.Doc
	GCPCalls []call
	AWSCalls []call
	// AWSPolicySize is the size of the exact policy for the AWS example, as AWS counts it.
	AWSPolicySize int
}

// The instant the examples are granted at, fixed so that the site builds the same every time.
var exampleNow = time.Date(2027, 1, 12, 10, 5, 0, 0, time.UTC)

// fixedID stands in for a grant's random id in what the pages print.
const fixedID = "7f3c2a9e"

// steady replaces a grant's id, and the random part of it that AWS statement ids carry, so that
// the site is the same on every build.
func steady(body, id string) string {
	body = strings.ReplaceAll(body, id, fixedID)
	if _, random, found := strings.Cut(id, "-"); found {
		body = strings.ReplaceAll(body, random, fixedID)
	}
	return body
}

func loadExample(repo string, ttl time.Duration) (*example, error) {
	ex := &example{}
	var err error
	if ex.GCP, err = deriveExample(repo + "/examples/gcp-app/plan-create.json"); err != nil {
		return nil, err
	}
	if ex.AWS, err = deriveExample(repo + "/examples/aws-localstack/plan-create.json"); err != nil {
		return nil, err
	}
	if ex.GCPCalls, err = recordGCP(ex.GCP.Permissions["gcp"], ttl); err != nil {
		return nil, fmt.Errorf("recording the Google Cloud grant: %w", err)
	}
	if ex.AWSCalls, err = recordAWS(ex.AWS.Permissions["aws"], ttl); err != nil {
		return nil, fmt.Errorf("recording the AWS grant: %w", err)
	}
	exact, _, err := policy.NewAWSPolicy(ex.AWS.Permissions["aws"], policy.AWSOptions{})
	if err != nil {
		return nil, err
	}
	ex.AWSPolicySize = exact.Size()
	return ex, nil
}

func deriveExample(file string) (*report.Doc, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p, err := plan.Parse(f, "terraform", true)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		return nil, err
	}
	return report.Build(derive.Derive(p, reg), report.Meta{Catalog: registry.CatalogInfo()}, nil), nil
}

// recordGCP grants and ends the example on a stand-in for Google Cloud's IAM and Resource
// Manager APIs.
func recordGCP(perms []string, ttl time.Duration) ([]call, error) {
	var (
		calls  []call
		step   = "grant"
		policy = map[string]any{"etag": "BwYh2k0example", "version": float64(3)}
		role   map[string]any
	)
	hosts := strings.NewReplacer("/iam/", "https://iam.googleapis.com/", "/crm/", "https://cloudresourcemanager.googleapis.com/")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c := call{Step: step, Method: r.Method, URL: hosts.Replace(r.URL.Path), Body: pretty(body)}
		reply := any(map[string]any{})
		switch {
		case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
			c.Note = "Read the project's allow policy"
			reply = policy
		case strings.HasSuffix(r.URL.Path, ":setIamPolicy"):
			var in struct {
				Policy map[string]any `json:"policy"`
			}
			_ = json.Unmarshal(body, &in)
			policy = in.Policy
			if step == "grant" {
				c.Note = "Bind the role to the deploy identity, with the expiry as a condition"
			} else {
				c.Note = "Write the policy back without the binding"
			}
			reply = policy
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/roles/"):
			c.Note = "Does the grant's role exist?"
			if role == nil {
				w.WriteHeader(http.StatusNotFound)
				reply = map[string]any{"error": map[string]any{"code": 404, "message": "not found"}}
			} else {
				reply = role
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/roles"):
			c.Note = "Create the role with exactly the approved permissions"
			role = map[string]any{"etag": "BwYh2k1example"}
		case r.Method == http.MethodPatch:
			c.Note = "Replace the role's permissions with exactly the approved ones"
		default:
			c.Note = "unexpected"
		}
		calls = append(calls, c)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}))
	defer srv.Close()

	g := &grant.GCP{Client: srv.Client(), IAMBase: srv.URL + "/iam/v1/", CRMBase: srv.URL + "/crm/v1/", Now: func() time.Time { return exampleNow }}
	rec, err := g.Grant(context.Background(), grant.GCPRequest{
		Project: "example-project", Member: "serviceAccount:terraform-apply@example-project.iam.gserviceaccount.com",
		RoleID: "upds_prod", Permissions: perms, TTL: ttl, Reason: "run 4711 of acme/infra",
	})
	if err != nil {
		return nil, err
	}
	step = "end"
	if _, err := g.Revoke(context.Background(), rec); err != nil {
		return nil, err
	}
	for i := range calls {
		if calls[i].Note == "unexpected" {
			return nil, fmt.Errorf("the grant code sent a request this recorder does not know: %s %s", calls[i].Method, calls[i].URL)
		}
		calls[i].Body = steady(calls[i].Body, rec.ID)
	}
	return calls, nil
}

// recordingIAM stands in for AWS IAM and writes down what the grant code asks of it.
type recordingIAM struct {
	calls  []call
	step   string
	policy *string
}

func (r *recordingIAM) add(action, note string, in any) {
	b, _ := json.Marshal(in)
	r.calls = append(r.calls, call{Step: r.step, Method: "iam", URL: action, Body: pretty(b), Note: note})
}

func (r *recordingIAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	r.add("iam:GetRolePolicy", "Is a grant already in place on the role?", map[string]any{"RoleName": in.RoleName, "PolicyName": in.PolicyName})
	if r.policy == nil {
		return nil, &iamtypes.NoSuchEntityException{}
	}
	return &iam.GetRolePolicyOutput{RoleName: in.RoleName, PolicyName: in.PolicyName, PolicyDocument: r.policy}, nil
}

func (r *recordingIAM) PutRolePolicy(_ context.Context, in *iam.PutRolePolicyInput, _ ...func(*iam.Options)) (*iam.PutRolePolicyOutput, error) {
	var doc any
	_ = json.Unmarshal([]byte(*in.PolicyDocument), &doc)
	r.add("iam:PutRolePolicy", "Attach the approved actions, every statement ending at the expiry", map[string]any{"RoleName": in.RoleName, "PolicyName": in.PolicyName, "PolicyDocument": doc})
	r.policy = in.PolicyDocument
	return &iam.PutRolePolicyOutput{}, nil
}

func (r *recordingIAM) DeleteRolePolicy(_ context.Context, in *iam.DeleteRolePolicyInput, _ ...func(*iam.Options)) (*iam.DeleteRolePolicyOutput, error) {
	r.add("iam:DeleteRolePolicy", "Remove the grant", map[string]any{"RoleName": in.RoleName, "PolicyName": in.PolicyName})
	r.policy = nil
	return &iam.DeleteRolePolicyOutput{}, nil
}

func recordAWS(actions []string, ttl time.Duration) ([]call, error) {
	rec := &recordingIAM{step: "grant"}
	a := &grant.AWS{IAM: rec, Now: func() time.Time { return exampleNow }}
	g, err := a.Grant(context.Background(), grant.AWSRequest{Role: "terraform-apply", PolicyName: "upds-prod", Actions: actions, TTL: ttl, Reason: "run 4711 of acme/infra"})
	if err != nil {
		return nil, err
	}
	rec.step = "end"
	if err := a.Revoke(context.Background(), g); err != nil {
		return nil, err
	}
	for i := range rec.calls {
		rec.calls[i].Body = steady(rec.calls[i].Body, g.ID)
	}
	return rec.calls, nil
}

// pretty indents JSON and cuts long lists of strings, saying how many it left out.
func pretty(b []byte) string {
	if len(bytes.TrimSpace(b)) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return string(b)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false) // the page escapes it once, when it is printed
	enc.SetIndent("", "  ")
	_ = enc.Encode(cut(v))
	return strings.TrimRight(out.String(), "\n")
}

func cut(v any) any {
	const keep = 4
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			t[k] = cut(e)
		}
		return t
	case []any:
		allStrings := len(t) > 0
		for _, e := range t {
			if _, ok := e.(string); !ok {
				allStrings = false
			}
		}
		if allStrings && len(t) > keep+1 {
			short := append([]any{}, t[:keep]...)
			return append(short, fmt.Sprintf("… and %d more", len(t)-keep))
		}
		for i, e := range t {
			t[i] = cut(e)
		}
		return t
	}
	return v
}

// byService groups a permission list by the service that owns each permission.
type serviceGroup struct {
	Service string
	Perms   []string
}

func byService(perms []string, sep string) []serviceGroup {
	m := map[string][]string{}
	for _, p := range perms {
		svc, _, _ := strings.Cut(p, sep)
		m[svc] = append(m[svc], p)
	}
	var out []serviceGroup
	for _, k := range sortedKeys(m) {
		sort.Strings(m[k])
		out = append(out, serviceGroup{k, m[k]})
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Perms) > len(out[j].Perms) })
	return out
}

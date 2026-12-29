package observe

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParseAWSProviderLog(t *testing.T) {
	f, err := os.Open("../../examples/aws-localstack/logs/create-apply.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	obs, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) < 40 {
		t.Fatalf("want the apply's requests, got %d", len(obs))
	}
	seen := map[string]bool{}
	for _, o := range obs {
		if o.Platform != "aws" || o.Type == "" || o.Phase == "" {
			t.Errorf("incomplete observation %+v", o)
		}
		seen[o.Call] = true
	}
	for _, want := range []string{"s3:CreateBucket", "dynamodb:CreateTable", "iam:CreateRole", "lambda:CreateFunction"} {
		if !seen[want] {
			t.Errorf("missing %s", want)
		}
	}
	if seen["sts:GetCallerIdentity"] {
		t.Error("provider configuration calls must be left out")
	}
}

func TestParseGoogleProviderLog(t *testing.T) {
	f, err := os.Open("testdata/gcp-debug.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	obs, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 {
		t.Fatalf("want 1 request, got %d: %+v", len(obs), obs)
	}
	o := obs[0]
	if o.Platform != "gcp" || o.Verb != "GET" || o.Path != "/v1/projects/example-project/topics/events" || o.Host != "127.0.0.1:18089" {
		t.Fatalf("unexpected observation %+v", o)
	}
	r, err := NewResolver()
	if err != nil {
		t.Fatal(err)
	}
	r.Resolve(obs)
	if obs[0].Call != "pubsub.projects.topics.get" {
		t.Errorf("resolved to %q (%v), want pubsub.projects.topics.get", obs[0].Call, obs[0].Methods)
	}
}

func TestBodiesAreNeverKept(t *testing.T) {
	log := `2026-10-09T18:01:18.315+0300 [DEBUG] provider.terraform-provider-aws_v5.100.0_x5: HTTP Request Sent: http.request.body="{\"SecretString\":\"hunter2\"}" rpc.service=SecretsManager rpc.method=PutSecretValue tf_rpc=ApplyResourceChange tf_resource_type=aws_secretsmanager_secret_version`
	obs, err := Parse(strings.NewReader(log))
	if err != nil || len(obs) != 1 {
		t.Fatalf("parse: %v %v", obs, err)
	}
	if strings.Contains(strings.ToLower(obs[0].Call+obs[0].Path+obs[0].Type), "hunter2") {
		t.Fatal("request body leaked into an observation")
	}
	if obs[0].Call != "secretsmanager:PutSecretValue" {
		t.Errorf("call %q", obs[0].Call)
	}
}

func TestAPIHost(t *testing.T) {
	cases := map[string]string{
		"pubsub.googleapis.com":                          "pubsub.googleapis.com",
		"europe-north1-run.googleapis.com":               "run.googleapis.com",
		"secretmanager.europe-north1.rep.googleapis.com": "secretmanager.googleapis.com",
		"127.0.0.1:8085":                                 "",
	}
	for in, want := range cases {
		if got := apiHost(in); got != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
}

// The awscc provider talks to Cloud Control, which signs as cloudcontrolapi and is authorised
// under the cloudformation prefix. An observed call has to carry the name a declaration uses.
// The lines are written after the shape of the AWS provider's log: no real awscc log was at hand.
func TestParseCloudControlCalls(t *testing.T) {
	signed := `2026-12-29T10:00:00.000+0200 [DEBUG] provider.terraform-provider-awscc_v1.112.0_x5: HTTP Request Sent: rpc.service="CloudControl" rpc.method=CreateResource tf_rpc=ApplyResourceChange tf_resource_type=awscc_s3_bucket http.request.header.authorization="AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261229/eu-north-1/cloudcontrolapi/aws4_request, SignedHeaders=host, Signature=abc"`
	bare := `2026-12-29T10:00:01.000+0200 [DEBUG] provider.terraform-provider-awscc_v1.112.0_x5: HTTP Request Sent: rpc.service="CloudControl" rpc.method=GetResourceRequestStatus tf_rpc=ApplyResourceChange tf_resource_type=awscc_s3_bucket`
	obs, err := Parse(strings.NewReader(signed + "\n" + bare + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	for _, o := range obs {
		calls = append(calls, o.Call)
	}
	if want := []string{"cloudformation:CreateResource", "cloudformation:GetResourceRequestStatus"}; !reflect.DeepEqual(calls, want) {
		t.Errorf("observed %v, want %v", calls, want)
	}
}

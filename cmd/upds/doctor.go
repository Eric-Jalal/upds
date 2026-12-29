package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/Eric-Jalal/upds/internal/doctor"
)

const doctorUsage = `doctor: read a real setup and say which rule of zero standing rights it breaks

  upds doctor aws --role terraform-apply [--grantor upds-broker] [--policy-name upds-prod]
  upds doctor gcp --project P --member serviceAccount:apply@P.iam.gserviceaccount.com [--grantor serviceAccount:broker@P.iam.gserviceaccount.com]

It only reads. Run it as someone who may read IAM, not as the pipeline:
  AWS:          ` + "%s" + `
  Google Cloud: ` + "%s" + `
The exit status is 5 when a rule is broken, and 1 when the setup could not be read.`

// cmdDoctor checks a deploy identity, its ceiling and its grantor on the platform itself.
func cmdDoctor(args []string, stdout io.Writer) error {
	usage := fmt.Sprintf(doctorUsage, strings.Join(doctor.AWSReads, ", "), strings.Join(doctor.GCPReads, ", "))
	if len(args) == 0 {
		return exitCode{exitUsage, usage}
	}
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	timeout := fs.Duration("timeout", time.Minute, "give up after this long")
	// AWS
	role := fs.String("role", "", "AWS: name of the deploy role")
	policyName := fs.String("policy-name", "", "AWS: the inline policy that carries a grant (default upds-<role>)")
	// Google Cloud
	project := fs.String("project", "", "Google Cloud: the project grants are made in")
	member := fs.String("member", "", "Google Cloud: the deploy identity, as the broker's target names it")
	rolePrefix := fs.String("role-prefix", "upds_", "Google Cloud: how the grant roles of the project are named")
	// both
	grantor := fs.String("grantor", "", "the identity that writes grants: a role name on AWS, a member on Google Cloud")
	pos, err := parseArgs(fs, args[1:])
	if err != nil || len(pos) != 0 {
		return exitCode{exitUsage, usage}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	var report *doctor.Report
	switch args[0] {
	case "aws":
		if *role == "" {
			return exitCode{exitUsage, "doctor aws: name the deploy role with --role"}
		}
		cfg, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			return fmt.Errorf("AWS credentials: %w", err)
		}
		report, err = doctor.AWS(ctx, iam.NewFromConfig(cfg), doctor.AWSSetup{Role: *role, PolicyName: *policyName, Grantor: *grantor})
		if err != nil {
			return err
		}
	case "gcp":
		if *project == "" || *member == "" {
			return exitCode{exitUsage, "doctor gcp: name the project and the deploy identity with --project and --member"}
		}
		client, err := gcpClient(ctx)
		if err != nil {
			return err
		}
		report, err = doctor.GCP(ctx, doctor.NewGCPReader(client), doctor.GCPSetup{Project: *project, Member: *member, Grantor: *grantor, RolePrefix: *rolePrefix})
		if err != nil {
			return err
		}
	default:
		return exitCode{exitUsage, usage}
	}
	return printDoctor(stdout, report, *asJSON)
}

// printDoctor writes the report and turns a broken rule into an exit status of its own, so that
// a scheduled check can tell a broken setup from a doctor that could not read it.
func printDoctor(stdout io.Writer, report *doctor.Report, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		report.Write(stdout)
	}
	if !report.Healthy() {
		return exitCode{exitBroken, ""}
	}
	return nil
}

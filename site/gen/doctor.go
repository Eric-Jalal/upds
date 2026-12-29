package main

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/Eric-Jalal/upds/internal/doctor"
	"github.com/Eric-Jalal/upds/internal/doctor/doctortest"
)

// checkup is what the doctor reports on two setups: the one deploy/aws-target makes, and the
// same account with the three slips a deploy role is most often found with. Both reports are
// made when the site is built, by the doctor itself, from the documents the module's own tests
// compare with what the module writes.
type checkup struct {
	Sound *doctor.Report
	Loose *doctor.Report
}

// The trust of the loose setup: every branch, tag and pull request of the repository.
const looseTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
	"Principal":{"Federated":"` + doctortest.Account + `:oidc-provider/token.actions.githubusercontent.com"},
	"Action":"sts:AssumeRoleWithWebIdentity",
	"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:*"},
		"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}]}`

func loadCheckup(repo string) (*checkup, error) {
	dir := filepath.Join(repo, "deploy", "aws-target", "tests", "expected")
	setup := doctor.AWSSetup{Role: "terraform-apply", Grantor: "upds-broker", Now: exampleNow}

	sound, err := doctortest.ModuleAccount(dir)
	if err != nil {
		return nil, err
	}
	c := &checkup{}
	if c.Sound, err = doctor.AWS(context.Background(), sound, setup); err != nil {
		return nil, err
	}
	if !c.Sound.Healthy() {
		return nil, fmt.Errorf("site: the doctor reports the setup of deploy/aws-target as broken, and the page says it is sound")
	}

	loose, err := doctortest.ModuleAccount(dir)
	if err != nil {
		return nil, err
	}
	role := loose.Roles["terraform-apply"]
	role.Attached = []string{doctortest.AdminARN} // the administrator policy, standing
	role.Boundary = ""                            // no ceiling
	role.Trust = looseTrust                       // any branch or pull request
	if c.Loose, err = doctor.AWS(context.Background(), loose, setup); err != nil {
		return nil, err
	}
	// The page names three slips. Each has to show in the report as a broken rule of its part.
	for _, part := range []string{doctor.PartEmpty, doctor.PartBecome, doctor.PartCeiling} {
		broken := false
		for _, check := range c.Loose.Checks {
			if check.Part == part && check.Status == doctor.Fail {
				broken = true
			}
		}
		if !broken {
			return nil, fmt.Errorf("site: the page says the loose setup breaks %q, and the doctor does not report that", part)
		}
	}
	return c, nil
}

// reportPart is the checks of one part of a report, for a page.
type reportPart struct {
	Title  string
	Checks []doctor.Check
}

// parts groups a report's checks under the part they belong to, in the doctor's own order.
func parts(r *doctor.Report) []reportPart {
	var out []reportPart
	for _, title := range doctor.Parts {
		part := reportPart{Title: title}
		for _, c := range r.Checks {
			if c.Part == title {
				part.Checks = append(part.Checks, c)
			}
		}
		if len(part.Checks) > 0 {
			out = append(out, part)
		}
	}
	return out
}

// verdictWord is the word a page prints for a check's status.
func verdictWord(status string) string {
	switch status {
	case doctor.OK:
		return "kept"
	case doctor.Fail:
		return "broken"
	case doctor.Warn:
		return "weak"
	}
	return "not judged"
}

// titled is a report with the line a page prints above it.
type titled struct {
	Title  string
	Report *doctor.Report
}

// reports returns the two reports of a checkup in the order a page shows them.
func reports(c *checkup) []titled {
	return []titled{
		{"Set up by the module", c.Sound},
		{"Set up loosely", c.Loose},
	}
}

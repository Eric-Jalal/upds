package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/doctor"
)

func TestDoctorUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"azure"}, {"aws"}, {"gcp", "--project", "p"}, {"aws", "--role", "r", "extra"}} {
		var out bytes.Buffer
		err := cmdDoctor(args, &out)
		var ec exitCode
		if !errors.As(err, &ec) || ec.code != exitUsage {
			t.Errorf("doctor %v: %v, want a usage error", args, err)
		}
	}
	// The usage names the reads the caller needs, so nobody runs the doctor as an administrator.
	err := cmdDoctor(nil, &bytes.Buffer{})
	for _, want := range []string{"iam:GetRole", "iam:GetPolicyVersion", "resourcemanager.projects.getIamPolicy", "iam.serviceAccountKeys.list"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the usage does not name %s", want)
		}
	}
}

func TestPrintDoctor(t *testing.T) {
	healthy := &doctor.Report{Platform: "AWS", Subject: "deploy role r", Checks: []doctor.Check{
		{Part: doctor.PartEmpty, Status: doctor.OK, What: "the role has no managed policy and no inline policy of its own"},
		{Part: doctor.PartOneRun, Status: doctor.Warn, What: "AWS cannot name a run", Fix: "Use a concurrency group."},
	}, NotSeen: []string{"Service control policies."}}
	var out bytes.Buffer
	if err := printDoctor(&out, healthy, false); err != nil {
		t.Errorf("a report with no broken rule gave %v", err)
	}
	for _, want := range []string{"AWS: deploy role r", doctor.PartEmpty, "  ok    the role has no managed policy", "  warn  AWS cannot name a run", "Fix: Use a concurrency group.", "Not seen from here", "1 kept, 1 weak"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, out.String())
		}
	}

	broken := &doctor.Report{Platform: "AWS", Subject: "deploy role r", Checks: []doctor.Check{
		{Part: doctor.PartCeiling, Status: doctor.Fail, What: "the role has no permissions boundary"},
	}}
	out.Reset()
	err := printDoctor(&out, broken, true)
	var ec exitCode
	if !errors.As(err, &ec) || ec.code != exitBroken || exitBroken == 1 {
		t.Errorf("a broken rule gave %v, want an exit status of its own", err)
	}
	var back doctor.Report
	if err := json.Unmarshal(out.Bytes(), &back); err != nil || len(back.Checks) != 1 || back.Checks[0].Status != doctor.Fail {
		t.Errorf("the JSON report does not read back: %v\n%s", err, out.String())
	}
}

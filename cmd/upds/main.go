// Command upds derives the permissions an Infrastructure-as-Code change needs, explains them to
// reviewers and renders them as a least-privilege role or policy.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
)

// version is set at build time: -ldflags "-X main.version=v1.0.0". A binary installed with
// `go install ...@v1.0.0` carries no such flag and takes the version of its module instead.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		version = moduleVersion(info.Main.Version)
	}
}

// moduleVersion is the version a module build reports, or "dev" for a build from a working tree.
func moduleVersion(v string) string {
	if v == "" || v == "(devel)" {
		return "dev"
	}
	return v
}

// exitCode errors carry a process exit status.
type exitCode struct {
	code int
	msg  string
}

func (e exitCode) Error() string { return e.msg }

// Exit statuses.
const (
	exitUsage      = 2
	exitIncomplete = 3 // --fail-closed and a resource has no declaration
	exitRisky      = 4 // --fail-on-risk and a risky permission is needed
	exitBroken     = 5 // doctor: the setup breaks a rule
)

var commands = map[string]func(args []string, stdout io.Writer) error{
	"permissions": cmdPermissions,
	"report":      cmdPermissions,
	"role":        cmdRole,
	"explain":     cmdExplain,
	"catalog":     cmdCatalog,
	"validate":    cmdValidate,
	"observe":     cmdObserve,
	"verify":      cmdVerify,
	"grant":       cmdGrant,
	"revoke":      cmdRevoke,
	"wait":        cmdWait,
	"exec":        cmdExec,
	"request":     cmdRequest,
	"bundle":      cmdBundle,
	"done":        cmdDone,
	"run":         cmdRun,
	"policy":      cmdPolicy,
	"lock":        cmdLock,
	"doctor":      cmdDoctor,
	"version":     func([]string, io.Writer) error { fmt.Println("upds", version); return nil },
}

const usage = `upds: permissions for Infrastructure-as-Code changes

Usage:
  upds permissions <plan.json> [flags]   what the planned change needs, as a PR comment or JSON
  upds role <plan.json> [flags]          a least-privilege Google Cloud custom role or AWS policy
  upds explain <type>                    what upds knows about a resource type
  upds observe <debug.log>...            API calls a provider actually made (TF_LOG=DEBUG)
  upds verify <plan.json> <debug.log>... declared versus observed permissions
  upds grant <plan.json> [flags]         time-boxed grant of exactly the derived permissions
  upds wait <plan.json> --gcp-project P  as the apply identity: wait until the grant is in effect
  upds revoke [--record upds-grant.json] remove a grant (it also expires on its own)
  upds exec <plan.json> -- terraform apply tf.plan   run with AWS credentials scoped to the plan
  upds request <plan.json> --broker URL --target T   ask the approval broker; wait for the phone approval
  upds request --phase plan --broker URL --target T  the reads a plan needs, before planning
  upds done                              end the run's grant at the broker
  upds run <plan.json> [flags] -- <command>   ask the broker, run the command once granted, and always end the grant after it
  upds policy propose <policy.yaml> --broker URL   propose new broker approvers and targets; admins approve
  upds lock take|plan|show|release --pr N          hold a broker target for a pull request (/upds comments)
  upds doctor aws|gcp [flags]            read a real setup: is the deploy identity empty, under a ceiling, and safe from its grantor
  upds catalog                           coverage of the built-in catalog
  upds validate [dir]                    check manifests against the UPDS rules
  upds bundle <dir> [-o upds.bundle]     pack a provider's own manifests to embed in its binary
  upds version

Plan JSON comes from: terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
Run "upds <command> -h" for the flags of a command.
`

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitUsage)
	}
	cmd, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "upds: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(exitUsage)
	}
	if err := cmd(os.Args[2:], os.Stdout); err != nil {
		var ec exitCode
		if errors.As(err, &ec) {
			if ec.msg != "" {
				fmt.Fprintln(os.Stderr, "upds:", ec.msg)
			}
			os.Exit(ec.code)
		}
		fmt.Fprintln(os.Stderr, "upds:", err)
		os.Exit(1)
	}
}

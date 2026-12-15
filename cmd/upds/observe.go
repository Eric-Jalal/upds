package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/observe"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/verify"
)

// readObservations parses debug logs and resolves Google requests to API methods.
func readObservations(paths []string) ([]observe.Observation, error) {
	var all []observe.Observation
	for _, p := range paths {
		r, closeFn, err := openInput(p)
		if err != nil {
			return nil, err
		}
		obs, err := observe.Parse(r)
		closeFn()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		all = append(all, obs...)
	}
	res, err := observe.NewResolver()
	if err != nil {
		return nil, err
	}
	res.Resolve(all)
	return all, nil
}

func cmdObserve(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	format := fs.String("format", "text", "text or json")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) == 0 {
		return exitCode{exitUsage, "observe: give one or more debug logs (TF_LOG=DEBUG, TF_LOG_PATH=...)"}
	}
	obs, err := readObservations(pos)
	if err != nil {
		return err
	}
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(obs)
	}
	counts := map[string]int{}
	for _, o := range obs {
		key := o.Platform + "  "
		switch {
		case o.Platform == "aws":
			key += fmt.Sprintf("%-34s %-6s %s", o.Type, o.Phase, o.Call)
		case o.Call != "":
			key += o.Call
		case len(o.Methods) > 1:
			key += strings.Join(o.Methods, " | ")
		default:
			key += "unresolved " + o.Verb + " " + o.Path
		}
		counts[key]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(stdout, "%4d  %s\n", counts[k], k)
	}
	fmt.Fprintf(stdout, "%d requests, %d distinct\n", len(obs), len(keys))
	return nil
}

func cmdVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	var c common
	c.register(fs)
	format := fs.String("format", "text", "text or json")
	failMissing := fs.Bool("fail-on-missing", false, "exit 3 if an observed call needed a permission the plan was not declared to need")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) < 2 {
		return exitCode{exitUsage, "verify: give the plan JSON and one or more debug logs of applying it"}
	}
	rep, err := c.derive(pos[0])
	if err != nil {
		return err
	}
	obs, err := readObservations(pos[1:])
	if err != nil {
		return err
	}
	reg, err := registry.Load(registry.Options{NoCatalog: c.noCatalog, UserDirs: c.manifests})
	if err != nil {
		return err
	}
	res := verify.Compare(rep, obs, reg)
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		writeVerifyText(stdout, res)
	}
	if *failMissing {
		for _, p := range res.Platforms {
			if len(p.PermissionsMissing) > 0 {
				return exitCode{exitIncomplete, "observed calls needed permissions the plan was not declared to need"}
			}
		}
	}
	return nil
}

func writeVerifyText(w io.Writer, res *verify.Result) {
	names := make([]string, 0, len(res.Platforms))
	for p := range res.Platforms {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, name := range names {
		p := res.Platforms[name]
		fmt.Fprintf(w, "%s: %d calls observed, %d declared; permission precision %.0f %%, recall %.0f %%\n",
			name, p.ObservedCalls, p.DeclaredCalls, 100*p.Precision, 100*p.Recall)
		list := func(title string, items []string) {
			if len(items) == 0 {
				return
			}
			fmt.Fprintf(w, "  %s (%d):\n", title, len(items))
			for _, it := range items {
				fmt.Fprintf(w, "    %s\n", it)
			}
		}
		list("MISSING permissions (the apply would fail with only the derived set)", p.PermissionsMissing)
		list("calls made but not declared", p.CallsNotDeclared)
		list("calls declared but not made", p.CallsNotObserved)
		list("unresolved requests", p.Unresolved)
		if len(p.PermissionsUnused) > 0 {
			fmt.Fprintf(w, "  %d derived permissions were not needed by any observed call (conditional on remote state, checks inside calls, or over-declared)\n", len(p.PermissionsUnused))
		}
	}
	if len(names) == 0 {
		fmt.Fprintln(w, "nothing to compare: no declared operations and no observed requests")
	}

}

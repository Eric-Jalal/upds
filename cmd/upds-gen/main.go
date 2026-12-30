// Command upds-gen builds the UPDS catalogs from provider source and platform references.
// It is a maintainer tool: users of upds get the catalogs built into the binary.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Eric-Jalal/upds/internal/gen/aws"
	"github.com/Eric-Jalal/upds/internal/gen/awscc"
	"github.com/Eric-Jalal/upds/internal/gen/gcp"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "gcp":
		err = runGCP(os.Args[2:])
	case "aws":
		err = runAWS(os.Args[2:])
	case "awscc":
		err = runAWSCC(os.Args[2:])
	case "gcp-custom-roles":
		err = runGCPCustomRoles(os.Args[2:])
	case "gcp-dump":
		if len(os.Args) < 3 {
			usage()
		}
		err = gcp.Dump(os.Stdout, os.Args[2], cacheDir(), os.Args[3:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "upds-gen:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  upds-gen gcp -provider <terraform-provider-google checkout> -version <tag> -iam-dataset <commit> [-out catalog]
  upds-gen aws -autopilot <awslabs/iam-policy-autopilot commit> [-out catalog]
  upds-gen awscc -provider <terraform-provider-awscc checkout> -version <tag> [-out catalog]
  upds-gen gcp-custom-roles [-from page.html] [-read 2026-12-29] [-out internal/grant/gcp-custom-role-support.txt]
  upds-gen gcp-dump <checkout> [terraform type...]`)
	os.Exit(2)
}

// readDay is the day a page of Google's was read, by the clock of UTC. The day goes into every
// refusal and onto the approval page, so it has to be the true one. A page fetched now was read
// today, and no other day is taken for it. A page from a file was read some other day, which
// only whoever saved it knows: it has to be given. It may be one day ahead of UTC, which it is
// for a person east of Greenwich in the first hours of their day, and no further.
func readDay(from, read string, now time.Time) (string, error) {
	now = now.UTC()
	today := now.Format("2006-01-02")
	switch {
	case from == "" && read != "" && read != today:
		return "", fmt.Errorf("gcp-custom-roles: a page fetched now is stamped with today's date in UTC, %s: leave -read out, it goes with -from", today)
	case from == "":
		return today, nil
	case read == "":
		return "", errors.New("gcp-custom-roles: with -from, give -read: the day that page was read")
	}
	day, err := time.Parse("2006-01-02", read)
	if err != nil {
		return "", fmt.Errorf("gcp-custom-roles: -read %q is no day such as 2026-12-29", read)
	}
	if day.After(now.AddDate(0, 0, 1)) {
		return "", fmt.Errorf("gcp-custom-roles: -read %s is a day that has not come yet (today in UTC is %s)", read, today)
	}
	return read, nil
}

// runGCPCustomRoles writes Google's table of which permissions a custom role can hold, as the
// file the grant code carries.
func runGCPCustomRoles(args []string) error {
	fs := flag.NewFlagSet("gcp-custom-roles", flag.ExitOnError)
	from := fs.String("from", "", "read the page from this file, not from Google")
	read := fs.String("read", "", "with -from: the day the page was read, such as 2026-12-29 (a page fetched now is stamped with today's date in UTC)")
	out := fs.String("out", "internal/grant/gcp-custom-role-support.txt", "the file to write")
	_ = fs.Parse(args)
	day, err := readDay(*from, *read, time.Now().UTC())
	if err != nil {
		return err
	}
	*read = day
	var table map[string]string
	if *from != "" {
		var page []byte
		if page, err = os.ReadFile(*from); err == nil {
			table, err = gcp.ParseCustomRoleSupport(string(page))
		}
	} else {
		table, err = gcp.FetchCustomRoleSupport()
	}
	if err != nil {
		return err
	}
	if err := writeWhole(*out, func(f *os.File) error { return gcp.WriteCustomRoleSupport(f, table, *read) }); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "upds-gen: %d permissions written to %s\n", len(table), *out)
	return nil
}

// writeWhole writes a file beside the one it is to become and moves it into place when it is
// whole. The table is built into the grant code: a write that stops halfway must not leave a
// short table where the last whole one was.
func writeWhole(path string, write func(*os.File) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := write(tmp); err != nil {
		tmp.Close()
		return err
	}
	// A temporary file is readable by its owner alone. The table is a file of the source tree,
	// built into the grant code by whoever builds it.
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func runGCP(args []string) error {
	fs := flag.NewFlagSet("gcp", flag.ExitOnError)
	root := fs.String("provider", "", "terraform-provider-google checkout")
	version := fs.String("version", "", "provider release tag, e.g. v8.12.0")
	ref := fs.String("iam-dataset", "", "iann0036/iam-dataset commit")
	out := fs.String("out", "catalog", "output directory")
	generated := fs.String("date", "", "date stamped into provenance (default today, UTC)")
	_ = fs.Parse(args)
	if *root == "" || *version == "" || *ref == "" {
		usage()
	}
	res, err := gcp.Generate(gcp.Options{ProviderRoot: *root, ProviderVersion: *version, CacheDir: cacheDir(),
		IAMDatasetRef: *ref, Generated: *generated})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := writeJSONL(filepath.Join(*out, "gcp.jsonl"), res.Manifests); err != nil {
		return err
	}
	cov, err := json.MarshalIndent(res.Coverage, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "gcp-coverage.json"), append(cov, '\n'), 0o644); err != nil {
		return err
	}
	if err := writeJSONL(filepath.Join(*out, "gcp-methods.jsonl.idx"), res.Methods); err != nil {
		return err
	}
	c := res.Coverage
	fmt.Printf("gcp %s: %d types (%d complete, %d with gaps, %d empty), %d/%d requests matched, %d methods %v\n",
		c.ProviderVersion, c.Types, c.TypesComplete, c.TypesWithGaps, c.TypesEmpty, c.RequestsMatched, c.Requests, c.Methods, c.MethodsByPerm)
	for reason, n := range c.GapReasons {
		fmt.Printf("  gap %-45s %d\n", reason, n)
	}
	return nil
}

// runAWSCC converts the CloudFormation schemas the awscc provider carries.
func runAWSCC(args []string) error {
	fs := flag.NewFlagSet("awscc", flag.ExitOnError)
	root := fs.String("provider", "", "terraform-provider-awscc checkout")
	version := fs.String("version", "", "provider release tag, e.g. v1.112.0")
	out := fs.String("out", "catalog", "output directory")
	generated := fs.String("date", "", "date stamped into provenance (default today, UTC)")
	check := fs.Bool("check-actions", true, "look the declared permissions up in AWS's Service Reference and use its spelling (fetches it once per date)")
	_ = fs.Parse(args)
	if *root == "" || *version == "" {
		usage()
	}
	if *generated == "" {
		*generated = time.Now().UTC().Format("2006-01-02")
	}
	opts := awscc.Options{ProviderRoot: *root, ProviderVersion: *version, Generated: *generated}
	if *check {
		known, err := aws.KnownActions(cacheDir(), *generated)
		if err != nil {
			return fmt.Errorf("the AWS Service Reference: %w", err)
		}
		opts.KnownAction = known
	}
	res, err := awscc.Generate(opts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := writeJSONL(filepath.Join(*out, "awscc.jsonl"), res.Manifests); err != nil {
		return err
	}
	cov, err := json.MarshalIndent(res.Coverage, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "awscc-coverage.json"), append(cov, '\n'), 0o644); err != nil {
		return err
	}
	c := res.Coverage
	fmt.Printf("awscc %s: %d schemas, %d types (%d complete, %d with gaps), %d operations, %d distinct permissions (%d wildcards in %d types, %d not in the Service Reference), %d replace triggers\n",
		c.ProviderVersion, c.Schemas, c.Types, c.TypesComplete, c.TypesWithGaps, c.Operations, c.Permissions, c.Wildcards, c.TypesWithWildcards, c.Unlisted, c.ReplaceTriggers)
	for reason, n := range c.NotGenerated {
		fmt.Printf("  no manifest: %-45s %d\n", reason, n)
	}
	for reason, n := range c.Gaps {
		fmt.Printf("  gap: %-53s %d\n", reason, n)
	}
	return nil
}

func runAWS(args []string) error {
	fs := flag.NewFlagSet("aws", flag.ExitOnError)
	ref := fs.String("autopilot", "", "awslabs/iam-policy-autopilot commit")
	out := fs.String("out", "catalog", "output directory")
	generated := fs.String("date", "", "date stamped into provenance (default today, UTC)")
	_ = fs.Parse(args)
	if *ref == "" {
		usage()
	}
	res, err := aws.Generate(aws.Options{AutopilotRef: *ref, CacheDir: cacheDir(), Generated: *generated})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := writeJSONL(filepath.Join(*out, "aws.jsonl"), res.Manifests); err != nil {
		return err
	}
	cov, err := json.MarshalIndent(res.Coverage, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "aws-coverage.json"), append(cov, '\n'), 0o644); err != nil {
		return err
	}
	c := res.Coverage
	fmt.Printf("aws %s: %d types (%d complete, %d with gaps), %d operations %v\n", c.ProviderVersion, c.Types, c.TypesComplete, c.TypesWithGaps, c.Operations, c.OperationsBy)
	for reason, n := range c.GapReasons {
		fmt.Printf("  gap %-40s %d\n", reason, n)
	}
	return nil
}

// writeJSONL writes one manifest per line, so a provider upgrade diffs per resource type.
func writeJSONL[T any](path string, items []T) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, it := range items {
		if err := enc.Encode(it); err != nil {
			f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// cacheDir holds downloaded discovery documents and datasets: $UPDS_CACHE or the user cache.
func cacheDir() string {
	if d := os.Getenv("UPDS_CACHE"); d != "" {
		return d
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return ".upds-cache"
	}
	return filepath.Join(d, "upds")
}

// Command upds-gen builds the UPDS catalogs from provider source and platform references.
// It is a maintainer tool: users of upds get the catalogs built into the binary.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Eric-Jalal/upds/internal/gen/aws"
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
  upds-gen gcp-dump <checkout> [terraform type...]`)
	os.Exit(2)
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

// Command gen writes the conformance vectors that are made by a program: the signed orders,
// receipts and polls, the bundles, and the requests with their digests.
//
//	go run ./spec/conformance/gen
//
// It uses the Go standard library and nothing of the reference implementation, so that the
// reference is tested against vectors it did not make itself.
package main

import (
	"fmt"
	"os"

	"github.com/Eric-Jalal/upds/spec/conformance/internal/vectors"
)

func main() {
	root := "spec/conformance"
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	if err := vectors.Write(root); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

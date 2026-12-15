// Command upds-gen builds the UPDS catalogs from provider source and platform references.
package main

import (
	"fmt"
	"os"

	"github.com/Eric-Jalal/upds/internal/gen/gcp"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: upds-gen gcp-dump <provider-checkout> [terraform type...]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "gcp-dump":
		if err := gcp.Dump(os.Stdout, os.Args[2], cacheDir(), os.Args[3:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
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
	return d + "/upds"
}

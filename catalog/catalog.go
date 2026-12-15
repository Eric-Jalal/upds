// Package catalog embeds the generated manifests: one JSON manifest per line, per platform.
// They are rebuilt by `upds-gen` from provider source; see catalog/README.md.
package catalog

import "embed"

// Files holds <platform>.jsonl and <platform>-coverage.json.
//
//go:embed *.jsonl *-coverage.json *.idx
var Files embed.FS

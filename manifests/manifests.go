// Package manifests embeds the curated UPDS manifests. A curated manifest is written and checked
// by people; it refines the generated one for the same type (conditions, checks made inside calls).
package manifests

import "embed"

// Files holds <platform>/<service>/<resource>.yaml.
//
//go:embed */*/*.yaml
var Files embed.FS

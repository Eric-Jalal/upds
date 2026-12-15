package gcp

import (
	"fmt"
	"io"
	"strings"
)

// Dump prints the requests the source analysis finds for the named Terraform types.
func Dump(out io.Writer, root, cacheDir string, names []string) error {
	src, err := loadSource(root, "")
	if err != nil {
		return err
	}
	w := newWalker(src)
	disc := newDiscovery(cacheDir)
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	for _, r := range w.extract() {
		if len(want) > 0 && !want[r.name] {
			continue
		}
		fmt.Fprintf(out, "%s (%s, package %s) missing=%v\n", r.name, r.kind, r.pkg.name, r.missing)
		for _, a := range []string{"create", "read", "update", "delete"} {
			for _, q := range r.actions[a] {
				var gs []string
				for _, g := range q.guards {
					gs = append(gs, g.op+"("+strings.Join(g.attrs, "|")+")")
				}
				ids, err := disc.matchRequest(q)
				m := strings.Join(ids, ",")
				if err != nil {
					m = "!! " + err.Error()
				}
				what := q.verb + " " + q.template
				if q.method != "" {
					what = "client " + q.api.name + "/" + q.api.version + " " + q.method
				}
				fmt.Fprintf(out, "  %-6s %s  [%s] %s\n         -> %s\n", a, what, q.evidence, strings.Join(gs, " & "), m)
			}
		}
	}
	return nil
}

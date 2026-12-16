// Package tftypes finds the resource and data source types a Terraform configuration uses,
// without running Terraform: for grants made before a plan exists.
package tftypes

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var blockPattern = regexp.MustCompile(`^\s*(resource|data)\s+"?([a-z][a-z0-9_]*)"?\s+"?[A-Za-z_][A-Za-z0-9_-]*"?\s*\{`)

// Scan returns the sorted resource and data source types used in a root module directory and in
// the modules `terraform init` installed for it (.terraform/modules/modules.json).
func Scan(root string) ([]string, error) {
	dirs := []string{root}
	if raw, err := os.ReadFile(filepath.Join(root, ".terraform", "modules", "modules.json")); err == nil {
		var mods struct {
			Modules []struct {
				Dir string `json:"Dir"`
			} `json:"Modules"`
		}
		if err := json.Unmarshal(raw, &mods); err == nil {
			for _, m := range mods.Modules {
				if m.Dir != "" && m.Dir != "." {
					dirs = append(dirs, filepath.Join(root, m.Dir))
				}
			}
		}
	}
	types := map[string]bool{}
	seen := map[string]bool{}
	for _, dir := range dirs {
		dir = filepath.Clean(dir)
		if seen[dir] {
			continue
		}
		seen[dir] = true
		entries, err := os.ReadDir(dir)
		if err != nil {
			if dir == filepath.Clean(root) {
				return nil, err
			}
			continue // a module directory that is gone is not fatal
		}
		for _, e := range entries {
			name := e.Name()
			switch {
			case e.IsDir():
			case strings.HasSuffix(name, ".tf"):
				if err := scanHCL(filepath.Join(dir, name), types); err != nil {
					return nil, err
				}
			case strings.HasSuffix(name, ".tf.json"):
				if err := scanJSON(filepath.Join(dir, name), types); err != nil {
					return nil, err
				}
			}
		}
	}
	out := make([]string, 0, len(types))
	for t := range types {
		out = append(out, t)
	}
	sort.Strings(out)
	return out, nil
}

func scanHCL(path string, types map[string]bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	inComment := false
	for sc.Scan() {
		line := sc.Text()
		if inComment {
			if i := strings.Index(line, "*/"); i >= 0 {
				inComment = false
				line = line[i+2:]
			} else {
				continue
			}
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "/*") && !strings.Contains(trimmed, "*/") {
			inComment = true
			continue
		}
		if m := blockPattern.FindStringSubmatch(line); m != nil {
			types[m[2]] = true
		}
	}
	return sc.Err()
}

func scanJSON(path string, types map[string]bool) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil // not a configuration file we understand
	}
	for _, kind := range []string{"resource", "data"} {
		var blocks map[string]json.RawMessage
		if json.Unmarshal(doc[kind], &blocks) == nil {
			for t := range blocks {
				types[t] = true
			}
		}
	}
	return nil
}

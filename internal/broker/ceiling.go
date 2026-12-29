package broker

import (
	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/ceiling"
)

// Ceiling is the most a target may ever be granted. People set it in the policy. A request that
// needs a permission outside it is refused before any approver is asked, so an approver cannot be
// talked into granting it and code in the pipeline cannot ask for it. See package ceiling for
// how patterns are read.
type Ceiling = ceiling.Ceiling

// errEmptyCeiling is what a ceiling with nothing in it gets, whether it is written {} or left
// without a value.
var errEmptyCeiling = ceiling.ErrEmpty

// listSome names up to n items and says how many more there are.
func listSome(items []string, n int) string { return ceiling.ListSome(items, n) }

// nullCeiling reports whether a policy or configuration document has a target whose ceiling key
// has no value. YAML reads that as no ceiling at all, which is the opposite of what someone who
// wrote the key meant, so it is refused like an empty one.
func nullCeiling(raw []byte) (target string, found bool) { return nullKey(raw, "ceiling") }

// nullKey reports whether a document has a target with the key written and no value under it.
func nullKey(raw []byte, key string) (target string, found bool) {
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 {
		return "", false
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return "", false
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "targets" || root.Content[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for _, t := range root.Content[i+1].Content {
			if t.Kind != yaml.MappingNode {
				continue
			}
			name, null := "", false
			for j := 0; j+1 < len(t.Content); j += 2 {
				switch t.Content[j].Value {
				case "name":
					name = t.Content[j+1].Value
				case key:
					null = t.Content[j+1].Tag == "!!null"
				}
			}
			if null {
				return name, true
			}
		}
	}
	return "", false
}

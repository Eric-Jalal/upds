package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/derive"
)

// maxInlineRows keeps the comment readable: longer tables are folded.
const maxInlineRows = 12

// WriteMarkdown renders the report as a pull-request comment. Risky permissions and destroyed
// resources come first, everything else is folded.
func WriteMarkdown(w io.Writer, doc *Doc) error {
	var b strings.Builder
	title := doc.Meta.Title
	if title == "" {
		title = "UPDS permission report"
	}
	fmt.Fprintf(&b, "## %s\n\n", title)
	s := doc.Summary
	fmt.Fprintf(&b, "%s. This change needs **%d permission%s** (%d write, %d read)%s.\n\n",
		changeLine(s.Changes), s.Permissions, plural(s.Permissions), s.Write, s.Permissions-s.Write, platformsLine(s.Platforms))

	writeRisky(&b, doc)
	writeDestructive(&b, doc)
	writeCoverage(&b, doc)
	writeDiff(&b, doc)
	writeUnknown(&b, doc)
	writeAll(&b, doc)
	writeChains(&b, doc)

	fmt.Fprintf(&b, "\n<sub>upds %s", doc.Meta.Version)
	for _, p := range sortedKeys(doc.Meta.Catalog) {
		fmt.Fprintf(&b, " · %s catalog: %s", p, doc.Meta.Catalog[p])
	}
	b.WriteString(" · [what is this?](https://github.com/Eric-Jalal/upds)</sub>\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func writeRisky(b *strings.Builder, doc *Doc) {
	var risky []derive.Usage
	for _, u := range doc.Usages {
		if u.Risk != "" {
			risky = append(risky, u)
		}
	}
	if len(risky) == 0 {
		return
	}
	fmt.Fprintf(b, "> [!WARNING]\n> **%d permission%s can widen access, act as another identity or read secrets, or are marked as sensitive by their manifest.** Check who and what they apply to before approving.\n>\n", len(risky), plural(len(risky)))
	b.WriteString("> | Permission | Risk | Needed by |\n> |---|---|---|\n")
	for _, u := range risky {
		fmt.Fprintf(b, "> | `%s` | %s | %s |\n", u.Permission, u.Risk, neededBy(u.NeededBy, 3))
	}
	b.WriteString("\n")
}

func writeDestructive(b *strings.Builder, doc *Doc) {
	if len(doc.Summary.Destructive) == 0 {
		return
	}
	replaced := map[string]bool{}
	for _, r := range doc.Replaced {
		replaced[r] = true
	}
	b.WriteString("> [!CAUTION]\n> **Destroys resources:** ")
	var parts []string
	for _, a := range doc.Summary.Destructive {
		if replaced[a] {
			parts = append(parts, "`"+a+"` (replaced: deleted, then created again)")
		} else {
			parts = append(parts, "`"+a+"`")
		}
	}
	b.WriteString(strings.Join(parts, ", ") + "\n\n")
}

func writeCoverage(b *strings.Builder, doc *Doc) {
	if len(doc.Missing) > 0 {
		fmt.Fprintf(b, "> [!IMPORTANT]\n> **%d resource%s ha%s no permission declaration**, so this report cannot be complete: ", len(doc.Missing), plural(len(doc.Missing)), hasHave(len(doc.Missing)))
		var parts []string
		for _, m := range doc.Missing {
			parts = append(parts, "`"+m.Address+"`")
		}
		b.WriteString(strings.Join(parts, ", ") + ". With `--fail-closed` the pipeline stops here.\n\n")
	}
	if len(doc.UndeclaredData) > 0 {
		// Not a hole in the report as a missing resource is: nothing is asked for them. Said so
		// that a refused read during the apply can be traced to here.
		fmt.Fprintf(b, "> [!NOTE]\n> **%d data source type%s the apply reads ha%s no permission declaration**, and nothing is asked for %s: `%s`. If one of them makes a call, the apply is refused that call.\n\n",
			len(doc.UndeclaredData), plural(len(doc.UndeclaredData)), hasHave(len(doc.UndeclaredData)), itThem(len(doc.UndeclaredData)), strings.Join(doc.UndeclaredData, "`, `"))
	}
	if len(doc.Incomplete) > 0 {
		fmt.Fprintf(b, "<details><summary>%d resource%s with partly unknown behaviour</summary>\n\n", len(doc.Incomplete), plural(len(doc.Incomplete)))
		for _, g := range doc.Incomplete {
			fmt.Fprintf(b, "- `%s`: %s\n", g.Address, strings.Join(limit(g.Gaps, 4), "; "))
		}
		b.WriteString("\n</details>\n\n")
	}
}

func writeDiff(b *strings.Builder, doc *Doc) {
	if doc.Added == nil && doc.Removed == nil {
		return
	}
	added, removed := count(doc.Added), count(doc.Removed)
	if added == 0 && removed == 0 {
		b.WriteString("Same permission set as the last approved one.\n\n")
		return
	}
	fmt.Fprintf(b, "**Since the last approved set:** %d added, %d no longer needed.\n\n", added, removed)
	for _, p := range sortedSetKeys(doc.Added) {
		for _, perm := range doc.Added[p] {
			fmt.Fprintf(b, "- added `%s`\n", perm)
		}
	}
	for _, p := range sortedSetKeys(doc.Removed) {
		for _, perm := range doc.Removed[p] {
			fmt.Fprintf(b, "- removed `%s`\n", perm)
		}
	}
	b.WriteString("\n")
}

func writeUnknown(b *strings.Builder, doc *Doc) {
	var unknown []derive.Usage
	for _, u := range doc.Usages {
		if u.Unknown {
			unknown = append(unknown, u)
		}
	}
	if len(unknown) == 0 {
		return
	}
	fmt.Fprintf(b, "<details><summary>%d permission%s depend%s on values known only after apply</summary>\n\n", len(unknown), plural(len(unknown)), verbS(len(unknown)))
	b.WriteString("They are included, because the operations may run.\n\n")
	for _, u := range unknown {
		fmt.Fprintf(b, "- `%s`: %s\n", u.Permission, neededBy(u.NeededBy, 2))
	}
	b.WriteString("\n</details>\n\n")
}

func writeAll(b *strings.Builder, doc *Doc) {
	if len(doc.Usages) == 0 {
		b.WriteString("No permissions needed.\n\n")
		return
	}
	open := len(doc.Usages) <= maxInlineRows
	if !open {
		fmt.Fprintf(b, "<details><summary>All %d permissions</summary>\n\n", len(doc.Usages))
	} else {
		b.WriteString("**Permissions**\n\n")
	}
	b.WriteString("| Permission | Kind | Needed by |\n|---|---|---|\n")
	for _, u := range doc.Usages {
		kind := "read"
		if u.Write {
			kind = "write"
		}
		fmt.Fprintf(b, "| `%s` | %s | %s |\n", u.Permission, kind, neededBy(u.NeededBy, 2))
	}
	if !open {
		b.WriteString("\n</details>")
	}
	b.WriteString("\n\n")
}

func writeChains(b *strings.Builder, doc *Doc) {
	if len(doc.Operations) == 0 {
		return
	}
	byAddress := map[string][]derive.Record{}
	var order []string
	for _, r := range doc.Operations {
		if _, ok := byAddress[r.Address]; !ok {
			order = append(order, r.Address)
		}
		byAddress[r.Address] = append(byAddress[r.Address], r)
	}
	b.WriteString("<details><summary>Operation chain per resource</summary>\n\n")
	for _, addr := range order {
		recs := byAddress[addr]
		fmt.Fprintf(b, "**`%s`** (%s)\n\n| Action | Call | Permissions | When |\n|---|---|---|---|\n", addr, recs[0].Resource)
		for _, r := range recs {
			when := r.Condition
			if when == "met" {
				when = "condition met"
			} else if when == "unknown" {
				when = "known after apply"
			}
			fmt.Fprintf(b, "| %s | `%s` | %s | %s |\n", r.Action, r.Call, codeList(r.Permissions), when)
		}
		b.WriteString("\n")
	}
	b.WriteString("</details>\n")
}

func changeLine(c map[string]int) string {
	var parts []string
	for _, k := range []string{"create", "update", "replace", "destroy"} {
		if c[k] > 0 {
			parts = append(parts, fmt.Sprintf("**%d** to %s", c[k], k))
		}
	}
	if n := c["read"]; n > 0 {
		// Data sources the plan could not read yet: the apply reads them.
		parts = append(parts, fmt.Sprintf("**%d** data source%s to read", n, plural(n)))
	}
	if len(parts) == 0 {
		return "No resource changes (refresh only)"
	}
	return strings.Join(parts, " · ")
}

func platformsLine(ps []string) string {
	if len(ps) == 0 {
		return ""
	}
	return " on " + strings.Join(ps, ", ")
}

func neededBy(list []string, n int) string {
	shown := limit(list, n)
	out := make([]string, len(shown))
	for i, s := range shown {
		out[i] = escapePipes(shorten(s, 140))
	}
	text := strings.Join(out, "<br>")
	if len(list) > n {
		text += fmt.Sprintf("<br>and %d more", len(list)-n)
	}
	return text
}

// shorten cuts long purposes at a word boundary.
func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := strings.LastIndex(s[:n], " ")
	if cut < n/2 {
		cut = n
	}
	return s[:cut] + "…"
}

func codeList(perms []string) string {
	out := make([]string, len(perms))
	for i, p := range perms {
		out[i] = "`" + p + "`"
	}
	return strings.Join(out, " ")
}

func escapePipes(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

func limit(list []string, n int) []string {
	if len(list) > n {
		return list[:n]
	}
	return list
}

func count(s derive.Set) int {
	n := 0
	for _, v := range s {
		n += len(v)
	}
	return n
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func hasHave(n int) string {
	if n == 1 {
		return "s"
	}
	return "ve"
}

func itThem(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

func verbS(n int) string {
	if n == 1 {
		return "s"
	}
	return ""
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedSetKeys(m derive.Set) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

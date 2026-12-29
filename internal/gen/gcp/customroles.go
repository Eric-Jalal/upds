package gcp

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// CustomRoleSupportURL is Google's table of every IAM permission with its support level in
// custom roles.
const CustomRoleSupportURL = "https://cloud.google.com/iam/docs/custom-roles-permissions-support"

// One row of the table: the permission's name, then its level.
var customRoleRow = regexp.MustCompile(`<td[^>]*>\s*<code[^>]*>([^<]+)</code>\s*</td>\s*<td[^>]*>\s*<code[^>]*>(SUPPORTED|TESTING|NOT_SUPPORTED)</code>\s*</td>`)

// A permission's name as Google writes it: service.resource.verb, or for some services the
// service's address and a slash before the resource (iam.googleapis.com/workloadIdentityPools.create).
var listedPermission = regexp.MustCompile(`^([a-z0-9.-]+\.[a-z]{2,}/)?[A-Za-z][A-Za-z0-9]*(\.[A-Za-z0-9_]+)+$`)

// FetchCustomRoleSupport reads Google's table from its page.
func FetchCustomRoleSupport() (map[string]string, error) {
	page, err := download(CustomRoleSupportURL)
	if err != nil {
		return nil, err
	}
	return ParseCustomRoleSupport(string(page))
}

// ParseCustomRoleSupport reads the table out of the page: permission to SUPPORTED, TESTING or
// NOT_SUPPORTED. A page with far fewer rows than the table has is taken for a changed layout.
func ParseCustomRoleSupport(page string) (map[string]string, error) {
	table := map[string]string{}
	for _, m := range customRoleRow.FindAllStringSubmatch(page, -1) {
		name := strings.TrimSpace(strings.ReplaceAll(m[1], "​", ""))
		if !listedPermission.MatchString(name) {
			return nil, fmt.Errorf("the table has a row that is no permission's name: %q", name)
		}
		if prev, twice := table[name]; twice && prev != m[2] {
			return nil, fmt.Errorf("the table lists %s as %s and as %s", name, prev, m[2])
		}
		table[name] = m[2]
	}
	if len(table) < 10000 {
		return nil, fmt.Errorf("the page lists only %d permissions: has its layout changed?", len(table))
	}
	return table, nil
}

// WriteCustomRoleSupport writes the table as the file the grant code carries: a line per
// permission, its level's first letter and its name, in order of name.
func WriteCustomRoleSupport(w io.Writer, table map[string]string, read string) error {
	counts := map[string]int{}
	names := make([]string, 0, len(table))
	for name, level := range table {
		names = append(names, name)
		counts[level]++
	}
	sort.Strings(names)
	if _, err := fmt.Fprintf(w, "# Google Cloud: the support level of every IAM permission in custom roles.\n"+
		"# Source: %s\n# Read: %s\n# %d permissions: %d supported (S), %d in testing (T), %d not supported (N).\n"+
		"# Made by: upds-gen gcp-custom-roles. Do not edit by hand.\n",
		CustomRoleSupportURL, read, len(names), counts["SUPPORTED"], counts["TESTING"], counts["NOT_SUPPORTED"]); err != nil {
		return err
	}
	letter := map[string]string{"SUPPORTED": "S", "TESTING": "T", "NOT_SUPPORTED": "N"}
	for _, name := range names {
		if _, err := fmt.Fprintf(w, "%s %s\n", letter[table[name]], name); err != nil {
			return err
		}
	}
	return nil
}

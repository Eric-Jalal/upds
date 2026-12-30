package gcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// googleRoles is Google's published list of IAM permissions and predefined roles, read from the
// "IAM roles and permissions index" pages (cloud.google.com/iam/docs/roles-permissions).
type googleRoles struct {
	Fetched     string              `json:"fetched"`
	Permissions []string            `json:"permissions"`
	Roles       map[string][]string `json:"roles"` // roles/x.y -> permissions
}

const rolesIndexURL = "https://cloud.google.com/iam/docs/roles-permissions"

var (
	servicePageLink = regexp.MustCompile(`href="/iam/docs/roles-permissions/([a-z0-9]+)"`)
	// The id is the name made safe for an address: a slash in it is written as an underscore.
	// Where a name has one, the page gives the name itself in data-text.
	permissionName = regexp.MustCompile(`class="permission-name add-link" id="([a-zA-Z0-9_.]+)"(?: data-text="([^"]+)")?`)
	roleTitle      = regexp.MustCompile(`class="role-title add-link" id="([a-zA-Z0-9_.]+)"`)
	codeEntry      = regexp.MustCompile(`<code translate="no" dir="ltr">([^<]*(?:<wbr>[^<]*)*)</code>`)
)

// compiledFromIDs reports whether a compiled list was made by the earlier reader, which took the
// id of a heading for the permission's name. Where a name has a slash, the id has an underscore
// in its place (iam.googleapis.com_workloadIdentityPools.create), which is no name. Such a list
// is not used: the pages are read again.
func compiledFromIDs(gr *googleRoles) bool {
	for _, p := range gr.Permissions {
		if strings.Contains(p, ".com_") {
			return true
		}
	}
	return false
}

// loadGoogleRoles reads the compiled list from the cache, or scrapes the index pages once. A
// list that the earlier reader compiled is scraped anew.
func loadGoogleRoles(cacheDir, date string) (*googleRoles, error) {
	compiled := filepath.Join(cacheDir, "google-roles", date+".json")
	if b, err := os.ReadFile(compiled); err == nil {
		var gr googleRoles
		if err := json.Unmarshal(b, &gr); err == nil && !compiledFromIDs(&gr) {
			return &gr, nil
		}
	}
	index, err := download(rolesIndexURL)
	if err != nil {
		return nil, fmt.Errorf("roles index: %w", err)
	}
	var services []string
	for _, m := range servicePageLink.FindAllStringSubmatch(string(index), -1) {
		services = append(services, m[1])
	}
	services = dedupe(services)
	if len(services) < 100 {
		return nil, fmt.Errorf("roles index lists only %d service pages: page layout changed?", len(services))
	}
	gr := &googleRoles{Fetched: date, Roles: map[string][]string{}}
	perms := map[string]bool{}
	var mu sync.Mutex
	var firstErr error
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, svc := range services {
		wg.Add(1)
		sem <- struct{}{}
		go func(svc string) {
			defer wg.Done()
			defer func() { <-sem }()
			page, err := download(rolesIndexURL + "/" + svc)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("roles page %s: %w", svc, err)
				}
				return
			}
			parseRolesPage(string(page), perms, gr.Roles)
		}(svc)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	gr.Permissions = sortedSet(perms)
	b, err := json.Marshal(gr)
	if err != nil {
		return nil, err
	}
	_ = os.MkdirAll(filepath.Dir(compiled), 0o755)
	if err := os.WriteFile(compiled, b, 0o644); err != nil {
		return nil, err
	}
	return gr, nil
}

// parseRolesPage collects a service page's permissions and its roles' permission lists.
func parseRolesPage(page string, perms map[string]bool, roles map[string][]string) {
	for _, m := range permissionName.FindAllStringSubmatch(page, -1) {
		if m[2] != "" && listedPermission.MatchString(m[2]) {
			perms[m[2]] = true // the name as Google writes it, with its slash
			continue
		}
		if strings.Contains(m[1], ".com_") {
			// An id that stands for a name with a slash, and the name was not beside it. The
			// id is no permission's name, so it is left out and not taken for one.
			continue
		}
		perms[m[1]] = true
	}
	titles := roleTitle.FindAllStringSubmatchIndex(page, -1)
	for i, t := range titles {
		end := len(page)
		if i+1 < len(titles) {
			end = titles[i+1][0]
		}
		section := page[t[1]:end]
		start := strings.Index(section, `class="role-permissions"`)
		if start < 0 {
			continue
		}
		section = section[start:]
		if stop := strings.Index(section, "</td>"); stop >= 0 {
			section = section[:stop]
		}
		var rp []string
		for _, c := range codeEntry.FindAllStringSubmatch(section, -1) {
			p := strings.ReplaceAll(c[1], "<wbr>", "")
			// A slash belongs to the names Google writes with a service's address.
			if strings.Count(p, ".") >= 2 && !strings.ContainsAny(p, " *") && listedPermission.MatchString(p) {
				rp = append(rp, p)
				perms[p] = true
			}
		}
		roles["roles/"+page[t[2]:t[3]]] = dedupe(rp)
	}
}

func sortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

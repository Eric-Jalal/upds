package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/plugindir"
	"github.com/Eric-Jalal/upds/internal/policy"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/report"
	"github.com/Eric-Jalal/upds/sdk"
	"gopkg.in/yaml.v3"
)

// listFlag collects a repeatable string flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// common are the flags every plan-reading command shares.
type common struct {
	tool        string
	manifests   listFlag
	providers   listFlag
	noVendor    bool
	changesOnly bool
	noCatalog   bool
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.tool, "tool", "terraform", "IaC tool that produced the plan: terraform or opentofu")
	fs.Var(&c.manifests, "manifests", "directory of extra UPDS manifests (repeatable); they refine the built-in ones")
	fs.BoolVar(&c.changesOnly, "changes-only", false, "leave out the refresh reads of unchanged resources")
	fs.BoolVar(&c.noCatalog, "no-catalog", false, "use only curated and --manifests declarations")
	fs.Var(&c.providers, "providers", "directory of installed providers to read their own UPDS declarations from (default: .terraform/providers when present)")
	fs.BoolVar(&c.noVendor, "no-provider-declarations", false, "ignore declarations shipped inside provider binaries")
}

// vendor reads the declarations providers ship in their binaries.
func (c *common) vendor() ([]*manifest.Manifest, error) {
	if c.noVendor {
		return nil, nil
	}
	// A directory named with --providers was named by hand: whoever named it vouches for what
	// is in it. The working directory's own plugin directory is what a configuration from a
	// pull request made of it.
	dirs, byHand := []string(c.providers), true
	if len(dirs) == 0 {
		if st, err := os.Stat(".terraform/providers"); err == nil && st.IsDir() {
			dirs, byHand = []string{".terraform/providers"}, false
		}
	}
	var out []*manifest.Manifest
	for _, dir := range dirs {
		binaries, err := providerBinaries(dir, func(what string) { fmt.Fprintf(os.Stderr, "upds: %s\n", what) })
		if err != nil {
			return nil, fmt.Errorf("providers in %s: %w", dir, err)
		}
		for _, path := range binaries {
			name := filepath.Base(path)
			ms, err := sdk.FindFile(path)
			if refused := (*sdk.Refused)(nil); errors.As(err, &refused) {
				// Whoever shipped it meant it to be read. Say why it is not, and go on without it.
				fmt.Fprintf(os.Stderr, "upds: %s: %v\n", name, err)
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("providers in %s: %w", dir, err)
			}
			if len(ms) == 0 {
				continue
			}
			// Which provider a file belongs to comes from where the tool installed it, not from
			// what the file says of itself: a bundle that names another provider would change
			// what is asked for that provider's resources.
			installed := sdk.InstalledUnder(dir, path)
			if err := sdk.SpeaksFor(ms, installed); err != nil {
				fmt.Fprintf(os.Stderr, "upds: %s: its declarations are not used: %v\n", name, err)
				continue
			}
			// Where the place says nothing, the file's own word is taken in one case only: the
			// file lies right in a directory that was named by hand. Further down, a directory
			// tree could be laid out to look like any provider's place, so a file there is not
			// used: the directory to name is the plugin directory itself.
			loose := filepath.Dir(path) == filepath.Clean(dir)
			switch {
			case installed != "":
				fmt.Fprintf(os.Stderr, "upds: %s declares its own permissions for %d resource types\n", name, len(ms))
			case byHand && loose:
				fmt.Fprintf(os.Stderr, "upds: %s declares its own permissions for %d resource types, as %s by its own word\n", name, len(ms), sdk.Provider(ms))
			case byHand:
				fmt.Fprintf(os.Stderr, "upds: %s: its declarations are not used: nothing says which provider it is. Name the plugin directory itself with --providers (such as .terraform/providers), or a directory the binary lies right in\n", name)
				continue
			default:
				fmt.Fprintf(os.Stderr, "upds: %s: its declarations are not used: it is not where a provider is installed, so nothing says which provider it is\n", name)
				continue
			}
			for _, m := range ms {
				m.Origin = "provider:" + name
			}
			out = append(out, ms...)
		}
	}
	return out, nil
}

// providerEntries is how many entries the walk reads behind links before it gives up. A plugin
// directory of many providers has a few for each. A link that leads to the root of a disk has
// more.
var providerEntries = 200000

// providerBinaries lists the files named terraform-provider-* under dir, in the order a walk
// gives them: by name, directory by directory. Where two versions of one provider are
// installed, their declarations are merged in this order.
//
// Terraform and OpenTofu link a provider from a plugin cache or a mirror into the working
// directory where they can, in place of copying it. The link they make is the provider's
// platform directory, the fifth below the plugin directory:
//
//	<dir>/<host>/<namespace>/<name>/<version>/<os>_<arch>  ->  the same place in the cache
//
// When they search a plugin directory themselves, they follow a link in two places: the
// directory itself, and a platform directory. The walk does the same. A link to a directory is
// followed where a provider's platform directory stands, counted from dir, and dir itself may
// be a link. No other link to a directory is followed: not one above a platform directory, not
// one inside a provider's package, and none in a directory tree that is no plugin directory. A
// link to a single file named terraform-provider-* is followed wherever it stands. The path
// that is returned is the one under dir, the place the tool installed the provider at, and not
// where a link leads.
//
// So the walk goes through one link below dir at most and cannot go in a circle. What dir
// itself holds is walked whole, however large it is. What lies behind links is counted, and
// past providerEntries the walk ends with an error: half a walk would give a result that
// depends on where it stopped.
//
// note is told of what is passed over at a place where a provider is, or seems to be,
// installed: a platform directory or a provider binary that is a link to nowhere, a link to a
// directory above a platform directory, and a link that looks like a platform directory and
// does not stand at a provider's place. A directory that cannot be read is an error, wherever
// it lies, and so is a platform directory behind a link that may not be looked at: passing
// either over would leave a provider's declarations out.
func providerBinaries(dir string, note func(string)) ([]string, error) {
	named, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(dir); err != nil {
		return nil, err
	} else if !st.IsDir() {
		return nil, errors.New("it is not a directory. Name the plugin directory (such as .terraform/providers), or a directory the provider binary lies right in")
	}
	var out []string
	behindLinks := 0
	// places are the names of the directories from dir down to path. via is the last link the
	// walk went through to get here, or empty.
	var walk func(path string, places []string, via string) error
	walk = func(path string, places []string, via string) error {
		list, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, e := range list {
			full := filepath.Join(path, e.Name())
			if via != "" {
				if behindLinks++; behindLinks > providerEntries {
					return fmt.Errorf("more than %d entries lie behind its links, the last of them %s: this is no plugin directory. Remove the link, or name the plugin directory itself", providerEntries, via)
				}
			}
			here := append(places[:len(places):len(places)], e.Name())
			binary := strings.HasPrefix(e.Name(), "terraform-provider-")
			switch {
			case e.IsDir():
				if err := walk(full, here, via); err != nil {
					return err
				}
			case e.Type().IsRegular():
				if binary {
					out = append(out, full)
				}
			default:
				// A link, of whatever kind the system has. Where it stands decides what it is.
				n := len(here)
				place := plugindir.Fits(here)              // one of the five directories of a provider's place
				platform := place && n == plugindir.Places // the last of them: the one the tools link
				inPackage := n > plugindir.Places && plugindir.Fits(here[:plugindir.Places])
				// A version and a platform by their names, and not at a provider's place: dir is
				// not the plugin directory, or the host is no name with a dot in it.
				stray := !place && !inPackage && n >= 2 && plugindir.Version(here[n-2]) && plugindir.Platform(here[n-1])
				if !binary && !place && !stray {
					continue
				}
				info, err := os.Stat(full) // through the link, to what it leads to
				switch {
				case leadsNowhere(err):
					if binary || platform {
						note(full + " is a link that leads nowhere, so what is installed there cannot be read. It is passed over")
					}
				case err != nil:
					if binary || platform {
						return err
					}
				case info.IsDir() && platform:
					if err := walk(full, here, full); err != nil {
						return err
					}
				case info.IsDir() && place:
					note(full + " is a link to a directory and is not followed. Terraform and OpenTofu do not follow it either: in a plugin directory, only the directory itself and a provider's platform directory may be links")
				case info.IsDir() && stray:
					note(full + " looks like a provider's platform directory, and it does not stand at a provider's place below " + dir + ": host, namespace, name, version, platform, where the host is a name with a dot in it. It is not followed. If " + dir + " is not the plugin directory, name the plugin directory itself with --providers (such as .terraform/providers)")
				case info.Mode().IsRegular() && binary:
					out = append(out, full)
				}
			}
		}
		return nil
	}
	via := ""
	if !named.IsDir() {
		via = dir // the directory that was named is a link itself: what it leads to is counted
	}
	if err := walk(dir, nil, via); err != nil {
		return nil, err
	}
	return out, nil
}

// leadsNowhere reports whether a link could not be followed because there is nothing where it
// points: the target is gone, a directory on the way to it is a file now, or the link leads to
// itself.
func leadsNowhere(err error) bool {
	// What Windows says of a link that leads to itself (ERROR_CANT_RESOLVE_FILENAME).
	const cannotResolve = syscall.Errno(1921)
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) || errors.Is(err, cannotResolve)
}

// inAComment makes a text fit for one line of comment in YAML: it holds nothing that would end
// the line early, and nothing the reader of manifests refuses. A manifest's origin is a file's
// path, and a file can be named anything.
func inAComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 || r == 0xFEFF {
			return '?'
		}
		return r
	}, s)
}

// derive reads the plan and derives the report.
func (c *common) derive(planPath string) (*derive.Report, error) {
	if c.tool != "terraform" && c.tool != "opentofu" {
		return nil, exitCode{exitUsage, fmt.Sprintf("--tool %q: want terraform or opentofu", c.tool)}
	}
	r, closeFn, err := openInput(planPath)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	p, err := plan.Parse(r, c.tool, !c.changesOnly)
	if err != nil {
		return nil, err
	}
	vendor, err := c.vendor()
	if err != nil {
		return nil, err
	}
	// Only the declarations of the plan's own types are needed.
	types := make([]string, 0, len(p.Changes))
	for _, ch := range p.Changes {
		types = append(types, ch.Type)
	}
	reg, err := registry.Load(registry.Options{NoCatalog: c.noCatalog, UserDirs: c.manifests, Vendor: vendor, Types: types})
	if err != nil {
		return nil, err
	}
	return derive.Derive(p, reg), nil
}

// parseArgs parses flags that may come before or after positional arguments. Everything after
// a "--" is positional and passed on untouched (upds exec ... -- terraform apply -auto-approve).
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var tail []string
	for i, a := range args {
		if a == "--" {
			args, tail = args[:i], args[i+1:]
			break
		}
	}
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return append(positional, tail...), nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func openInput(path string) (io.Reader, func(), error) {
	if path == "-" {
		return os.Stdin, func() {}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { f.Close() }, nil
}

// writeOutput writes to a file, or to stdout when path is empty.
func writeOutput(path string, stdout io.Writer, write func(io.Writer) error) error {
	if path == "" {
		return write(stdout)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdPermissions(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("permissions", flag.ContinueOnError)
	var c common
	c.register(fs)
	format := fs.String("format", "markdown", "markdown (a pull-request comment) or json")
	output := fs.String("o", "", "write the report to this file instead of stdout")
	jsonOut := fs.String("json-out", "", "also write the JSON report here (keep it as the next --baseline)")
	baseline := fs.String("baseline", "", "JSON report of the last approved change: show what is new")
	title := fs.String("title", "", "heading of the Markdown report")
	failClosed := fs.Bool("fail-closed", false, "exit 3 if a planned resource has no declaration or an incomplete one")
	failRisk := fs.Bool("fail-on-risk", false, "exit 4 if the change needs a risky permission: one that can widen access, act as another identity or read secrets, or that its manifest marks as sensitive")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) != 1 {
		return exitCode{exitUsage, "permissions: give one plan JSON file (or - for stdin)"}
	}
	rep, err := c.derive(pos[0])
	if err != nil {
		return err
	}
	var base report.Baseline
	if *baseline != "" {
		f, err := os.Open(*baseline)
		if err != nil {
			return err
		}
		base, err = report.ReadBaseline(f)
		f.Close()
		if err != nil {
			return err
		}
	}
	doc := report.Build(rep, report.Meta{Version: version, Title: *title, Catalog: registry.CatalogInfo()}, base)
	switch *format {
	case "markdown", "md":
		err = writeOutput(*output, stdout, func(w io.Writer) error { return report.WriteMarkdown(w, doc) })
	case "json":
		err = writeOutput(*output, stdout, func(w io.Writer) error { return report.WriteJSON(w, doc) })
	default:
		return exitCode{exitUsage, fmt.Sprintf("--format %q: want markdown or json", *format)}
	}
	if err != nil {
		return err
	}
	if *jsonOut != "" {
		if err := writeOutput(*jsonOut, stdout, func(w io.Writer) error { return report.WriteJSON(w, doc) }); err != nil {
			return err
		}
	}
	if *failClosed && (len(doc.Missing) > 0 || len(doc.Incomplete) > 0) {
		return exitCode{exitIncomplete, fmt.Sprintf("%d resource(s) without a declaration and %d with an incomplete one (--fail-closed)", len(doc.Missing), len(doc.Incomplete))}
	}
	if *failClosed && len(doc.UndeclaredData) > 0 {
		// Not what --fail-closed stops on: nothing is asked for a data source with no
		// declaration, so the set is not too wide. It may be too small, and that is said.
		fmt.Fprintf(os.Stderr, "upds: --fail-closed does not stop on data sources with no declaration. The apply reads %s, and is refused the call if one of them makes any\n", strings.Join(doc.UndeclaredData, ", "))
	}
	if *failRisk && doc.Summary.Risky > 0 {
		return exitCode{exitRisky, fmt.Sprintf("%d risky permission(s): they can widen access, act as another identity or read secrets, or their manifest marks them as sensitive (--fail-on-risk)", doc.Summary.Risky)}
	}
	return nil
}

func cmdRole(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("role", flag.ContinueOnError)
	var c common
	c.register(fs)
	platform := fs.String("platform", "", "gcp, aws or kubernetes (default: the only platform the plan touches)")
	identity := fs.String("identity", "apply", "apply: everything the apply needs; plan: only the refresh reads a read-only plan identity needs")
	format := fs.String("format", "", "gcp: yaml (default), json or terraform; aws: json; kubernetes: yaml (default) or json")
	title := fs.String("title", "", "role title (gcp)")
	roleID := fs.String("role-id", "upds_deployer", "custom role id (gcp, terraform format); on kubernetes the name of the roles, with dashes for underscores")
	expires := fs.String("expires", "", "aws: make the policy stop working after a duration (1h) or at an RFC 3339 time")
	compress := fs.Bool("compress-reads", false, "aws: replace read-only actions with Get*/List*/Describe* to fit a size limit")
	maxSize := fs.Int("max-size", policy.AWSManagedPolicyLimit, "aws: refuse a policy longer than this (6144 managed, 2048 session)")
	output := fs.String("o", "", "write to this file instead of stdout")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) != 1 {
		return exitCode{exitUsage, "role: give one plan JSON file (or - for stdin)"}
	}
	rep, err := c.derive(pos[0])
	if err != nil {
		return err
	}
	if len(rep.Missing) > 0 {
		fmt.Fprintf(os.Stderr, "upds: warning: %d resource(s) have no declaration, the role cannot cover them\n", len(rep.Missing))
	}
	var set derive.Set
	switch *identity {
	case "apply":
		set = rep.Permissions(false)
	case "plan":
		set = rep.ReadPermissions()
	default:
		return exitCode{exitUsage, fmt.Sprintf("--identity %q: want apply or plan", *identity)}
	}
	p, err := pickPlatform(*platform, set)
	if err != nil {
		return err
	}
	if *title == "" {
		*title = "upds " + *identity + " identity"
	}
	desc := fmt.Sprintf("Generated by upds %s from %s on %s", version, pos[0], time.Now().UTC().Format("2006-01-02"))
	var out string
	switch p {
	case "gcp":
		out, err = renderGCP(set[p], *title, desc, *format, *roleID)
	case "aws":
		out, err = renderAWS(set[p], *format, *expires, *compress, *maxSize)
	case "kubernetes":
		out, err = renderKubernetes(set[p], strings.ReplaceAll(*roleID, "_", "-"), *format)
	default:
		return fmt.Errorf("rendering a %s role is not supported yet", p)
	}
	if err != nil {
		return err
	}
	return writeOutput(*output, stdout, func(w io.Writer) error { _, err := io.WriteString(w, out); return err })
}

func pickPlatform(want string, set derive.Set) (string, error) {
	if want != "" {
		if len(set[want]) == 0 {
			return "", fmt.Errorf("the plan needs no %s permissions", want)
		}
		return want, nil
	}
	var ps []string
	for p := range set {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	switch len(ps) {
	case 0:
		return "", fmt.Errorf("the plan needs no permissions")
	case 1:
		return ps[0], nil
	}
	return "", exitCode{exitUsage, fmt.Sprintf("the plan touches %s: choose one with --platform", strings.Join(ps, " and "))}
}

func renderGCP(perms []string, title, desc, format, roleID string) (string, error) {
	role, warnings, err := policy.NewGCPRole(perms, title, desc)
	if err != nil {
		return "", err
	}
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "upds: warning:", w)
	}
	switch format {
	case "", "yaml":
		return role.YAML(), nil
	case "json":
		return role.JSON()
	case "terraform", "tf":
		if !policy.ValidRoleID(roleID) {
			return "", exitCode{exitUsage, fmt.Sprintf("--role-id %q: 3-64 letters, digits, _ or .", roleID)}
		}
		return role.Terraform("upds", roleID), nil
	}
	return "", exitCode{exitUsage, fmt.Sprintf("--format %q: want yaml, json or terraform", format)}
}

func renderAWS(actions []string, format, expires string, compress bool, maxSize int) (string, error) {
	if format != "" && format != "json" {
		return "", exitCode{exitUsage, fmt.Sprintf("--format %q: AWS policies are json", format)}
	}
	opts := policy.AWSOptions{CompressReads: compress}
	if expires != "" {
		t, err := parseExpiry(expires, time.Now())
		if err != nil {
			return "", exitCode{exitUsage, err.Error()}
		}
		opts.Expires = t
	}
	pol, widened, err := policy.NewAWSPolicy(actions, opts)
	if err != nil {
		return "", err
	}
	if len(widened) > 0 {
		fmt.Fprintf(os.Stderr, "upds: --compress-reads widened %d read-only actions to service wildcards\n", len(widened))
	}
	if size := pol.Size(); size > maxSize {
		hint := " Try --compress-reads."
		if compress {
			hint = " Split the change or grant it as several managed policies."
		}
		return "", fmt.Errorf("policy is %d characters, over the limit of %d.%s", size, maxSize, hint)
	}
	return pol.JSON()
}

// parseExpiry accepts a duration from now (1h, 30m) or an RFC 3339 time.
func parseExpiry(v string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(v); err == nil {
		if d <= 0 || d > 12*time.Hour {
			return time.Time{}, fmt.Errorf("--expires %s: between 1s and 12h", v)
		}
		return now.Add(d), nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("--expires %q: a duration (1h) or an RFC 3339 time", v)
	}
	if !t.After(now) {
		return time.Time{}, fmt.Errorf("--expires %s is in the past", v)
	}
	return t, nil
}

func cmdExplain(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	tool := fs.String("tool", "terraform", "IaC tool whose type name is given")
	format := fs.String("format", "yaml", "yaml or json")
	var dirs listFlag
	fs.Var(&dirs, "manifests", "directory of extra UPDS manifests (repeatable)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if len(pos) != 1 {
		return exitCode{exitUsage, "explain: give one resource type, e.g. google_pubsub_topic"}
	}
	reg, err := registry.Load(registry.Options{UserDirs: dirs})
	if err != nil {
		return err
	}
	m := reg.Lookup(*tool, pos[0])
	if m == nil {
		return exitCode{1, fmt.Sprintf("no declaration for %s type %s", *tool, pos[0])}
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(m)
	case "yaml":
		// Written so that it can be saved and read back: the reader of manifests refuses a word
		// that readers of YAML do not all read alike, unless it stands in quotes.
		raw, err := manifest.YAML(m)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "# %s\n", inAComment(m.Origin))
		_, err = stdout.Write(raw)
		return err
	}
	return exitCode{exitUsage, fmt.Sprintf("--format %q: want yaml or json", *format)}
}

func cmdCatalog(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("catalog", flag.ContinueOnError)
	if _, err := parseArgs(fs, args); err != nil {
		return exitCode{exitUsage, ""}
	}
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		return err
	}
	// One line per provider: a platform can have more than one (hashicorp/aws and
	// hashicorp/awscc both manage AWS).
	type stats struct{ types, complete, gaps, hybrid int }
	per := map[string]*stats{}
	for _, m := range reg.Manifests() {
		key := m.Platform
		if m.Provider != nil && m.Provider.Name != "" {
			key = m.Provider.Name
		}
		s := per[key]
		if s == nil {
			s = &stats{}
			per[key] = s
		}
		s.types++
		if len(m.Gaps) > 0 {
			s.gaps++
		} else {
			s.complete++
		}
		if m.Provenance.Method == manifest.MethodHybrid {
			s.hybrid++
		}
	}
	// What each generated catalog was built from, by the provider it names.
	built := map[string]string{}
	for _, line := range registry.CatalogInfo() {
		provider, _, _ := strings.Cut(line, " ")
		built[provider] = strings.TrimPrefix(line, provider+" ")
	}
	var providers []string
	for p := range per {
		providers = append(providers, p)
	}
	sort.Strings(providers)
	for _, p := range providers {
		s := per[p]
		fmt.Fprintf(stdout, "%-22s %5d types: %d fully declared, %d with gaps, %d refined by curated manifests", p, s.types, s.complete, s.gaps, s.hybrid)
		if built[p] != "" {
			fmt.Fprintf(stdout, " (catalog of %s)", built[p])
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

func cmdValidate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	var ms []*manifest.Manifest
	if len(pos) == 0 {
		reg, err := registry.Load(registry.Options{})
		if err != nil {
			return err
		}
		ms = reg.Manifests()
	}
	for _, dir := range pos {
		loaded, err := manifest.LoadDir(os.DirFS(dir), ".")
		if err != nil {
			return err
		}
		ms = append(ms, loaded...)
	}
	bad := 0
	for _, m := range ms {
		if errs := manifest.Validate(m); len(errs) > 0 {
			bad++
			fmt.Fprintf(stdout, "ERR %s (%s)\n", m.Resource, m.Origin)
			for _, e := range errs {
				fmt.Fprintf(stdout, "    %s\n", e)
			}
		}
	}
	fmt.Fprintf(stdout, "%d manifests, %d with errors\n", len(ms), bad)
	if bad > 0 {
		return exitCode{1, ""}
	}
	return nil
}

// cmdBundle packs a provider's manifests into the bundle it embeds in its binary.
func cmdBundle(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	out := fs.String("o", "upds.bundle", "output file, embedded by the provider with go:embed")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 {
		return exitCode{exitUsage, "bundle: upds bundle <manifest dir> [-o upds.bundle]"}
	}
	b, err := sdk.Pack(os.DirFS(pos[0]), ".")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s (%d bytes)\n", *out, len(b))
	return nil
}

// renderKubernetes writes the roles that grant exactly the permissions: a Role for each
// namespace and a ClusterRole for what is not in one.
func renderKubernetes(perms []string, name, format string) (string, error) {
	roles, err := kube.Roles(perms)
	if err != nil {
		return "", err
	}
	objects, err := kube.RoleObjects(name, roles)
	if err != nil {
		return "", err
	}
	switch format {
	case "", "yaml":
		var b strings.Builder
		for i, o := range objects {
			if i > 0 {
				b.WriteString("---\n")
			}
			raw, err := yaml.Marshal(o)
			if err != nil {
				return "", err
			}
			b.Write(raw)
		}
		return b.String(), nil
	case "json":
		raw, err := json.MarshalIndent(map[string]any{"apiVersion": "v1", "kind": "List", "items": objects}, "", "  ")
		if err != nil {
			return "", err
		}
		return string(raw) + "\n", nil
	}
	return "", exitCode{exitUsage, fmt.Sprintf("--format %q: kubernetes roles are written as yaml or json", format)}
}

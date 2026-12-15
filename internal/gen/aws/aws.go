// Package aws generates UPDS manifests for the Terraform AWS provider.
//
// It does not trace the provider itself: AWS's IAM Policy Autopilot (Apache-2.0) already traces
// every create, read, update and delete handler of terraform-provider-aws to the SDK operations
// it calls, and regenerates that model weekly. This generator turns the model into UPDS manifests:
// each operation is mapped to the IAM actions it authorizes through the AWS Service Reference, the
// provider's tagging interceptor and forward-access (FAS) calls are added, and risky actions are
// marked from the reference's annotations.
package aws

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// Options configure one generator run.
type Options struct {
	AutopilotRef string // awslabs/iam-policy-autopilot commit
	CacheDir     string
	Generated    string // YYYY-MM-DD
}

// Result is the catalog and its coverage.
type Result struct {
	Manifests []*manifest.Manifest
	Coverage  Coverage
}

// Coverage counts what the catalog explains.
type Coverage struct {
	Provider        string         `json:"provider"`
	ProviderVersion string         `json:"provider_version"`
	AutopilotRef    string         `json:"autopilot_ref"`
	Generated       string         `json:"generated"`
	Types           int            `json:"types"`
	TypesComplete   int            `json:"types_complete"`
	TypesWithGaps   int            `json:"types_with_gaps"`
	Operations      int            `json:"operations"`
	OperationsBy    map[string]int `json:"operations_by_permission_source"`
	GapReasons      map[string]int `json:"gap_reasons"`
}

const autopilotBase = "https://raw.githubusercontent.com/awslabs/iam-policy-autopilot/"
const autopilotConfig = "iam-policy-autopilot-policy-generation/resources/config/"

// fasServices are the operation-fas-maps files in the Autopilot repository.
var fasServices = []string{"dynamodb", "ecr", "events", "kinesis", "logs", "redshift-data", "s3", "secretsmanager", "sns", "sqs", "ssm"}

type crudEntry struct {
	ResourceType string `json:"resource_type"`
	Create       string `json:"create"`
	Read         string `json:"read"`
	Update       string `json:"update"`
	Delete       string `json:"delete"`
	Tags         *struct {
		ResourceType     string `json:"resource_type"`
		ListTagsSymbol   string `json:"list_tags_symbol"`
		UpdateTagsSymbol string `json:"update_tags_symbol"`
	} `json:"tags"`
}

type sdkOp struct {
	Service   string `json:"service"`
	Operation string `json:"operation"`
}

type model struct {
	Version      string `json:"version"`
	CallPatterns []struct {
		ModulePath    string  `json:"module_path"`
		ClassName     *string `json:"class_name"`
		FunctionName  string  `json:"function_name"`
		SDKOperations []sdkOp `json:"sdk_operations"`
	} `json:"call_patterns"`
}

type serviceConfig struct {
	RenameActions map[string]string `json:"RenameServicesOperationActionMap"`
}

// Generate builds one manifest per Terraform AWS resource type.
func Generate(opts Options) (*Result, error) {
	if opts.Generated == "" {
		opts.Generated = time.Now().UTC().Format("2006-01-02")
	}
	var crud []crudEntry
	var mdl model
	var cfg serviceConfig
	for name, into := range map[string]any{
		"terraform/terraform-crud-map.json": &crud,
		"terraform/terraform-model.json":    &mdl,
		"service-configuration.json":        &cfg,
	} {
		if err := fetchJSON(opts, autopilotBase+opts.AutopilotRef+"/"+autopilotConfig+name,
			filepath.Join("autopilot", opts.AutopilotRef, name), into); err != nil {
			return nil, err
		}
	}
	fas := map[string][]sdkOp{} // "service:Operation" -> downstream operations
	for _, svc := range fasServices {
		var f struct {
			Name       string `json:"Name"`
			Operations []struct {
				Name          string `json:"Name"`
				FasOperations []struct {
					Operation string `json:"Operation"`
					Service   string `json:"Service"`
				} `json:"FasOperations"`
			} `json:"Operations"`
		}
		name := "operation-fas-maps/" + svc + ".json"
		if err := fetchJSON(opts, autopilotBase+opts.AutopilotRef+"/"+autopilotConfig+name,
			filepath.Join("autopilot", opts.AutopilotRef, name), &f); err != nil {
			return nil, err
		}
		for _, op := range f.Operations {
			for _, d := range op.FasOperations {
				fas[svc+":"+op.Name] = append(fas[svc+":"+op.Name], sdkOp{Service: d.Service, Operation: d.Operation})
			}
		}
	}
	ref, err := loadServiceReference(opts)
	if err != nil {
		return nil, err
	}
	patterns := map[string][]sdkOp{}
	for _, cp := range mdl.CallPatterns {
		class := ""
		if cp.ClassName != nil {
			class = *cp.ClassName
		}
		patterns[cp.ModulePath+"|"+class+"|"+cp.FunctionName] = cp.SDKOperations
	}
	g := &generator{opts: opts, ref: ref, patterns: patterns, fas: fas, rename: cfg.RenameActions, version: mdl.Version}
	res := &Result{Coverage: Coverage{Provider: "hashicorp/aws", ProviderVersion: mdl.Version, AutopilotRef: opts.AutopilotRef,
		Generated: opts.Generated, OperationsBy: map[string]int{}, GapReasons: map[string]int{}}}
	sort.Slice(crud, func(i, j int) bool { return crud[i].ResourceType < crud[j].ResourceType })
	for _, e := range crud {
		m := g.manifest(e, &res.Coverage)
		res.Manifests = append(res.Manifests, m)
		res.Coverage.Types++
		if len(m.Gaps) > 0 {
			res.Coverage.TypesWithGaps++
		} else {
			res.Coverage.TypesComplete++
		}
	}
	return res, nil
}

type generator struct {
	opts     Options
	ref      *serviceRef
	patterns map[string][]sdkOp
	fas      map[string][]sdkOp
	rename   map[string]string
	version  string
}

func (g *generator) manifest(e crudEntry, cov *Coverage) *manifest.Manifest {
	module, _, _ := parseSymbol(firstNonEmpty(e.Create, e.Read, e.Update, e.Delete))
	m := &manifest.Manifest{
		UPDS:            manifest.Version,
		Resource:        resourceID(e.ResourceType, module),
		Platform:        "aws",
		PermissionModel: "aws-iam",
		Aliases:         map[string][]string{"terraform": {e.ResourceType}, "opentofu": {e.ResourceType}},
		Provider: &manifest.Provider{Name: "hashicorp/aws", IaC: "terraform",
			Source: "registry.terraform.io/hashicorp/aws", Versions: g.version},
		Actions: map[string]*manifest.Action{},
		Provenance: manifest.Provenance{
			Method:    manifest.MethodGenerated,
			Generator: "upds-gen aws",
			Sources: []string{
				"awslabs/iam-policy-autopilot@" + short(g.opts.AutopilotRef) + " Terraform model (Apache-2.0), traced from terraform-provider-aws " + g.version,
				"AWS Service Reference (" + g.opts.Generated + ")",
			},
			LastReviewed: g.opts.Generated,
		},
	}
	gapSeen := map[string]bool{}
	addGap := func(reason, detail string) {
		key := reason + ": " + detail
		if !gapSeen[key] {
			gapSeen[key] = true
			m.Gaps = append(m.Gaps, key)
			cov.GapReasons[reason]++
		}
	}
	slots := map[string]string{"create": e.Create, "read": e.Read, "update": e.Update, "delete": e.Delete}
	for _, action := range []string{"create", "read", "update", "delete"} {
		symbols := []string{}
		if slots[action] != "" && !isNoop(slots[action]) {
			symbols = append(symbols, slots[action])
		}
		// The provider's tagging interceptor wraps the handlers: reads list tags, creates and
		// updates write them and read them back, deletes do not touch them.
		if e.Tags != nil {
			switch action {
			case "read":
				symbols = append(symbols, e.Tags.ListTagsSymbol)
			case "create", "update":
				symbols = append(symbols, e.Tags.UpdateTagsSymbol, e.Tags.ListTagsSymbol)
			}
		}
		if len(symbols) == 0 {
			continue
		}
		act := &manifest.Action{}
		seen := map[string]bool{}
		for _, sym := range symbols {
			mod, class, fn := parseSymbol(sym)
			ops, ok := g.patterns[mod+"|"+class+"|"+fn]
			if !ok {
				addGap("handler not in the model", action+" "+sym[strings.LastIndex(sym, "/")+1:])
				continue
			}
			if e.Tags != nil && e.Tags.ResourceType != "" && (fn == "ListTags" || fn == "UpdateTags") {
				ops = tagArm(ops, e.Tags.ResourceType)
			}
			for _, op := range ops {
				for _, o := range g.operations(op, sym, action, addGap, cov) {
					if !seen[o.Call] {
						seen[o.Call] = true
						act.Operations = append(act.Operations, o)
					}
				}
			}
		}
		if len(act.Operations) > 0 {
			m.Actions[action] = act
		}
	}
	if len(m.Actions) == 0 && len(m.Gaps) == 0 {
		addGap("no operations", "the model lists no SDK calls for this type")
	}
	m.Risk = g.riskOf(m)
	return m
}

// operations maps one SDK operation (and the calls a service makes on the caller's behalf) to
// manifest operations.
func (g *generator) operations(op sdkOp, sym, action string, addGap func(string, string), cov *Coverage) []*manifest.Operation {
	prefix := g.iamPrefix(op.Service)
	call := prefix + ":" + op.Operation
	actions, source := g.ref.actionsFor(op.Service, prefix, op.Operation)
	cov.Operations++
	cov.OperationsBy[source]++
	if source == "none" {
		addGap("no IAM action known for operation", call)
		return nil
	}
	evidence := sym[strings.LastIndex(sym, "/")+1:]
	out := []*manifest.Operation{{
		Call:             call,
		Permissions:      actions,
		Destructive:      action == "delete" && isDestructiveName(op.Operation),
		Evidence:         evidence,
		PermissionSource: source,
	}}
	for _, d := range g.fas[op.Service+":"+op.Operation] {
		dPrefix := g.iamPrefix(d.Service)
		dActions, dSource := g.ref.actionsFor(d.Service, dPrefix, d.Operation)
		if dSource == "none" {
			continue
		}
		out = append(out, &manifest.Operation{
			Call:             dPrefix + ":" + d.Operation,
			Purpose:          op.Service + " calls " + d.Service + " on the caller's behalf (forward access) during " + op.Operation + ", for example with a customer managed key",
			Permissions:      dActions,
			CrossService:     dPrefix != prefix,
			Evidence:         "forward access map, " + evidence,
			PermissionSource: dSource,
		})
	}
	return out
}

func (g *generator) iamPrefix(botocore string) string {
	if p, ok := g.rename[botocore]; ok {
		return p
	}
	return botocore
}

func (g *generator) riskOf(m *manifest.Manifest) *manifest.Risk {
	var sensitive []string
	for _, p := range m.AllPermissions() {
		if risk.Classify("aws", p) != "" || g.ref.permissionManagement[p] {
			sensitive = append(sensitive, p)
		}
	}
	var destructive []string
	if len(m.Operations("delete")) > 0 {
		destructive = []string{"delete"}
	}
	if len(sensitive) == 0 && len(destructive) == 0 {
		return nil
	}
	return &manifest.Risk{SensitivePermissions: sensitive, DestructiveActions: destructive}
}

// parseSymbol splits .../internal/service/s3.resourceBucketCreate and
// .../internal/service/appsync.(*apiResource).Create into module, class and function.
func parseSymbol(sym string) (module, class, fn string) {
	rest := sym[strings.LastIndex(sym, "/")+1:]
	module, rest, _ = strings.Cut(rest, ".")
	if strings.HasPrefix(rest, "(") {
		end := strings.Index(rest, ")")
		if end > 0 {
			class = strings.TrimPrefix(rest[1:end], "*")
			fn = strings.TrimPrefix(rest[end+1:], ".")
			return
		}
	}
	return module, "", rest
}

// resourceID: aws/<service package>/<type name without aws_ and the service prefix>.
func resourceID(tfType, module string) string {
	rest := strings.TrimPrefix(tfType, "aws_")
	rest = strings.TrimPrefix(rest, module+"_")
	if module == "" {
		module = "unknown"
	}
	return "aws/" + module + "/" + strings.ReplaceAll(rest, "_", "-")
}

// tagArm keeps the tag operations of one resource kind: a service's ListTags switches on the
// resource type (ListRoleTags for a role, GetBucketTagging for a bucket).
func tagArm(ops []sdkOp, resourceType string) []sdkOp {
	var out []sdkOp
	for _, op := range ops {
		if strings.Contains(op.Operation, resourceType) {
			out = append(out, op)
		}
	}
	if len(out) == 0 {
		return ops
	}
	return out
}

// isNoop recognises the SDK's do-nothing handlers (schema.Noop, schema.NoopContext).
func isNoop(sym string) bool {
	return strings.HasSuffix(sym, "schema.NoopContext") || strings.HasSuffix(sym, "schema.Noop")
}

func isDestructiveName(op string) bool {
	return strings.HasPrefix(op, "Delete") || strings.HasPrefix(op, "Terminate") || strings.HasPrefix(op, "Remove") || strings.HasPrefix(op, "Deregister")
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func short(ref string) string {
	if len(ref) > 12 {
		return ref[:12]
	}
	return ref
}

// fetchJSON reads a cached download, fetching it once.
func fetchJSON(opts Options, url, cacheName string, into any) error {
	path := filepath.Join(opts.CacheDir, cacheName)
	b, err := os.ReadFile(path)
	if err != nil {
		b, err = download(url)
		if err != nil {
			return err
		}
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return err
		}
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("%s: %w", cacheName, err)
	}
	return nil
}

var httpClient = &http.Client{Timeout: 120 * time.Second}

func download(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "upds-gen/1 (+https://github.com/Eric-Jalal/upds)")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 128<<20))
}

// parallel runs f over items with a small number of workers and returns the first error.
func parallel(items []string, workers int, f func(string) error) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first error
	sem := make(chan struct{}, workers)
	for _, it := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func(it string) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := f(it); err != nil {
				mu.Lock()
				if first == nil {
					first = err
				}
				mu.Unlock()
			}
		}(it)
	}
	wg.Wait()
	return first
}

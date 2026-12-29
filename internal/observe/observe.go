// Package observe reads Terraform provider debug logs and lists the API calls a provider made.
//
// Debug logs hold request bodies and headers, which can contain secrets. This package reads only
// the HTTP method, path and host (Google) or the service, operation, phase and resource type
// (AWS), and never stores or prints anything else.
package observe

import (
	"bufio"
	"io"
	"regexp"
	"strings"
)

// Observation is one API request.
type Observation struct {
	Platform string   `json:"platform"`          // aws | gcp
	Call     string   `json:"call,omitempty"`    // aws: prefix:Operation; gcp: filled by Resolve
	Verb     string   `json:"verb,omitempty"`    // gcp
	Host     string   `json:"host,omitempty"`    // gcp
	Path     string   `json:"path,omitempty"`    // gcp, without the query string
	Phase    string   `json:"phase,omitempty"`   // aws: read | plan | apply
	Type     string   `json:"type,omitempty"`    // aws: Terraform resource type
	Methods  []string `json:"methods,omitempty"` // gcp: candidate API methods
}

var (
	timestamp   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}`)
	keyValue    = regexp.MustCompile(`(\S+?)=("(?:[^"\\]|\\.)*"|\S+)`)
	requestLine = regexp.MustCompile(`: (GET|POST|PUT|PATCH|DELETE) (/\S*) HTTP/[\d.]+\s*$`)
	hostLine    = regexp.MustCompile(`: Host: (\S+)\s*$`)
	credScope   = regexp.MustCompile(`Credential=[^/\s]+/\d{8}/[^/\s]+/([a-z0-9-]+)/aws4_request`)
)

// phases maps the provider RPC to the lifecycle phase it belongs to.
var phases = map[string]string{"ReadResource": "read", "PlanResourceChange": "plan", "ApplyResourceChange": "apply", "ReadDataSource": "data"}

// signingAliases are SigV4 signing names that differ from the IAM prefix.
// Cloud Control signs as cloudcontrolapi, its SDK client is named CloudControl, and its IAM
// actions carry the cloudformation prefix (not yet checked against a real debug log of the awscc
// provider).
var signingAliases = map[string]string{"monitoring": "cloudwatch", "email": "ses", "elasticfilesystem": "elasticfilesystem",
	"cloudcontrolapi": "cloudformation", "cloudcontrol": "cloudformation"}

// providerCalls are requests the provider makes for itself, not for a resource.
var providerCalls = map[string]bool{"ConfigureProvider": true, "ValidateProviderConfig": true, "GetProviderSchema": true}

const maxRecord = 1 << 20

// Parse reads a debug log (TF_LOG=DEBUG, or TF_LOG_PROVIDER=debug for AWS).
func Parse(r io.Reader) ([]Observation, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	var out []Observation
	var record strings.Builder
	var pending *Observation // a Google request whose Host line has not come yet
	flush := func() {
		line := record.String()
		record.Reset()
		if line == "" {
			return
		}
		if o, ok := parseAWS(line); ok {
			out = append(out, o)
			return
		}
		if m := requestLine.FindStringSubmatch(line); m != nil && strings.Contains(line, "provider.terraform-provider-google") {
			path := m[2]
			if i := strings.IndexByte(path, '?'); i >= 0 {
				path = path[:i]
			}
			out = append(out, Observation{Platform: "gcp", Verb: m[1], Path: path})
			pending = &out[len(out)-1]
			return
		}
		if pending != nil {
			if m := hostLine.FindStringSubmatch(line); m != nil {
				pending.Host = m[1]
				pending = nil
			}
		}
	}
	for sc.Scan() {
		line := sc.Text()
		if timestamp.MatchString(line) {
			flush()
		}
		if record.Len()+len(line) < maxRecord {
			if record.Len() > 0 {
				record.WriteByte(' ')
			}
			record.WriteString(line)
		}
	}
	flush()
	return out, sc.Err()
}

func parseAWS(line string) (Observation, bool) {
	if !strings.Contains(line, "HTTP Request Sent") {
		return Observation{}, false
	}
	kv := map[string]string{}
	for _, m := range keyValue.FindAllStringSubmatch(line, -1) {
		switch m[1] {
		case "rpc.service", "rpc.method", "tf_rpc", "tf_resource_type":
			kv[m[1]] = strings.Trim(m[2], `"`)
		}
	}
	if providerCalls[kv["tf_rpc"]] || kv["rpc.method"] == "" {
		return Observation{}, false
	}
	prefix := strings.ToLower(strings.ReplaceAll(kv["rpc.service"], " ", ""))
	if m := credScope.FindStringSubmatch(line); m != nil {
		prefix = m[1]
	}
	if alias, ok := signingAliases[prefix]; ok {
		prefix = alias
	}
	if prefix == "" {
		return Observation{}, false
	}
	phase := phases[kv["tf_rpc"]]
	if phase == "" {
		phase = kv["tf_rpc"]
	}
	return Observation{Platform: "aws", Call: prefix + ":" + kv["rpc.method"], Phase: phase, Type: kv["tf_resource_type"]}, true
}

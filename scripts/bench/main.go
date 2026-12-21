// Command bench measures how long upds takes to derive the permissions of plans of growing size.
//
// It repeats the resource changes of a real plan under new names, so a plan of any size keeps
// realistic resources, and times the whole command: process start, loading the built-in catalogs,
// reading the plan, the derivation and the JSON report.
//
//	go build -o upds ./cmd/upds
//	go run ./scripts/bench -upds ./upds
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func main() {
	bin := flag.String("upds", "./upds", "the upds binary to measure")
	base := flag.String("plan", "examples/aws-localstack/plan-create.json", "the plan whose resource changes are repeated")
	copies := flag.String("copies", "1,15,143,1429", "how many times to repeat the plan, one row per number")
	runs := flag.Int("runs", 5, "runs per size; the median is reported")
	flag.Parse()
	if err := run(*bin, *base, *copies, *runs); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

func run(bin, base, copies string, runs int) error {
	if runs < 1 {
		return fmt.Errorf("-runs %d: want at least 1", runs)
	}
	raw, err := os.ReadFile(base)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "upds-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	fmt.Println("| Resource changes | Plan JSON | Permissions | Median time |")
	fmt.Println("|---|---|---|---|")
	for _, field := range strings.Split(copies, ",") {
		k, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || k < 1 {
			return fmt.Errorf("-copies %q: want positive whole numbers", field)
		}
		plan, changes, err := repeat(raw, k)
		if err != nil {
			return err
		}
		path := filepath.Join(dir, fmt.Sprintf("plan-%d.json", changes))
		if err := os.WriteFile(path, plan, 0o600); err != nil {
			return err
		}
		times := make([]time.Duration, 0, runs)
		permissions := 0
		for i := 0; i < runs; i++ {
			took, n, err := measure(bin, path)
			if err != nil {
				return err
			}
			times = append(times, took)
			permissions = n
		}
		sort.Slice(times, func(a, b int) bool { return times[a] < times[b] })
		fmt.Printf("| %d | %s | %d | %s |\n", changes, size(len(plan)), permissions, seconds(times[len(times)/2]))
	}
	return nil
}

// repeat returns the plan with every resource k times, each copy under its own name, and the
// number of resource changes it then holds. Resources inside modules are repeated inside their
// module, in the changes, the configuration and the planned values alike, so every copy still
// finds its configuration.
func repeat(raw []byte, k int) ([]byte, int, error) {
	var plan map[string]any
	if err := json.Unmarshal(raw, &plan); err != nil {
		return nil, 0, err
	}
	changes, ok := plan["resource_changes"].([]any)
	if !ok || len(changes) == 0 {
		return nil, 0, fmt.Errorf("the plan has no resource_changes")
	}
	plan["resource_changes"] = copiesOf(changes, k)
	for _, key := range []string{"configuration", "planned_values"} {
		if section, ok := plan[key].(map[string]any); ok {
			repeatModule(section["root_module"], k)
		}
	}
	out, err := json.Marshal(plan)
	return out, len(changes) * k, err
}

// repeatModule repeats the resources of a module and of every module below it. The
// configuration nests modules under module_calls, the planned values under child_modules.
func repeatModule(m any, k int) {
	module, ok := m.(map[string]any)
	if !ok {
		return
	}
	if resources, ok := module["resources"].([]any); ok {
		module["resources"] = copiesOf(resources, k)
	}
	if calls, ok := module["module_calls"].(map[string]any); ok {
		for _, call := range calls {
			if c, ok := call.(map[string]any); ok {
				repeatModule(c["module"], k)
			}
		}
	}
	if children, ok := module["child_modules"].([]any); ok {
		for _, child := range children {
			repeatModule(child, k)
		}
	}
}

// copiesOf repeats a list of resource objects k times. Copy i gets the suffix _i on its name,
// in the name and in the address, so every copy is a resource of its own.
func copiesOf(resources []any, k int) []any {
	out := make([]any, 0, len(resources)*k)
	for i := 0; i < k; i++ {
		for _, r := range resources {
			src, ok := r.(map[string]any)
			if !ok {
				out = append(out, r)
				continue
			}
			dst := make(map[string]any, len(src))
			for key, value := range src {
				dst[key] = value
			}
			name, _ := src["name"].(string)
			kind, _ := src["type"].(string)
			address, _ := src["address"].(string)
			dst["name"] = fmt.Sprintf("%s_%d", name, i)
			dst["address"] = renamed(address, kind, name, i)
			out = append(out, dst)
		}
	}
	return out
}

// renamed gives the address of copy i of a resource: the same module path, data prefix and
// index, with the suffix _i on the resource's name.
func renamed(address, kind, name string, i int) string {
	own := kind + "." + name
	for at := strings.LastIndex(address, own); at >= 0; at = strings.LastIndex(address[:at], own) {
		rest := address[at+len(own):]
		if rest == "" || rest[0] == '[' {
			return fmt.Sprintf("%s%s_%d%s", address[:at], own, i, rest)
		}
	}
	return fmt.Sprintf("%s_%d", own, i)
}

// measure runs upds once on the plan and returns the wall time and the number of permissions
// the report names.
func measure(bin, plan string) (time.Duration, int, error) {
	cmd := exec.Command(bin, "permissions", plan, "--format", "json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	took := time.Since(start)
	if err != nil {
		return 0, 0, fmt.Errorf("%s permissions %s: %v: %s", bin, plan, err, strings.TrimSpace(stderr.String()))
	}
	var report struct {
		Summary struct {
			Permissions int `json:"permissions"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		return 0, 0, fmt.Errorf("the report of %s is not JSON: %v", plan, err)
	}
	return took, report.Summary.Permissions, nil
}

func size(bytes int) string {
	switch {
	case bytes >= 1_000_000:
		return fmt.Sprintf("%.1f MB", float64(bytes)/1e6)
	case bytes >= 1_000:
		return fmt.Sprintf("%.0f kB", float64(bytes)/1e3)
	}
	return fmt.Sprintf("%d B", bytes)
}

func seconds(d time.Duration) string {
	return fmt.Sprintf("%.2f s", d.Seconds())
}

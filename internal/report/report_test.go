package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/derive"
)

// A data source the apply reads that has no declaration asks for nothing. The report says so,
// in its JSON and in its Markdown, so that a read the apply is refused can be traced to it.
func TestTheReportNamesDataSourcesWithNoDeclaration(t *testing.T) {
	rep := &derive.Report{Tool: "terraform", UndeclaredData: []string{"example_zone", "example_image"}}
	doc := Build(rep, Meta{}, nil)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"data_sources_without_declaration":["example_zone","example_image"]`) {
		t.Errorf("the JSON report: %s", raw)
	}
	var b strings.Builder
	writeCoverage(&b, doc)
	for _, want := range []string{"2 data source types the apply reads have no permission declaration", "nothing is asked for them", "`example_zone`, `example_image`"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the Markdown report lacks %q:\n%s", want, b.String())
		}
	}
	// One of them, in the singular. And none: nothing is said.
	b.Reset()
	writeCoverage(&b, Build(&derive.Report{UndeclaredData: []string{"example_zone"}}, Meta{}, nil))
	if !strings.Contains(b.String(), "1 data source type the apply reads has no permission declaration") || !strings.Contains(b.String(), "nothing is asked for it") {
		t.Errorf("one data source:\n%s", b.String())
	}
	b.Reset()
	writeCoverage(&b, Build(&derive.Report{}, Meta{}, nil))
	if b.Len() != 0 {
		t.Errorf("a report with nothing to say about coverage says:\n%s", b.String())
	}
}

// A plan whose only entries are data sources left to the apply asks for their reads. The
// headline does not call that a plan with no changes.
func TestTheHeadlineNamesDataSourcesTheApplyReads(t *testing.T) {
	for line, counts := range map[string]map[string]int{
		"**2** data sources to read":                   {"read": 2},
		"**1** data source to read":                    {"read": 1},
		"**1** to create · **3** data sources to read": {"create": 1, "read": 3},
		"**1** to destroy":                             {"destroy": 1, "no-op": 4},
		"No resource changes (refresh only)":           {"no-op": 2},
	} {
		if got := changeLine(counts); got != line {
			t.Errorf("changeLine(%v) = %q, want %q", counts, got, line)
		}
	}
}

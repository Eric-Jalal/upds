package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The day Google's table was read is said in every refusal and on the approval page. It is the
// day the page was really read: today for a page fetched now, and for a page from a file the day
// that is given, which is never in the future.
func TestTheDayAPageWasRead(t *testing.T) {
	// Half past one at night in Helsinki, on the 21st. In UTC it is still the 20th.
	now := time.Date(2027, 1, 21, 1, 30, 0, 0, time.FixedZone("EET", 2*3600))
	for _, c := range []struct{ from, read, want, refused string }{
		{"", "", "2027-01-20", ""},
		{"", "2027-01-20", "2027-01-20", ""},
		{"", "2026-12-29", "", "today's date in UTC, 2027-01-20"},
		{"page.html", "", "", "with -from, give -read"},
		{"page.html", "2026-12-29", "2026-12-29", ""},
		{"page.html", "2027-01-20", "2027-01-20", ""},
		// East of Greenwich the day has turned before it has in UTC.
		{"page.html", "2027-01-21", "2027-01-21", ""},
		{"page.html", "2027-01-22", "", "has not come yet (today in UTC is 2027-01-20)"},
		{"page.html", "29.12.2026", "", "is no day"},
	} {
		got, err := readDay(c.from, c.read, now)
		if got != c.want || (err == nil) != (c.refused == "") || (err != nil && !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("from %q, read %q: %q, %v", c.from, c.read, got, err)
		}
	}
}

// The table is built into the grant code. A write that stops halfway leaves the last whole table
// where it was, and nothing half-written beside it.
func TestTheTableIsWrittenWhole(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "table.txt")
	if err := os.WriteFile(path, []byte("the last whole table\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	broken := errors.New("the disk is full")
	err := writeWhole(path, func(f *os.File) error {
		f.WriteString("half of a new ta")
		return broken
	})
	if !errors.Is(err, broken) {
		t.Fatalf("a write that stopped halfway: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "the last whole table\n" {
		t.Errorf("after a write that stopped halfway the table is %q", got)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("%d files are left in the folder", len(left))
	}
	if err := writeWhole(path, func(f *os.File) error { _, err := f.WriteString("a new whole table\n"); return err }); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "a new whole table\n" {
		t.Errorf("after a whole write the table is %q", got)
	}
	// The table is a file of the source tree: whoever builds from it has to be able to read it.
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the table's file mode: %v, %v", info.Mode().Perm(), err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("%d files are left in the folder", len(left))
	}
}

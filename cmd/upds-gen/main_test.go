package main

import (
	"strings"
	"testing"
	"time"
)

// The day Google's table was read is said in every refusal and on the approval page. It is the
// day the page was really read: today for a page fetched now, and for a page from a file the day
// that is given, which is never in the future.
func TestTheDayAPageWasRead(t *testing.T) {
	now := time.Date(2027, 1, 20, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct{ from, read, want, refused string }{
		{"", "", "2027-01-20", ""},
		{"", "2027-01-20", "2027-01-20", ""},
		{"", "2026-12-29", "", "was read today, 2027-01-20"},
		{"page.html", "", "", "with -from, give -read"},
		{"page.html", "2026-12-29", "2026-12-29", ""},
		{"page.html", "2027-01-20", "2027-01-20", ""},
		{"page.html", "2027-02-01", "", "has not come yet"},
		{"page.html", "29.12.2026", "", "is no day"},
	} {
		got, err := readDay(c.from, c.read, now)
		if got != c.want || (err == nil) != (c.refused == "") || (err != nil && !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("from %q, read %q: %q, %v", c.from, c.read, got, err)
		}
	}
}

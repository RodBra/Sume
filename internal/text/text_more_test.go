package text

import (
	"testing"
	"time"
)

func TestCleanRemovesScriptAndStyle(t *testing.T) {
	if Clean("a<script>alert(1)</script>b<style>.x{}</style>c", 100) != "a b c" {
		t.Errorf("Expected 'a b c', got '%s'", Clean("a<script>alert(1)</script>b<style>.x{}</style>c", 100))
	}
}
func TestCleanTagsAndEntities(t *testing.T) {
	if Clean("<p>Tom &amp; Jerry</p> <b>end</b>", 100) != "Tom & Jerry end" {
		t.Errorf("Expected 'Tom & Jerry end', got '%s'", Clean("<p>Tom &amp; Jerry</p> <b>end</b>", 100))
	}
}
func TestCleanTruncateRunes(t *testing.T) {
	testCases := []struct {
		input    string
		max      int
		expected string
	}{
		{"áéíóú", 2, "áé…"},
		{"abcdef", 3, "abc…"},
		{"short", 100, "short"},
	}
	for _, tc := range testCases {
		result := Clean(tc.input, tc.max)
		if result != tc.expected {
			t.Errorf("Expected '%s' for input '%s' and max %d, got '%s'", tc.expected, tc.input, tc.max, result)
		}
	}
}
func TestCleanEmpty(t *testing.T) {
	if Clean("", 10) != "" {
		t.Errorf("Expected '', got '%s'", Clean("", 10))
	}
}
func TestSafeURL(t *testing.T) {
	testCases := []struct {
		in       string
		expected string
	}{
		{"https://a.com/x", "https://a.com/x"},
		{" http://a.com ", "http://a.com"},
		{"ftp://a.com", ""},
		{"javascript:alert(1)", ""},
		{"https://a.com/ b", ""},
		{"https://a.com/<x>", ""},
		{"", ""},
	}
	for _, tc := range testCases {
		t.Run(tc.in, func(t *testing.T) {
			result := SafeURL(tc.in)
			if result != tc.expected {
				t.Errorf("Expected '%s' for input '%s', got '%s'", tc.expected, tc.in, result)
			}
		})
	}
}
func TestParseDateAndISO(t *testing.T) {
	testCases := []struct {
		in      string
		wantOK  bool
		wantISO string
	}{
		{"Mon, 16 Nov 2026 21:00:00 GMT", true, "2026-11-16T21:00:00Z"},
		{"Tue, 17 Nov 2026 10:00:00 EST", true, "2026-11-17T15:00:00Z"},
		{"2026-11-16", true, "2026-11-16T00:00:00Z"},
		{"2026-11-16T21:00:00", true, "2026-11-16T21:00:00Z"},
		{"not a date", false, ""},
		{"", false, ""},
	}
	for _, tc := range testCases {
		t.Run(tc.in, func(t *testing.T) {
			result, ok := ParseDate(tc.in)
			if ok != tc.wantOK {
				t.Errorf("Expected ok=%v for input '%s', got %v", tc.wantOK, tc.in, ok)
			}
			if tc.wantOK {
				if ISO(result) != tc.wantISO {
					t.Errorf("Expected ISO=%s for input '%s', got %s", tc.wantISO, tc.in, ISO(result))
				}
			}
		})
	}
}
func TestISOZero(t *testing.T) {
	if ISO(time.Time{}) != "" {
		t.Errorf("Expected '', got '%s'", ISO(time.Time{}))
	}
}
func TestISODropsFraction(t *testing.T) {
	if ISO(time.Date(2026, 11, 16, 21, 0, 0, 500000000, time.UTC)) != "2026-11-16T21:00:00Z" {
		t.Errorf("Expected '2026-11-16T21:00:00Z', got '%s'", ISO(time.Date(2026, 11, 16, 21, 0, 0, 500000000, time.UTC)))
	}
}

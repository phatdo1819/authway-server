package admin

import "testing"

// A cell a spreadsheet would read as a formula starts with ' instead: after spaces too, and | for LibreOffice. A
// control character first, a line break say, too.
func TestSafeCell(t *testing.T) {
	for text, want := range map[string]string{
		"":             "",
		"alice":        "alice",
		"a=b":          "a=b",
		"  spaced out": "  spaced out",
		"=1+1":         "'=1+1",
		"+1":           "'+1",
		"-1":           "'-1",
		"@SUM(A1)":     "'@SUM(A1)",
		" =1+1":        "' =1+1",
		"   @x":        "'   @x",
		"|calc":        "'|calc",
		"\t=1":         "'\t=1",
		"\r=1":         "'\r=1",
		"\n=1":         "'\n=1",
	} {
		if got := safeCell(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

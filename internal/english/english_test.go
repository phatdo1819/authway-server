package english

import "testing"

// The counts have a comma every three digits, whatever their type.
func TestNumber(t *testing.T) {
	for n, want := range map[int]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 12345: "12,345", 262144: "262,144",
		1000000: "1,000,000", -1234567: "-1,234,567"} {
		if got := Number(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
	if got := Number(uint64(18446744073709551615)); got != "18,446,744,073,709,551,615" {
		t.Errorf("the largest uint64: %q", got)
	}
	if got := Number(int64(-9223372036854775808)); got != "-9,223,372,036,854,775,808" {
		t.Errorf("the smallest int64: %q", got)
	}
}

// The noun is in the plural unless the count is 1, 0 included.
func TestCount(t *testing.T) {
	for n, want := range map[int]string{0: "0 users", 1: "1 user", 2: "2 users", 1500: "1,500 users"} {
		if got := Count(n, "user"); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
	if got := Count(uint64(1), "time"); got != "1 time" {
		t.Errorf("a uint64: %q", got)
	}
}

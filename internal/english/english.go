// Package english writes the counts in the texts of Authway Server, which are all in English: a comma every three
// digits, and the noun in the plural unless the count is 1.
package english

import (
	"fmt"
	"strings"
)

// Integer is the types of the counts.
type Integer interface {
	~int | ~int64 | ~uint64
}

// Number is a count with a comma every three digits: "950", "1,000,000". Not for the numbers that name something
// rather than count it, such as ports and MTUs.
func Number[T Integer](n T) string {
	digits, negative := strings.CutPrefix(fmt.Sprintf("%d", n), "-")
	var text strings.Builder
	if negative {
		text.WriteByte('-')
	}
	for i := range len(digits) {
		if i > 0 && (len(digits)-i)%3 == 0 {
			text.WriteByte(',')
		}
		text.WriteByte(digits[i])
	}
	return text.String()
}

// Count is a count and its noun, which takes an s unless the count is 1: "1 user", "1,500 users".
func Count[T Integer](n T, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return Number(n) + " " + noun + "s"
}

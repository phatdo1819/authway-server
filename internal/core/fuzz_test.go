package core

import (
	"errors"
	"testing"
)

// A CSV file of users is read without trusting it: it's refused with a validation error, or gives the rows that
// aren't empty, MaxImportRows at most, each with its cells trimmed and named by the header.
func FuzzParseImport(f *testing.F) {
	for _, seed := range []string{
		"username,full_name,password\nalice,Alice A,Secret,1234\n",
		string(rune(0xfeff)) + "User;Name\nbob;Bob\n\n",
		"username\t\"full name\"\n\"carol\"\t\"Carol \"\"C\"\"\"\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		lines, err := parseImport(text)
		if err != nil {
			var validation *ValidationError
			if !errors.As(err, &validation) || validation.Fields["csv"] == "" {
				t.Fatalf("not a validation error of the file: %v", err)
			}
			return
		}
		if len(lines) == 0 || len(lines) > MaxImportRows {
			t.Fatalf("%d rows", len(lines))
		}
		for _, line := range lines {
			if len(line.cells) == 0 && !line.extra {
				t.Fatalf("an empty row kept: line %d", line.line)
			}
			for column, value := range line.cells {
				if column != "username" && column != "full_name" && column != "password" {
					t.Fatalf("a column that isn't one: %q", column)
				}
				if value == "" {
					t.Fatalf("an empty cell kept in %q", column)
				}
			}
		}
	})
}

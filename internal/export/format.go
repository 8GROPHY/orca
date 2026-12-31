package export

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/report"
)

// Formats that can be selected. Every result file has the extension of a
// selected format.
var Formats = []string{"txt", "json", "jsonl", "csv"}

// DefaultFormats are written when none are selected.
var DefaultFormats = []string{"txt"}

// ParseFormats checks format names and returns them once each, in the order of
// Formats. Case and a leading dot do not matter, so ".TXT" is "txt".
func ParseFormats(names []string) ([]string, error) { return parse(names, Formats) }

// ParseReportFormats does the same for the formats of the security report.
func ParseReportFormats(names []string) ([]string, error) { return parse(names, report.Formats) }

func parse(names, known []string) ([]string, error) {
	var picked []string
	for _, name := range names {
		f := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), ".")
		if f == "" {
			return nil, errors.New("a format is empty; use one or more of " + strings.Join(known, ", ") + ", such as " + known[0] + " or " + known[0] + ",json without spaces")
		}
		if !slices.Contains(known, f) {
			return nil, fmt.Errorf("unsupported format %q; use one or more of %s", name, strings.Join(known, ", "))
		}
		picked = append(picked, f)
	}
	return only(known, picked...), nil
}

// only returns the formats that are also in allowed.
func only(formats []string, allowed ...string) []string {
	var out []string
	for _, f := range formats {
		if slices.Contains(allowed, f) {
			out = append(out, f)
		}
	}
	return out
}

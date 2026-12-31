// Package analyze sorts endpoints into groups and applies the patterns of the
// security report to URLs and to the content of responses.
//
// A match is a lead for manual review. It never says that something is
// vulnerable.
package analyze

import (
	"regexp"
	"slices"
	"strings"
)

// Priority says how soon a lead deserves a look. It is not a severity.
type Priority int

// Priorities, lowest first.
const (
	None Priority = iota
	Low
	Medium
	High
)

func (p Priority) String() string { return [...]string{"none", "low", "medium", "high"}[p] }

// MarshalText implements encoding.TextMarshaler.
func (p Priority) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// Where names the text that a pattern is applied to.
type Where string

// Texts that patterns are applied to.
const (
	InPath    Where = "path"    // the URL up to its query
	InQuery   Where = "query"   // the URL's parameters
	InContent Where = "content" // the body of a response
	InStatus  Where = "status"  // no pattern: the status code of a response
)

// Rule is one pattern of the report. Patterns use only syntax that Go and
// "grep -E" read the same way, so a researcher can repeat every match. The
// grep of macOS repeats something at most 255 times.
type Rule struct {
	ID       string
	Title    string
	Priority Priority
	Where    Where
	Pattern  string // empty for InStatus
	Why      string // why the match is worth a look
	Check    string // what to do about it
	Kind     string // the kind of internal detail that a match is, if any

	// area reports a matching folder or host once, however many endpoints it
	// has.
	area bool
	// always keeps the priority when the server says that the page is gone.
	always bool
	// caseSensitive applies to content; URLs are always matched in any case.
	caseSensitive bool
	// everyPage reports a match in content once per page. Other matches, such as
	// a key in the header of every page, are reported once per host.
	everyPage bool
	// secret hides most of the matched text.
	secret bool
	// hints are texts of which a match contains at least one. The pattern is
	// only applied around them, because patterns are slow and content is large.
	hints []string
	// before and after are how far a match can reach from a hint; 0 means the
	// default.
	before, after int
	// ownDomain replaces the hints with the registered domain of the page.
	ownDomain bool
	// value is the capture group that holds the interesting part. If the group
	// is not part of a match, the next one is.
	value int
	// services are the services whose credentials the pattern describes.
	services []service
	// verify drops matches that are clearly not real.
	verify func(found) bool

	re    *regexp.Regexp
	needs []string // see textIndex; only for patterns about URLs
}

// found is a match in content with its surroundings.
type found struct {
	value         string
	before, after []byte // the content on both sides of the value
	host          string // of the page
}

// Grep returns a command that finds the same matches in a file.
func (r *Rule) Grep() string {
	flags, pattern, file := "-Ei", r.Pattern, "urls.txt"
	switch r.Where {
	case InPath:
		pattern = "^[^?]*(" + pattern + ")"
	case InContent:
		flags, file = "-REno", "saved-pages/"
		if !r.caseSensitive {
			flags = "-REnoi"
		}
	case InStatus:
		return ""
	}
	return "grep " + flags + " -e '" + strings.ReplaceAll(pattern, "'", `'\''`) + "' " + file
}

const (
	checkSecret = "Find out who issued it and whether it is still valid. Read the program's rules before you use a credential, even to test it."
	checkParam  = "Change the value and compare the answers."
	checkInside = "Keep it for later. On its own it is rarely worth a report. ORCA only records it and never contacts it."

	// Words in the names of hosts and folders that are not meant for visitors.
	testWords     = `(dev|develop|development|stage|staging|stg|test|testing|qa|uat|preprod|sandbox|internal|intranet|legacy)`
	internalWords = `(_?internal|intranet|private|staff|employees?|backstage|restricted)`
)

// Rules are all patterns, by priority and then in the order of the report.
var Rules = compile(slices.Concat(aboutURLs, aboutContent))

func compile(rules []Rule) []*Rule {
	out := make([]*Rule, len(rules))
	for i := range rules {
		r := &rules[i]
		if r.Pattern != "" {
			flags, pattern := "", r.Pattern // URLs are lowercased first, which is faster than (?i)
			if r.Where == InContent {
				flags = "(?m)"
				if !r.caseSensitive {
					flags = "(?mi)"
				}
				// grep reads line by line, so no match may go on in the next one.
				pattern = strings.NewReplacer("[^]", `[^\n\]`, "[^", `[^\n`).Replace(pattern)
			} else {
				r.needs = needs(pattern)
			}
			r.re = regexp.MustCompile(flags + pattern)
		}
		out[i] = r
	}
	slices.SortStableFunc(out, func(a, b *Rule) int { return int(b.Priority - a.Priority) })
	return out
}

// Find returns the rule with an ID, or nil.
func Find(id string) *Rule {
	for _, r := range Rules {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func rulesFor(where Where) []*Rule {
	var out []*Rule
	for _, r := range Rules {
		if r.Where == where {
			out = append(out, r)
		}
	}
	return out
}

var pathRules, queryRules, contentRules = rulesFor(InPath), rulesFor(InQuery), rulesFor(InContent)

// The patterns that are applied to every URL. pathIndex has those of
// pathRules and then those of Groups.
var pathIndex, queryIndex = indexURLs()

func indexURLs() (path, query *textIndex) {
	var p, q [][]string
	for _, r := range pathRules {
		p = append(p, r.needs)
	}
	for _, g := range Groups {
		p = append(p, g.needs)
	}
	for _, r := range queryRules {
		q = append(q, r.needs)
	}
	return indexNeeds(p), indexNeeds(q)
}

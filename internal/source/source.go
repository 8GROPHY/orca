// Package source asks third parties what they know about a domain: URL
// archives, certificate logs, passive DNS, internet scanners, search engines
// and others. It never contacts the target, and it only looks things up: no
// source is told to scan anything.
//
// A source is one register call with its description and a function that asks
// the service. Keys, rate limits, retries, time limits, error texts and
// duplicates are handled here, see Query. CONTRIBUTING.md shows how to add one.
package source

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Category groups sources in lists and in the key file.
type Category string

// Categories, in the order of lists.
const (
	Archives Category = "archives"
	Threats  Category = "threat-intelligence"
	Search   Category = "search"
	Certs    Category = "certificates"
	DNS      Category = "dns"
	Scanners Category = "scanners"
	Custom   Category = "custom"
)

// Categories lists the categories in order, with their titles.
var Categories = []struct {
	ID    Category
	Title string
}{
	{Archives, "URL archives and web scanners"},
	{Threats, "Threat intelligence"},
	{Search, "Search engines and code search"},
	{Certs, "Certificate transparency"},
	{DNS, "Passive DNS and subdomains"},
	{Scanners, "Internet scanners and asset discovery"},
	{Custom, "Your own sources"},
}

// Title returns the name of a category for people.
func (c Category) Title() string {
	for _, k := range Categories {
		if k.ID == c {
			return k.Title
		}
	}
	return string(c)
}

// Key is one credential of a source. It is read from an environment variable
// or a key file, see Keys.
type Key struct {
	Env      string // such as SHODAN_API_KEY
	What     string // such as "account ID"; empty for an API key
	Optional bool   // the source also works without it
}

// Source describes one service.
type Source struct {
	Name     string // in lower case, used on the command line and as provenance
	Title    string
	Category Category
	Site     string // where to read about the service and get a key
	Keys     []Key
	Finds    string        // what it knows, in a few words
	Note     string        // limits worth knowing, such as a required plan
	Every    time.Duration // between two requests, within the free limits
	// Tool names the external tool that asks the same service. The source is
	// left to it while that tool is part of a run.
	Tool string

	// run asks the service and hands what it knows to q.
	run func(ctx context.Context, q *Query) error
}

// Missing returns the variables of required keys that are not set.
func (s *Source) Missing(k *Keys) []string {
	var out []string
	for _, key := range s.Keys {
		if !key.Optional && k.Get(key.Env) == "" {
			out = append(out, key.Env)
		}
	}
	return out
}

// Keyed reports whether at least one of the source's keys is set.
func (s *Source) Keyed(k *Keys) bool {
	return slices.ContainsFunc(s.Keys, func(key Key) bool { return k.Get(key.Env) != "" })
}

// NeedsKey reports whether the source does nothing without a key.
func (s *Source) NeedsKey() bool {
	return slices.ContainsFunc(s.Keys, func(k Key) bool { return !k.Optional })
}

var registry = map[string]*Source{}

func register(list ...Source) {
	for _, s := range list {
		if registry[s.Name] != nil {
			panic("source " + s.Name + " is registered twice")
		}
		registry[s.Name] = &s
	}
}

// All returns the built-in sources, ordered by category and name.
func All() []*Source { return sorted(slices.Collect(maps.Values(registry))) }

func sorted(list []*Source) []*Source {
	rank := func(c Category) int {
		for i, k := range Categories {
			if k.ID == c {
				return i
			}
		}
		return len(Categories)
	}
	slices.SortFunc(list, func(a, b *Source) int {
		if x, y := rank(a.Category), rank(b.Category); x != y {
			return x - y
		}
		return strings.Compare(a.Name, b.Name)
	})
	return list
}

// choose returns the sources that the names stand for. A name is that of a
// source or of a category.
func choose(all []*Source, names []string) ([]*Source, error) {
	var out []*Source
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		found := false
		for _, s := range all {
			if s.Name == n || string(s.Category) == n {
				found = true
				if !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown source %q; see: orca sources list", n)
		}
	}
	return sorted(out), nil
}

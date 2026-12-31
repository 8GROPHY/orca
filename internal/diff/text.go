package diff

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/model"
)

// Parts are the lists of a result that List can print.
var Parts = []string{"hosts", "new", "changed", "scripts", "code", "missing"}

// List returns the addresses of one part alone, for other tools.
func (r *Result) List(part string) []string {
	var out []string
	switch part {
	case "hosts":
		for _, h := range r.Hosts {
			out = append(out, h.Host)
		}
	case "new":
		for _, e := range r.New {
			out = append(out, e.Endpoint.Endpoint)
		}
	case "changed", "scripts":
		for _, c := range r.Changed {
			if c.Script || part == "changed" {
				out = append(out, c.Endpoint)
			}
		}
	case "code":
		for _, e := range r.Routes {
			out = append(out, e.Target)
		}
	case "missing":
		for _, e := range r.Missing {
			out = append(out, e.Endpoint.Endpoint)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Summary says in one line how much changed.
func (r *Result) Summary() string {
	t := r.Totals
	var parts []string
	add := func(n int, one, many string) {
		if n == 1 {
			parts = append(parts, "1 "+one)
		} else if n > 1 {
			parts = append(parts, fmt.Sprintf("%d %s", n, many))
		}
	}
	add(t.Hosts, "new or changed host", "new or changed hosts")
	add(t.New, "new endpoint", "new endpoints")
	if t.New > 0 && t.Never < t.New {
		parts[len(parts)-1] += fmt.Sprintf(" (%d never seen before)", t.Never)
	}
	add(t.Changed, "changed endpoint", "changed endpoints")
	add(t.Leads, "new lead on a known endpoint", "new leads on known endpoints")
	add(t.Routes, "address new in code", "addresses new in code")
	add(t.Missing, "endpoint not found again", "endpoints not found again")
	if len(parts) == 0 {
		return "No difference"
	}
	return strings.Join(parts, ", ")
}

// Text writes the result for people.
func (r *Result) Text(out io.Writer) error {
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "Program %s: %s compared with %s\n%s.\n", r.Program, r.To.ID, r.From.ID, r.Summary())
	for _, n := range r.Notes {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
	section := func(title string, shown, total int) {
		if shown > 0 {
			fmt.Fprintf(w, "\n%s\n", title)
		}
		if shown > 0 && shown < total {
			fmt.Fprintf(w, "  (the first %d of %d)\n", shown, total)
		}
	}
	section("Hosts", len(r.Hosts), r.Totals.Hosts)
	for _, h := range r.Hosts {
		if h.From == "" {
			fmt.Fprintf(w, "  %s  %s\n", h.Host, strings.TrimSuffix("new, "+words(h.To), ", "))
		} else {
			fmt.Fprintf(w, "  %s  %s, now %s\n", h.Host, words(h.From), words(h.To))
		}
	}
	section("New endpoints, the most promising first", len(r.New), r.Totals.New)
	for _, e := range r.New {
		fmt.Fprintf(w, "  %3d  %s", e.Score, e.Endpoint.Endpoint)
		var why []string
		for _, f := range e.Reasons[:min(len(e.Reasons), 3)] {
			if f.Points > 0 && f.Name != "new" {
				why = append(why, f.Why)
			}
		}
		if !e.Never {
			why = append(why, "an earlier run saw it")
		}
		if len(why) > 0 {
			fmt.Fprintf(w, "  (%s)", strings.Join(why, "; "))
		}
		fmt.Fprintln(w)
	}
	section("Changed endpoints", len(r.Changed), r.Totals.Changed)
	for _, c := range r.Changed {
		fmt.Fprintf(w, "  %3d  %s  (%s)\n", c.Score, c.Endpoint, strings.Join(c.What(), "; "))
	}
	section("New in code, not opened", len(r.Routes), r.Totals.Routes)
	for _, e := range r.Routes {
		fmt.Fprintf(w, "  %s  (%s)\n", RouteText(e), e.Page)
	}
	section("Not found again", len(r.Missing), r.Totals.Missing)
	for _, e := range r.Missing {
		fmt.Fprintf(w, "  %3d  %s\n", e.Score, e.Endpoint.Endpoint)
	}
	return w.Flush()
}

// RouteText is a route on one line.
func RouteText(r model.Route) string {
	s := strings.TrimSpace(r.Method + " " + r.Target)
	if len(r.Params) > 0 {
		s += " with " + strings.Join(r.Params[:min(len(r.Params), 10)], ", ")
	}
	return s
}

func words(status string) string { return strings.ReplaceAll(status, "_", " ") }

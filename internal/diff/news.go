package diff

import (
	"fmt"
	"strings"
)

// News returns the changes that are worth a message, or nothing. It leaves out
// new endpoints that an earlier run saw, those below a score, and scripts that
// only have other content. After max lines it only counts.
func (r *Result) News(minScore, max int) []string {
	var out []string
	for _, h := range r.Hosts {
		if h.From == "" {
			out = append(out, "New host: "+h.Host)
		} else {
			out = append(out, fmt.Sprintf("Host %s: %s, now %s", h.Host, words(h.From), words(h.To)))
		}
	}
	for _, c := range r.Changed {
		if c.Script && c.Statuses == nil && len(c.Leads)+len(c.Params)+len(c.Methods) == 0 {
			continue
		}
		out = append(out, fmt.Sprintf("Changed: %s (%s)", c.Endpoint, strings.Join(c.What(), "; ")))
	}
	for _, e := range r.New {
		if e.Never && e.Score >= minScore {
			out = append(out, fmt.Sprintf("New: %s (score %d)", e.Endpoint.Endpoint, e.Score))
		}
	}
	for _, e := range r.Routes {
		out = append(out, "New in code: "+RouteText(e))
	}
	if n := len(out) - max; n > 0 {
		out = append(out[:max], fmt.Sprintf("and %d more changes", n))
	}
	return out
}

// Shorten limits every list. The totals stay.
func (r *Result) Shorten(limit int) {
	r.Hosts = r.Hosts[:min(len(r.Hosts), limit)]
	r.New = r.New[:min(len(r.New), limit)]
	r.Changed = r.Changed[:min(len(r.Changed), limit)]
	r.Routes = r.Routes[:min(len(r.Routes), limit)]
	r.Missing = r.Missing[:min(len(r.Missing), limit)]
}

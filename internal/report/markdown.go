package report

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/analyze"
)

// maxRows is how many leads of a rule the readable formats list.
const maxRows = 100

const barWidth = 24

const topNotice = "The endpoints with the highest scores. A score adds up what ORCA knows about an endpoint. It says where to start, not what is vulnerable."

const routeNotice = "Scripts, source maps, forms and API descriptions name these endpoints. ORCA read them and did not send these requests. A name in braces, such as {id}, stands for a part that is only known while the code runs."

const internalNotice = "Values that ORCA took out of the URLs, pages and scripts of this run. \"Recorded only\" means that ORCA has not contacted the host."

func bar(n, most int) string {
	if n == 0 || most == 0 {
		return ""
	}
	return strings.Repeat("█", max(1, (n*barWidth+most/2)/most))
}

// code makes text from a website safe inside a Markdown table: a code span
// that the text cannot end, on one line.
func code(s string) string {
	if s == "" {
		return ""
	}
	fence := "`"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	if len(fence) > 1 {
		s = " " + s + " "
	}
	return fence + strings.ReplaceAll(s, "|", `\|`) + fence
}

func title(p analyze.Priority) string {
	return strings.ToUpper(p.String()[:1]) + p.String()[1:]
}

func (d document) facts() [][2]string {
	out := [][2]string{{"Program", d.Program}, {"Run", d.ID}, {"State", strings.ReplaceAll(string(d.State), "_", " ")}}
	if !d.Started.IsZero() {
		when := d.Started.UTC().Format("2006-01-02 15:04")
		if !d.Finished.IsZero() {
			when += " to " + d.Finished.UTC().Format("2006-01-02 15:04")
		}
		out = append(out, [2]string{"Time", when + " UTC"})
	}
	return append(out, [2]string{"Profile", d.Profile}, [2]string{"Tools", strings.Join(d.Tools, ", ")}, [2]string{"Requests sent", fmt.Sprint(d.Requests)})
}

// ranked returns the groups with endpoints, largest first and "Other" last.
func (d document) ranked() []groupDoc {
	var out []groupDoc
	for _, g := range d.Groups {
		if g.Endpoints > 0 {
			out = append(out, g)
		}
	}
	slices.SortStableFunc(out, func(a, b groupDoc) int {
		if (a.ID == "other") != (b.ID == "other") {
			if a.ID == "other" {
				return 1
			}
			return -1
		}
		return b.Endpoints - a.Endpoints
	})
	return out
}

func (d document) markdown(out io.Writer) error {
	w := bufio.NewWriter(out) // errors surface at Flush
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }

	p("# Security analysis report: %s\n\n> %s\n\n", d.Program, d.Notice)
	p("| | |\n|---|---|\n")
	for _, f := range d.facts() {
		p("| %s | %s |\n", f[0], strings.ReplaceAll(f[1], "|", `\|`))
	}

	p("\n## Summary\n\n| Leads | Number | |\n|---|---:|---|\n")
	l := d.Totals.Leads
	most := max(l.High, l.Medium, l.Low)
	for _, row := range []struct {
		name string
		n    int
	}{{"High priority", l.High}, {"Medium priority", l.Medium}, {"Low priority", l.Low}} {
		p("| %s | %d | %s |\n", row.name, row.n, bar(row.n, most))
	}
	p("\n%s on %s, from %s.\n", count(d.Totals.Endpoints, "endpoint"), count(d.Totals.Hosts, "host"), count(d.Totals.URLs, "URL"))

	groups := d.ranked()
	p("\n### Endpoints by group\n\nAn endpoint can be in more than one group.\n\n| Group | Endpoints | |\n|---|---:|---|\n")
	most = 0
	for _, g := range groups {
		most = max(most, g.Endpoints)
	}
	for _, g := range groups {
		p("| %s | %d | %s |\n", g.Title, g.Endpoints, bar(g.Endpoints, most))
	}
	p("\n### How the endpoints answered\n\n| Answer | Endpoints | |\n|---|---:|---|\n")
	for i, n := range d.answers {
		p("| %s | %d | %s |\n", answerNames[i][1], n, bar(n, slices.Max(d.answers[:])))
	}

	p("\n## Look at these first\n\n%s\n", topNotice)
	if len(d.Top) > 0 {
		p("\n| Done | Score | Endpoint | Why |\n|---|---:|---|---|\n")
	}
	for _, e := range d.Top {
		p("| [ ] | %d | %s | %s |\n", e.Score, code(e.Endpoint), code(Why(e.Reasons)))
	}

	p("\n## Leads\n\nPriority says what to look at first, not how severe a problem is. A page that answered only with 404 or 410 gets low priority, unless its address or content holds a credential.\n")
	for _, r := range d.Rules {
		if len(r.Leads) == 0 {
			continue
		}
		p("\n### %s priority: %s\n\n%s\n\n**How to check:** %s\n\n| Done | What to look at | Found | Answer |\n|---|---|---|---|\n", title(r.top()), r.Title, r.Why, r.Check)
		for _, l := range r.Leads[:min(len(r.Leads), maxRows)] {
			target := code(l.Target)
			if l.Endpoints > 1 {
				target += fmt.Sprintf(" and %s", count(l.Endpoints-1, "more endpoint"))
			}
			answer := l.answerText()
			if l.Priority < r.top() {
				answer += fmt.Sprintf(" (%s priority)", l.Priority)
			}
			p("| [ ] | %s | %s | %s |\n", target, code(l.found()), answer)
		}
		if text := r.rest(); text != "" {
			p("\n%s\n", text)
		}
	}
	if d.Totals.Leads.Total() == 0 {
		p("\nNo pattern matched.\n")
	}

	p("\n## Internal details\n\n%s\n", internalNotice)
	for _, k := range d.Internal {
		if len(k.Values) == 0 {
			continue
		}
		p("\n### %s (%d)\n\n%s.\n\n| Value | Found on | Status |\n|---|---|---|\n", k.Title, len(k.Values), k.Detail)
		for _, v := range k.Values[:min(len(k.Values), maxRows)] {
			on := "its own URL"
			if len(v.On) > 0 {
				on = code(v.On[0].URL) + " " + place(code(v.On[0].File), v.On[0].Line)
				if v.Pages > 1 {
					on += " and " + count(v.Pages-1, "more page")
				}
			}
			p("| %s | %s | %s |\n", code(v.Value), on, v.status)
		}
		if text := k.rest(); text != "" {
			p("\n%s\n", text)
		}
	}
	if d.Totals.Internal == 0 {
		p("\nNone found.\n")
	}

	p("\n## Endpoints by group\n")
	for _, g := range groups {
		if g.ID == "static" {
			continue
		}
		p("\n### %s (%d)\n\n%s\n\n", g.Title, g.Endpoints, g.Detail)
		for _, e := range g.examples {
			p("- %s\n", code(e.Endpoint))
		}
		if n := g.Endpoints - len(g.examples); n > 0 {
			p("\n%s\n", moreText(n, "endpoint"))
		}
	}

	p("\n## Endpoints named in code\n\n%s\n", routeNotice)
	rows, rest := d.routeRows()
	if len(rows) > 0 {
		p("\n| Method | Address | Parameters | Named in |\n|---|---|---|---|\n")
	}
	for _, r := range rows {
		p("| %s | %s | %s | %s %s |\n", r.Method, code(r.Target), code(strings.Join(r.Params, ", ")), code(r.Page), place(code(r.File), r.Line))
	}
	if rest != "" {
		p("\n%s\n", rest)
	}

	p("\n## Hosts\n\n| Host | Endpoints | High | Medium | Low |\n|---|---:|---:|---:|---:|\n")
	for _, h := range d.Hosts[:min(len(d.Hosts), maxHosts)] {
		p("| %s | %d | %d | %d | %d |\n", code(h.Host), h.Endpoints, h.Leads.High, h.Leads.Medium, h.Leads.Low)
	}
	if n := len(d.Hosts) - maxHosts; n > 0 {
		p("\n%s\n", moreText(n, "host"))
	}

	p("\n## What this report covers\n\n")
	for _, c := range d.Coverage {
		p("- %s\n", c)
	}
	p("\n## Notes\n\nWrite down here what you checked and what you found.\n\n\n## Patterns\n\nORCA has already applied these patterns, and its matches are above. The commands repeat the search. `urls.txt` is ORCA's result file; `saved-pages/` stands for a folder with pages that you saved.\n")
	for _, r := range d.Rules {
		if r.Grep != "" {
			p("\n%s:\n\n```sh\n%s\n```\n", r.Title, r.Grep)
		}
	}
	return w.Flush()
}

// maxHosts is how many hosts the readable formats list.
const maxHosts = 200

func moreText(n int, noun string) string {
	return fmt.Sprintf("And %s. Use --report-format json or csv for the complete list.", count(n, "more "+noun))
}

// rest says how many leads are not listed.
func (r ruleDoc) rest() string {
	if r.More {
		return fmt.Sprintf("There are more than %d of these leads. Use --report-format csv for every endpoint.", maxLeads)
	}
	if n := len(r.Leads) - maxRows; n > 0 {
		return fmt.Sprintf("And %s. Use --report-format json for the complete list.", count(n, "more lead"))
	}
	return ""
}

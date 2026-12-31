package report

import (
	"crypto/sha256"
	_ "embed" // for the template
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/8GROPHY/orca/docs/assets"
	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/model"
)

//go:embed report.html.tmpl
var pageSource string

//go:embed report.css
var pageCSS string

//go:embed report.js
var pageJS string

// The page holds text that websites chose, so it may load nothing and run only
// its own script.
var pageCSP = "default-src 'none'; img-src data:; style-src 'sha256-" + hash(pageCSS) + "'; script-src 'sha256-" + hash(pageJS) + "'; base-uri 'none'; form-action 'none'"

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.StdEncoding.EncodeToString(sum[:])
}

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"place": place,
	"count": func(n int, one string) string { return count(n, one) },
	"title": title,
	// link returns the address to open for a URL, or nothing when it cannot be
	// opened in a browser.
	"link": func(url string) string {
		if strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "http://") {
			return url
		}
		return ""
	},
}).Parse(pageSource))

type bars struct {
	Rows []barRow
}

type barRow struct {
	Name, Detail string
	N            int
	Parts        []part
}

// part is a colored piece of a bar. Positions are percentages of its width.
type part struct {
	Class    string
	X, Width string
	Label    string // printed inside
	Tip      string
}

func percent(n, of int) string {
	if of == 0 {
		return "0%"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(n)/float64(of))
}

type heatRow struct {
	Host  string
	Cells []heatCell
}

type heatCell struct {
	N     int
	Class string
	Tip   string
}

type leadRow struct {
	Lead   *Lead
	Found  string
	Answer string
	More   int // endpoints beside the target
	Lower  bool
}

type ruleView struct {
	ruleDoc
	Top  analyze.Priority
	Rows []leadRow
	Rest string
	Open bool
	// Evidence is false when the address says it all.
	Evidence bool
}

type detailsView struct {
	detailsDoc
	Rows     []detailRow
	Rest     string
	Statuses bool // at least one row has a status
}

type detailRow struct {
	Value, Status string
	On            *placeDoc
	More          int
}

type topRow struct {
	Endpoint
	Why   string
	Width string // of the bar for the score
}

type routeRow struct {
	model.Route
	Place string
}

type groupView struct {
	groupDoc
	Examples []Endpoint
	Rest     string
}

type view struct {
	document
	CSP            string
	CSS            template.CSS
	JS             template.JS
	Emblem         template.URL
	Facts          [][2]string
	ByGroup        bars
	Answers        []barRow // one row
	Legend         []part
	ByHost         bars
	ByRule         bars
	Heat           []heatRow
	HeatHead       []groupDoc
	Rules          []ruleView
	Internal       []detailsView
	InternalNotice string
	Groups         []groupView
	TopNotice      string
	TopRows        []topRow
	RouteNotice    string
	RouteRows      []routeRow
	RouteRest      string
	Hosts          []hostDoc
	HostRest       string
	Patterns       []ruleDoc
	GroupSet       []groupDoc
}

const (
	chartRows = 10
	heatRows  = 12
	// labelShare is the share of a bar from which on a label fits inside.
	labelShare = 0.09
)

func (d document) html(w io.Writer) error {
	v := view{document: d, CSP: pageCSP, CSS: template.CSS(pageCSS), JS: template.JS(pageJS), //nolint:gosec // our own files
		Emblem: template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(assets.Emblem)), //nolint:gosec
		Facts:  d.facts(), Patterns: d.Rules, InternalNotice: internalNotice, TopNotice: topNotice, RouteNotice: routeNotice}
	for _, e := range d.Top {
		v.TopRows = append(v.TopRows, topRow{Endpoint: e, Why: Why(e.Reasons), Width: percent(e.Score, 100)})
	}
	rows, rest := d.routeRows()
	v.RouteRest = rest
	for _, r := range rows {
		v.RouteRows = append(v.RouteRows, routeRow{Route: r, Place: place(r.File, r.Line)})
	}

	groups := d.ranked()
	most := 0
	for _, g := range groups {
		most = max(most, g.Endpoints)
	}
	for _, g := range groups {
		v.ByGroup.Rows = append(v.ByGroup.Rows, barRow{Name: g.Title, Detail: g.Detail, N: g.Endpoints, Parts: []part{{Class: "one", X: "0", Width: percent(g.Endpoints, most),
			Tip: fmt.Sprintf("%s: %s, %.0f%% of all", g.Title, count(g.Endpoints, "endpoint"), 100*float64(g.Endpoints)/float64(max(1, d.Totals.Endpoints)))}}})
		if g.ID != "static" {
			gv := groupView{groupDoc: g, Examples: g.examples}
			if n := g.Endpoints - len(g.examples); n > 0 {
				gv.Rest = moreText(n, "endpoint")
			}
			v.Groups = append(v.Groups, gv)
		}
	}
	for _, g := range d.Groups {
		if g.Grep != "" {
			v.GroupSet = append(v.GroupSet, g)
		}
	}

	v.answerBar()
	v.leadBars()
	v.heatMap(groups)

	for _, r := range d.Rules {
		if len(r.Leads) == 0 {
			continue
		}
		rv := ruleView{ruleDoc: r, Top: r.top(), Rest: r.rest(), Open: r.top() == analyze.High}
		for _, l := range r.Leads[:min(len(r.Leads), maxRows)] {
			rv.Rows = append(rv.Rows, leadRow{Lead: l, Found: l.found(), Answer: l.answerText(), More: l.Endpoints - 1, Lower: l.Priority < rv.Top})
			rv.Evidence = rv.Evidence || l.Evidence != ""
		}
		v.Rules = append(v.Rules, rv)
	}
	for _, k := range d.Internal {
		if len(k.Values) == 0 {
			continue
		}
		kv := detailsView{detailsDoc: k, Rest: k.rest()}
		for _, x := range k.Values[:min(len(k.Values), maxRows)] {
			row := detailRow{Value: x.Value, Status: x.status, More: x.Pages - 1}
			if len(x.On) > 0 {
				row.On = &x.On[0]
			}
			kv.Rows = append(kv.Rows, row)
			kv.Statuses = kv.Statuses || row.Status != ""
		}
		v.Internal = append(v.Internal, kv)
	}
	v.Hosts = d.Hosts[:min(len(d.Hosts), maxHosts)]
	if n := len(d.Hosts) - maxHosts; n > 0 {
		v.HostRest = moreText(n, "host")
	}
	return page.Execute(w, v)
}

func (v *view) answerBar() {
	total := v.Totals.Endpoints
	row := barRow{Name: "All endpoints", N: total}
	at := 0
	for i, n := range v.answers {
		if n == 0 {
			continue
		}
		p := part{Class: fmt.Sprintf("answer%d", i), X: percent(at, total), Width: percent(n, total), Label: answerNames[i][1],
			Tip: fmt.Sprintf("%s: %s, %.0f%%", answerNames[i][1], count(n, "endpoint"), 100*float64(n)/float64(total))}
		v.Legend = append(v.Legend, p)
		p.Label = ""
		if float64(n) >= labelShare*float64(total) {
			p.Label = fmt.Sprintf("%.0f%%", 100*float64(n)/float64(total))
		}
		row.Parts = append(row.Parts, p)
		at += n
	}
	if total > 0 {
		v.Answers = []barRow{row}
	}
}

// stack draws leads by priority. most is the length of the full width.
func (c Counts) stack(name string, most int) barRow {
	row := barRow{Name: name, N: c.Total()}
	at := 0
	for _, p := range []struct {
		class, name string
		n           int
	}{{"high", "high", c.High}, {"medium", "medium", c.Medium}, {"low", "low", c.Low}} {
		if p.n > 0 {
			row.Parts = append(row.Parts, part{Class: p.class, X: percent(at, most), Width: percent(p.n, most),
				Tip: fmt.Sprintf("%s: %s priority", name, count(p.n, "lead of "+p.name, "leads of "+p.name))})
			at += p.n
		}
	}
	return row
}

func (v *view) leadBars() {
	most := 0
	for _, h := range v.document.Hosts {
		most = max(most, h.Leads.Total())
	}
	for _, h := range v.document.Hosts {
		if n := h.Leads.Total(); n > 0 && len(v.ByHost.Rows) < chartRows && len(v.document.Hosts) > 1 {
			v.ByHost.Rows = append(v.ByHost.Rows, h.Leads.stack(h.Host, most))
		}
	}
	most = 0
	counts := make([]Counts, len(v.document.Rules))
	for i, r := range v.document.Rules {
		for _, l := range r.Leads {
			counts[i].add(l.Priority)
		}
		most = max(most, len(r.Leads))
	}
	for i, r := range v.document.Rules {
		if len(r.Leads) > 0 && len(v.ByRule.Rows) < chartRows {
			v.ByRule.Rows = append(v.ByRule.Rows, counts[i].stack(r.Title, most))
		}
	}
}

// heatMap shows which host has which kind of endpoint. With one host it would
// only repeat the chart by group.
func (v *view) heatMap(groups []groupDoc) {
	if len(v.document.Hosts) < 2 {
		return
	}
	hosts := v.document.Hosts[:min(len(v.document.Hosts), heatRows)]
	column := map[string]int{}
	for i, g := range analyze.Groups {
		column[g.ID] = i
	}
	most := 0
	for _, h := range hosts {
		for _, g := range groups {
			most = max(most, h.groups[column[g.ID]])
		}
	}
	v.HeatHead = groups
	for _, h := range hosts {
		row := heatRow{Host: h.Host}
		for _, g := range groups {
			n := h.groups[column[g.ID]]
			step := 0
			if n > 0 {
				step = 1 + (n-1)*5/max(1, most) // 1 to 5
			}
			row.Cells = append(row.Cells, heatCell{N: n, Class: fmt.Sprintf("heat%d", step), Tip: fmt.Sprintf("%s on %s: %s", g.Title, h.Host, count(n, "endpoint"))})
		}
		v.Heat = append(v.Heat, row)
	}
}

package report

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/model"
)

// Notice is part of every report.
const Notice = "Leads are matches to check by hand. ORCA has not tested them, so none of them is a confirmed vulnerability."

// Run describes the run that a report is about.
type Run struct {
	Program  string         `json:"program"`
	ID       string         `json:"run"`
	State    model.JobState `json:"state"`
	Complete bool           `json:"complete"`
	Note     string         `json:"note,omitempty"`
	Profile  string         `json:"profile"`
	Tools    []string       `json:"tools"`
	Started  time.Time      `json:"started_at,omitzero"`
	Finished time.Time      `json:"finished_at,omitzero"`
	Filter   []string       `json:"filter,omitempty"` // in words
	// HostStatus is the outcome of every target host.
	HostStatus map[string]string `json:"-"`
	Requests   int64             `json:"requests"`
}

// Counts are leads by priority.
type Counts struct {
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
}

func (c *Counts) add(p analyze.Priority) {
	switch p {
	case analyze.High:
		c.High++
	case analyze.Medium:
		c.Medium++
	case analyze.Low:
		c.Low++
	}
}

// Total returns the number of leads.
func (c Counts) Total() int { return c.High + c.Medium + c.Low }

// Totals are the headline numbers of a report.
type Totals struct {
	Leads     Counts `json:"leads"`
	Endpoints int    `json:"endpoints"`
	URLs      int    `json:"urls"`
	Hosts     int    `json:"hosts"`
	Internal  int    `json:"internal_details"` // different values
}

// detailsDoc lists the values of one kind of internal detail.
type detailsDoc struct {
	ID     string      `json:"id"`
	Title  string      `json:"title"`
	Detail string      `json:"detail"`
	More   bool        `json:"more_than_listed,omitempty"`
	Values []*valueDoc `json:"values"`
}

type valueDoc struct {
	Value string `json:"value"`
	// Known is true for a URL or host that this report also has endpoints of.
	Known bool       `json:"in_results"`
	Pages int        `json:"pages"`
	On    []placeDoc `json:"found_on"` // at most maxPlaces, one per host

	status string // Known in words
}

type placeDoc struct {
	URL  string `json:"url"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"` // 0 when the URL itself matched
}

const maxPlaces = 5

type groupDoc struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Endpoints int    `json:"endpoints"`
	Grep      string `json:"grep,omitempty"`

	examples []Endpoint
}

type hostDoc struct {
	Host      string         `json:"host"`
	Status    string         `json:"status,omitempty"`
	Endpoints int            `json:"endpoints"`
	Leads     Counts         `json:"leads"`
	Groups    map[string]int `json:"groups"`

	groups []int
}

type ruleDoc struct {
	ID       string           `json:"id"`
	Title    string           `json:"title"`
	Priority analyze.Priority `json:"priority"`
	Where    analyze.Where    `json:"applies_to"`
	Why      string           `json:"why"`
	Check    string           `json:"check"`
	Grep     string           `json:"grep,omitempty"`
	More     bool             `json:"more_than_listed,omitempty"`
	Leads    []*Lead          `json:"leads"`
}

// top is the highest priority among the rule's leads.
func (r ruleDoc) top() analyze.Priority {
	if len(r.Leads) == 0 {
		return analyze.None
	}
	return r.Leads[0].Priority
}

type contentDoc struct {
	Read       int `json:"read"`
	Partial    int `json:"partly_read"`
	Unreadable int `json:"unreadable"`
	Media      int `json:"binary"`
	NotRead    int `json:"not_read"`
}

// document is the report without its list of endpoints.
type document struct {
	Schema int    `json:"schema"`
	Notice string `json:"notice"`
	Run
	Redacted  bool           `json:"redacted"`
	Totals    Totals         `json:"totals"`
	Coverage  []string       `json:"coverage"`
	Responses contentDoc     `json:"responses"`
	Answers   map[string]int `json:"endpoint_answers"`
	Groups    []groupDoc     `json:"groups"`
	Hosts     []hostDoc      `json:"hosts"`
	Internal  []detailsDoc   `json:"internal_details"`
	Rules     []ruleDoc      `json:"rules"`
	Top       []Endpoint     `json:"look_first"`
	Routes    []model.Route  `json:"routes"`

	answers [answers]int
}

// answerNames are the names of the answers in JSON and in words.
var answerNames = [answers][2]string{
	answerOK: {"answered", "Answered"}, answerRedirect: {"redirected", "Redirected"}, answerDenied: {"access_denied", "Access denied"},
	answerMissing: {"not_found", "Not found"}, answerError: {"error", "Other error"}, answerNone: {"not_requested", "Not requested"},
}

func (c *Collector) document(run Run) document {
	d := document{Schema: 1, Notice: Notice, Run: run, Redacted: !c.secrets, answers: c.answers, Answers: map[string]int{}, Groups: []groupDoc{}, Hosts: []hostDoc{},
		Top: c.top.List(), Routes: append([]model.Route{}, c.routes...)}
	d.Totals = Totals{Endpoints: c.endpoints, URLs: c.urls, Hosts: len(c.hosts)}
	for i, n := range c.answers {
		d.Answers[answerNames[i][0]] = n
	}
	d.Responses = contentDoc{Read: c.content[model.ContentRead], Partial: c.content[model.ContentPartial],
		Unreadable: c.content[model.ContentUnreadable], Media: c.content[model.ContentMedia], NotRead: c.content[model.ContentNotRead]}
	for i, g := range analyze.Groups {
		d.Groups = append(d.Groups, groupDoc{ID: g.ID, Title: g.Title, Detail: g.Detail, Endpoints: c.groups[i], Grep: g.Grep(), examples: c.examples[i].List()})
	}

	byHost := map[string]*Counts{}
	for _, r := range analyze.Rules {
		rd := ruleDoc{ID: r.ID, Title: r.Title, Priority: r.Priority, Where: r.Where, Why: r.Why, Check: r.Check, Grep: r.Grep(),
			More: c.truncated[r.ID], Leads: []*Lead{}}
		for _, l := range c.leads[r.ID] {
			l.Priority = r.PriorityFor(!l.unknown && analyze.NotFound(l.Statuses))
			rd.Leads = append(rd.Leads, l)
			d.Totals.Leads.add(l.Priority)
			if byHost[l.Host] == nil {
				byHost[l.Host] = &Counts{}
			}
			byHost[l.Host].add(l.Priority)
		}
		slices.SortFunc(rd.Leads, func(a, b *Lead) int {
			return cmp.Or(cmp.Compare(b.Priority, a.Priority), strings.Compare(a.Target, b.Target), strings.Compare(a.Evidence, b.Evidence))
		})
		d.Rules = append(d.Rules, rd)
	}
	slices.SortStableFunc(d.Rules, func(a, b ruleDoc) int { return cmp.Compare(b.top(), a.top()) })

	for _, name := range slices.Sorted(maps.Keys(c.hosts)) {
		h := c.hosts[name]
		hd := hostDoc{Host: name, Status: run.HostStatus[name], Endpoints: h.Endpoints, Groups: map[string]int{}, groups: h.Groups}
		if n := byHost[name]; n != nil {
			hd.Leads = *n
		}
		for i, n := range h.Groups {
			if n > 0 {
				hd.Groups[analyze.Groups[i].ID] = n
			}
		}
		d.Hosts = append(d.Hosts, hd)
	}
	slices.SortStableFunc(d.Hosts, func(a, b hostDoc) int {
		return cmp.Or(cmp.Compare(b.Leads.High, a.Leads.High), cmp.Compare(b.Leads.Medium, a.Leads.Medium),
			cmp.Compare(b.Leads.Low, a.Leads.Low), cmp.Compare(b.Endpoints, a.Endpoints))
	})
	d.Internal = c.internal(d.Rules, run)
	for _, k := range d.Internal {
		d.Totals.Internal += len(k.Values)
	}
	d.Coverage = d.coverage()
	return d
}

// internal collects the values of the leads that are internal details. The
// same value on several hosts is listed once.
func (c *Collector) internal(rules []ruleDoc, run Run) []detailsDoc {
	var out []detailsDoc
	for _, k := range analyze.Kinds {
		doc := detailsDoc{ID: k.ID, Title: k.Title, Detail: k.Detail, Values: []*valueDoc{}}
		values := map[string]*valueDoc{}
		for _, r := range rules {
			if analyze.Find(r.ID).Kind != k.ID {
				continue
			}
			doc.More = doc.More || r.More
			for _, l := range r.Leads {
				value, inURL := l.Evidence, r.Where != analyze.InContent
				if inURL {
					value = l.Target
				}
				if k.ID == "test-hosts" {
					value = analyze.HostOf(value)
				}
				v := values[value]
				if v == nil {
					v = &valueDoc{Value: value, Known: c.hosts[analyze.HostOf(value)] != nil, On: []placeDoc{}}
					if k.ID != "internal-paths" && k.ID != "server-paths" && len(run.Filter) == 0 {
						v.status = "recorded only"
					}
					values[value] = v
				}
				if v.Known = v.Known || inURL; v.Known {
					v.status = "in this run"
				}
				if inURL {
					continue // the value says where it is
				}
				v.Pages += l.Endpoints
				if len(v.On) < maxPlaces {
					v.On = append(v.On, placeDoc{URL: l.Target, File: l.File, Line: l.Line})
				}
			}
		}
		for _, value := range slices.Sorted(maps.Keys(values)) {
			doc.Values = append(doc.Values, values[value])
		}
		out = append(out, doc)
	}
	return out
}

// rest says how many values are not listed.
func (k detailsDoc) rest() string {
	if n := len(k.Values) - maxRows; n > 0 {
		return moreText(n, "value")
	}
	return ""
}

// coverage says in words what the report does not know.
func (d *document) coverage() []string {
	var out []string
	if d.Note != "" {
		out = append(out, d.Note)
	}
	if len(d.Filter) > 0 {
		out = append(out, "The report covers only a part of the run: "+strings.Join(d.Filter, ", ")+".")
	}
	r := d.Responses
	switch {
	case r.Read+r.Partial+r.Unreadable+r.Media > 0:
		text := fmt.Sprintf("ORCA read the content of %s.", count(r.Read+r.Partial, "response"))
		if r.Partial > 0 {
			text += fmt.Sprintf(" It saw only the beginning of %d of them.", r.Partial)
		}
		if n := r.Unreadable + r.NotRead; n > 0 {
			text += fmt.Sprintf(" It could not read %d more.", n)
		}
		if r.Media > 0 {
			text += fmt.Sprintf(" It skipped %s.", count(r.Media, "image or other binary file", "images and other binary files"))
		}
		out = append(out, text)
	case r.NotRead > 0:
		out = append(out, "This run did not read the content of pages, because an older version of ORCA made it. Leaks inside pages and scripts are missing here.")
	default:
		out = append(out, "ORCA requested none of these pages itself, so nothing is known about their content.")
	}
	if n := d.answers[answerNone]; n > 0 {
		out = append(out, fmt.Sprintf("%d of %s never requested. Links, web archives and other sources name them, and they may no longer exist.", n, count(d.Totals.Endpoints, "endpoint was", "endpoints were")))
	}
	missed := map[string]int{}
	for _, status := range d.HostStatus {
		switch status {
		case "crawled", "archives_only":
		default:
			missed[strings.ReplaceAll(status, "_", " ")]++
		}
	}
	if len(missed) > 0 {
		var parts []string
		for _, s := range slices.Sorted(maps.Keys(missed)) {
			parts = append(parts, fmt.Sprintf("%d %s", missed[s], s))
		}
		out = append(out, "Some target hosts were not crawled: "+strings.Join(parts, ", ")+".")
	}
	if d.Redacted {
		out = append(out, "Passwords, tokens and other credentials are replaced by REDACTED or shortened. Read the report once more before you share it.")
	} else {
		out = append(out, "This report shows sensitive parameter values in plain text, because it was written with --include-secrets.")
	}
	return out
}

// count writes a number with its noun: 1 response, 2 responses.
func count(n int, one string, many ...string) string {
	word := one
	if n != 1 {
		word = one + "s"
		if len(many) > 0 {
			word = many[0]
		}
	}
	return fmt.Sprintf("%d %s", n, word)
}

// answerText describes what the endpoints of a lead answered.
func (l *Lead) answerText() string {
	switch {
	case len(l.Statuses) == 0:
		return "not requested"
	case l.unknown:
		return joinInts(l.Statuses, ", ") + ", some not requested"
	}
	return joinInts(l.Statuses, ", ")
}

// found describes the evidence of a lead.
func (l *Lead) found() string {
	s := l.Evidence
	if l.Line > 0 {
		s += " (" + place(l.File, l.Line) + ")"
	}
	return s
}

// place names a line, and the original file for a source map.
func place(file string, line int) string {
	return strings.TrimSpace(fmt.Sprintf("%s line %d", file, line))
}

// routeRows are the routes that the readable formats list: those that say how
// to send a request come first.
func (d document) routeRows() (rows []model.Route, rest string) {
	rows = slices.Clone(d.Routes)
	slices.SortStableFunc(rows, func(a, b model.Route) int { return known(b) - known(a) })
	if n := len(rows) - maxRows; n > 0 {
		return rows[:maxRows], moreText(n, "endpoint")
	}
	return rows, ""
}

func known(r model.Route) int {
	n := 0
	if r.Method != "" && r.Method != "GET" {
		n += 2
	}
	if len(r.Params) > 0 {
		n++
	}
	return n
}

// Write finishes the analysis and writes the selected formats into root.
func (c *Collector) Write(root string, run Run) (Totals, error) {
	d := c.document(run)
	for _, format := range c.formats {
		var err error
		switch format {
		case "csv":
			c.csv.Flush()
			err = c.csv.Error()
		case "json":
			err = write(filepath.Join(root, "report.json"), func(w io.Writer) error { return c.json(w, d) })
		case "md":
			err = write(filepath.Join(root, "report.md"), d.markdown)
		case "html":
			err = write(filepath.Join(root, "report.html"), d.html)
		}
		if err != nil {
			return d.Totals, errors.Join(fmt.Errorf("write the %s report: %w", format, err), c.Close())
		}
	}
	return d.Totals, c.Close()
}

func write(path string, fn func(io.Writer) error) error {
	f, err := create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	return errors.Join(fn(w), w.Flush(), f.Close())
}

// json writes the document and then streams the endpoints into it.
func (c *Collector) json(w io.Writer, d document) error {
	var head strings.Builder
	enc := json.NewEncoder(&head)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return err
	}
	if _, err := io.WriteString(w, strings.TrimSuffix(head.String(), "\n}\n")+",\n  \"endpoints\": ["); err != nil {
		return err
	}
	if err := c.spoolW.Flush(); err != nil {
		return err
	}
	if _, err := c.spool.Seek(0, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReader(c.spool)
	for sep := "\n    "; ; sep = ",\n    " {
		line, err := r.ReadString('\n')
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if _, err := io.WriteString(w, sep+strings.TrimSuffix(line, "\n")); err != nil {
			return err
		}
	}
	end := "\n  ]\n}\n"
	if c.endpoints == 0 {
		end = "]\n}\n"
	}
	_, err := io.WriteString(w, end)
	return err
}

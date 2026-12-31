// Package report turns a run's URLs into a security analysis report: endpoints
// by group, and leads for manual review by priority.
package report

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

// Formats a report can be written in.
var Formats = []string{"html", "md", "json", "csv"}

// Limits that keep memory and the readable formats small. The JSON and CSV
// reports list every endpoint.
const (
	maxLeads         = 2000 // per rule
	maxGroupExamples = 50
	maxNames         = 50 // parameter names per endpoint
)

// Lead is one thing to check by hand.
type Lead struct {
	Priority  analyze.Priority `json:"priority"`
	Target    string           `json:"target"`
	Host      string           `json:"host"`
	Evidence  string           `json:"evidence,omitempty"`
	Line      int              `json:"line,omitempty"`
	Endpoints int              `json:"endpoints"` // that led to it
	Statuses  []int            `json:"observed_statuses"`

	unknown bool // at least one of the endpoints was not requested
}

// Endpoint is one endpoint with everything that was derived about it.
type Endpoint struct {
	Endpoint string           `json:"endpoint"`
	Host     string           `json:"host"`
	Path     string           `json:"path"`
	Groups   []string         `json:"groups"`
	Priority analyze.Priority `json:"priority"`
	Rules    []string         `json:"rules"`
	Params   []string         `json:"params"`
	Variants int              `json:"url_variants"`
	Statuses []int            `json:"observed_statuses"`
	Sources  []string         `json:"sources"`
	Found    []Found          `json:"found"` // in the content of its responses
}

// Found is a value that a pattern extracted from the content of a page.
type Found struct {
	Rule  string `json:"rule"`
	Value string `json:"value"`
	Line  int    `json:"line"`
}

// host is what the report says about one host.
type host struct {
	Name      string
	Endpoints int
	Groups    []int // endpoints per group, in the order of analyze.Groups
}

// Answers, by the most useful response that an endpoint gave.
const (
	answerOK = iota
	answerRedirect
	answerDenied
	answerMissing
	answerError
	answerNone
	answers
)

// Collector analyzes URLs one by one. They must come in the order of the
// store, so that the variants of an endpoint follow each other.
type Collector struct {
	formats []string
	secrets bool

	leads     map[string]map[string]*Lead // by rule and key
	truncated map[string]bool             // rules with more than maxLeads
	hosts     map[string]*host
	groups    []int
	examples  [][]Endpoint // the most interesting endpoints of each group
	answers   [answers]int
	content   [model.ContentRead + 1]int // responses by how much was read
	urls      int
	endpoints int

	cur     *current
	csvFile *os.File
	csv     *csv.Writer
	spool   *os.File // endpoints as JSON, one per line
	spoolW  *bufio.Writer
}

// current is the endpoint that is being put together.
type current struct {
	key       string
	url       urlx.URL
	set       analyze.GroupSet
	hits      map[string]analyze.Hit
	hitLines  map[string]int
	params    map[string]bool
	statuses  map[int]bool
	sources   map[string]bool
	variants  int
	statusHit bool
}

// NewCollector starts a report. The CSV report grows in root while URLs are
// added, and spool holds temporary data.
func NewCollector(root, spool string, formats []string, includeSecrets bool) (*Collector, error) {
	c := &Collector{formats: formats, secrets: includeSecrets, leads: map[string]map[string]*Lead{}, truncated: map[string]bool{},
		hosts: map[string]*host{}, groups: make([]int, len(analyze.Groups)), examples: make([][]Endpoint, len(analyze.Groups))}
	var err error
	if slices.Contains(formats, "json") {
		if c.spool, err = create(filepath.Join(spool, "report-endpoints")); err != nil {
			return nil, err
		}
		c.spoolW = bufio.NewWriter(c.spool)
	}
	if slices.Contains(formats, "csv") {
		if c.csvFile, err = create(filepath.Join(root, "report.csv")); err != nil {
			return nil, errors.Join(err, c.Close())
		}
		c.csv = csv.NewWriter(c.csvFile)
		if err := c.csv.Write([]string{"endpoint", "host", "path", "groups", "priority", "rules", "params", "url_variants", "observed_statuses", "sources", "found"}); err != nil {
			return nil, errors.Join(err, c.Close())
		}
	}
	return c, nil
}

func create(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
}

// Close releases the collector's files. It is safe to call it twice.
func (c *Collector) Close() error {
	var errs []error
	for _, f := range []**os.File{&c.csvFile, &c.spool} {
		if *f != nil {
			errs = append(errs, (*f).Close())
			*f = nil
		}
	}
	return errors.Join(errs...)
}

// Add analyzes a URL and the patterns that were found in its content.
func (c *Collector) Add(r model.URLRecord, matches []model.ContentMatch) error {
	u := r.URL
	key := u.Origin() + u.Path
	if c.cur == nil || c.cur.key != key {
		if err := c.flush(); err != nil {
			return err
		}
		c.cur = &current{key: key, url: u, hits: map[string]analyze.Hit{}, hitLines: map[string]int{}, params: map[string]bool{}, statuses: map[int]bool{}, sources: map[string]bool{}}
		set, hits := analyze.Path(u, r.RegisteredDomain)
		c.cur.set = set
		for _, h := range hits {
			c.cur.add(h, 0)
		}
	}
	c.urls++
	c.cur.variants++
	for _, h := range analyze.Query(r) {
		c.cur.add(h, 0)
	}
	for _, m := range matches {
		if h, ok := analyze.ContentHit(u, m); ok {
			c.cur.add(h, m.Line)
		}
	}
	for _, o := range r.Observed {
		c.cur.statuses[o.Status] = true
		if o.Method != "HEAD" {
			c.content[o.Content]++
		}
		if o.Status == 500 && !c.cur.statusHit {
			c.cur.statusHit = true
			c.cur.add(analyze.ServerError(u), 0)
		}
	}
	for _, p := range u.ParamNames() {
		if len(c.cur.params) < maxNames {
			c.cur.params[c.name(p)] = true
		}
	}
	for _, t := range r.Tools {
		c.cur.sources[t] = true
	}
	return nil
}

// add keeps the first hit of every lead, so its example does not depend on
// anything but the order of the URLs.
func (cur *current) add(h analyze.Hit, line int) {
	k := h.Rule.ID + " " + h.Key
	if _, ok := cur.hits[k]; !ok {
		cur.hits[k], cur.hitLines[k] = h, line
	}
}

func (c *Collector) show(url string) string {
	if c.secrets {
		return url
	}
	return analyze.Display(url)
}

// name makes a parameter name safe to show. A name can hold a credential when
// a link lost its "=".
func (c *Collector) name(s string) string {
	if c.secrets {
		return s
	}
	return analyze.Hide(s)
}

func (c *Collector) flush() error {
	cur := c.cur
	if cur == nil {
		return nil
	}
	c.cur = nil
	statuses := slices.Sorted(maps.Keys(cur.statuses))
	gone := analyze.NotFound(statuses)
	e := Endpoint{Endpoint: c.show(cur.key), Host: cur.url.Host, Path: strings.TrimPrefix(c.show(cur.key), cur.url.Origin()), Groups: cur.set.IDs(),
		Rules: []string{}, Params: append([]string{}, slices.Sorted(maps.Keys(cur.params))...), Variants: cur.variants,
		Statuses: append([]int{}, statuses...), Sources: append([]string{}, slices.Sorted(maps.Keys(cur.sources))...), Found: []Found{}}
	for _, k := range slices.Sorted(maps.Keys(cur.hits)) {
		h := cur.hits[k]
		c.lead(h, cur.hitLines[k], cur.url.Host, statuses)
		e.Priority = max(e.Priority, h.Rule.PriorityFor(gone))
		if !slices.Contains(e.Rules, h.Rule.ID) {
			e.Rules = append(e.Rules, h.Rule.ID)
		}
		if h.Rule.Where == analyze.InContent {
			e.Found = append(e.Found, Found{Rule: h.Rule.ID, Value: h.Evidence, Line: cur.hitLines[k]})
		}
	}

	c.endpoints++
	c.answers[answer(statuses)]++
	h := c.hosts[cur.url.Host]
	if h == nil {
		h = &host{Name: cur.url.Host, Groups: make([]int, len(analyze.Groups))}
		c.hosts[cur.url.Host] = h
	}
	h.Endpoints++
	for i := range analyze.Groups {
		if cur.set.Has(i) {
			c.groups[i]++
			h.Groups[i]++
			c.example(i, e)
		}
	}
	if c.spoolW != nil {
		b, err := marshal(e)
		if err != nil {
			return err
		}
		if _, err := c.spoolW.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	if c.csv != nil {
		var found []string
		for _, f := range e.Found {
			found = append(found, f.Rule+": "+f.Value)
		}
		return c.csv.Write(Row(e.Endpoint, e.Host, e.Path, strings.Join(e.Groups, " "), e.Priority.String(), strings.Join(e.Rules, " "),
			strings.Join(e.Params, " "), strconv.Itoa(e.Variants), joinInts(e.Statuses, " "), strings.Join(e.Sources, " "), strings.Join(found, "; ")))
	}
	return nil
}

// lead counts an endpoint towards a lead.
func (c *Collector) lead(h analyze.Hit, line int, hostName string, statuses []int) {
	id := h.Rule.ID
	if c.leads[id] == nil {
		c.leads[id] = map[string]*Lead{}
	}
	l := c.leads[id][h.Key]
	if l == nil {
		if len(c.leads[id]) == maxLeads {
			c.truncated[id] = true
			return
		}
		l = &Lead{Target: c.show(h.Target), Host: hostName, Evidence: c.name(h.Evidence), Line: line, Statuses: []int{}}
		c.leads[id][h.Key] = l
	}
	l.Endpoints++
	l.unknown = l.unknown || len(statuses) == 0
	for _, s := range statuses {
		if i, found := slices.BinarySearch(l.Statuses, s); !found {
			l.Statuses = slices.Insert(l.Statuses, i, s)
		}
	}
}

// example keeps the endpoints with the highest priority, and the first ones
// among equals.
func (c *Collector) example(group int, e Endpoint) {
	list := c.examples[group]
	i := len(list)
	for i > 0 && list[i-1].Priority < e.Priority {
		i--
	}
	if i >= maxGroupExamples {
		return
	}
	list = slices.Insert(list, i, e)
	c.examples[group] = list[:min(len(list), maxGroupExamples)]
}

func answer(statuses []int) int {
	best := answerNone
	for _, s := range statuses {
		kind := answerError
		switch {
		case s < 300:
			kind = answerOK
		case s < 400:
			kind = answerRedirect
		case s == 401 || s == 403:
			kind = answerDenied
		case s == 404 || s == 410:
			kind = answerMissing
		}
		best = min(best, kind)
	}
	return best
}

func joinInts(v []int, sep string) string {
	var out []string
	for _, n := range v {
		out = append(out, strconv.Itoa(n))
	}
	return strings.Join(out, sep)
}

// Row makes a CSV row safe to open: a spreadsheet would run a cell that starts
// like a formula, and names of parameters come from the target.
func Row(cells ...string) []string {
	for i, s := range cells {
		if s != "" && strings.IndexByte("=+-@\t\r", s[0]) >= 0 {
			cells[i] = "'" + s
		}
	}
	return cells
}

// marshal encodes without HTML escaping, so "&" stays readable in URLs.
func marshal(v any) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return []byte(strings.TrimSuffix(b.String(), "\n")), err
}

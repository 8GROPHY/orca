// Package report turns a run's URLs into a security analysis report: endpoints
// by group, and leads for manual review by priority.
package report

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/model"
)

// Formats a report can be written in.
var Formats = []string{"html", "md", "json", "csv"}

// Limits that keep memory and the readable formats small. The JSON and CSV
// reports list every endpoint.
const (
	maxLeads         = 2000 // per rule
	maxGroupExamples = 50
	maxNames         = 50 // parameter names per endpoint
	maxTop           = 25 // endpoints to look at first
)

// Lead is one thing to check by hand.
type Lead struct {
	Priority  analyze.Priority `json:"priority"`
	Target    string           `json:"target"`
	Host      string           `json:"host"`
	Evidence  string           `json:"evidence,omitempty"`
	File      string           `json:"file,omitempty"` // original source in a source map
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
	Title    string           `json:"title,omitempty"`
	Groups   []string         `json:"groups"`
	Priority analyze.Priority `json:"priority"`
	Score    int              `json:"score"`
	Reasons  []intel.Factor   `json:"reasons"`
	Rules    []string         `json:"rules"`
	Params   []string         `json:"params"`
	Variants int              `json:"url_variants"`
	Statuses []int            `json:"observed_statuses"`
	Methods  []string         `json:"code_methods"` // that code uses
	Sources  []string         `json:"sources"`
	Found    []Found          `json:"found"` // in the content of its responses
}

// Found is a value that a pattern extracted from the content of a page.
type Found struct {
	Rule  string `json:"rule"`
	Value string `json:"value"`
	File  string `json:"file,omitempty"`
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

// Collector takes the endpoints of a run one by one.
type Collector struct {
	formats []string
	secrets bool

	leads     map[string]map[string]*Lead // by rule and key
	truncated map[string]bool             // rules with more than maxLeads
	hosts     map[string]*host
	groups    []int
	examples  []intel.Top[Endpoint] // of each group
	top       intel.Top[Endpoint]
	routes    []model.Route
	answers   [answers]int
	content   [model.ContentRead + 1]int // responses by how much was read
	urls      int
	endpoints int

	csvFile *os.File
	csv     *csv.Writer
	spool   *os.File // endpoints as JSON, one per line
	spoolW  *bufio.Writer
}

// NewCollector starts a report. The CSV report grows in root while URLs are
// added, and spool holds temporary data.
func NewCollector(root, spool string, formats []string, includeSecrets bool) (*Collector, error) {
	c := &Collector{formats: formats, secrets: includeSecrets, leads: map[string]map[string]*Lead{}, truncated: map[string]bool{},
		hosts: map[string]*host{}, groups: make([]int, len(analyze.Groups)), examples: make([]intel.Top[Endpoint], len(analyze.Groups)), top: intel.Top[Endpoint]{Limit: maxTop}}
	for i := range c.examples {
		c.examples[i].Limit = maxGroupExamples
	}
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
		if err := c.csv.Write([]string{"endpoint", "host", "path", "groups", "priority", "score", "reasons", "rules", "params", "url_variants", "observed_statuses", "sources", "found"}); err != nil {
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

// Add adds an endpoint. They must come in the order of the store.
func (c *Collector) Add(in *intel.Endpoint) error {
	address := c.show(in.Key)
	e := Endpoint{Endpoint: address, Host: in.URL.Host, Path: strings.TrimPrefix(address, in.URL.Origin()), Title: c.name(in.Title), Groups: in.Groups.IDs(),
		Priority: in.Priority(), Score: in.Score, Reasons: []intel.Factor{}, Rules: []string{}, Params: []string{}, Variants: in.Variants,
		Statuses: append([]int{}, in.Statuses...), Methods: append([]string{}, in.NamedMethods...), Sources: append([]string{}, in.Sources...), Found: []Found{}}
	for _, f := range in.Factors {
		f.Why = c.name(f.Why)
		e.Reasons = append(e.Reasons, f)
	}
	for _, p := range in.Params[:min(len(in.Params), maxNames)] {
		e.Params = append(e.Params, c.name(p))
	}
	for _, h := range in.Hits {
		c.lead(h, in.URL.Host, in.Statuses)
		if !slices.Contains(e.Rules, h.Rule.ID) {
			e.Rules = append(e.Rules, h.Rule.ID)
		}
		if h.Rule.Where == analyze.InContent {
			e.Found = append(e.Found, Found{Rule: h.Rule.ID, Value: h.Evidence, File: h.File, Line: h.Line})
		}
	}

	c.urls += in.Variants
	c.endpoints++
	c.answers[answer(in.Statuses)]++
	for i, n := range in.Read {
		c.content[i] += n
	}
	h := c.hosts[in.URL.Host]
	if h == nil {
		h = &host{Name: in.URL.Host, Groups: make([]int, len(analyze.Groups))}
		c.hosts[in.URL.Host] = h
	}
	h.Endpoints++
	for i := range analyze.Groups {
		if in.Groups.Has(i) {
			c.groups[i]++
			h.Groups[i]++
			c.examples[i].Add(e.Score+1, e.Endpoint, e) // also those without any points
		}
	}
	c.top.Add(e.Score, e.Endpoint, e)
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
		return c.csv.Write(Row(e.Endpoint, e.Host, e.Path, strings.Join(e.Groups, " "), e.Priority.String(), strconv.Itoa(e.Score), Why(e.Reasons),
			strings.Join(e.Rules, " "), strings.Join(e.Params, " "), strconv.Itoa(e.Variants), joinInts(e.Statuses, " "), strings.Join(e.Sources, " "), strings.Join(found, "; ")))
	}
	return nil
}

// Why joins the reasons for a score.
func Why(factors []intel.Factor) string {
	var out []string
	for _, f := range factors {
		out = append(out, f.Why)
	}
	return strings.Join(out, "; ")
}

// AddRoutes adds what code, forms and API descriptions name.
func (c *Collector) AddRoutes(routes []model.Route) {
	for _, r := range routes {
		r.Target, r.Page = c.show(r.Target), c.show(r.Page)
		params := []string{}
		for _, p := range r.Params {
			params = append(params, c.name(p))
		}
		r.Params = params
		c.routes = append(c.routes, r)
	}
}

// lead counts an endpoint towards a lead.
func (c *Collector) lead(h intel.Hit, hostName string, statuses []int) {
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
		l = &Lead{Target: c.show(h.Target), Host: hostName, Evidence: c.name(h.Evidence), File: h.File, Line: h.Line, Statuses: []int{}}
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

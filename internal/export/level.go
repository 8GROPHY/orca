package export

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/report"
	"github.com/8GROPHY/orca/internal/urlx"
)

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// record is the exported form of a URL.
type record struct {
	URL              string                   `json:"url"`
	Scheme           string                   `json:"scheme"`
	Host             string                   `json:"host"`
	Port             int                      `json:"port"`
	RegisteredDomain string                   `json:"registered_domain"`
	Path             string                   `json:"path"`
	Query            string                   `json:"query,omitempty"`
	Params           []string                 `json:"params,omitempty"`
	Extension        string                   `json:"extension,omitempty"`
	Sources          []string                 `json:"sources"`
	Provenance       []model.Provenance       `json:"provenance"`
	FirstSeen        string                   `json:"first_seen"`
	LastSeen         string                   `json:"last_seen"`
	Observed         []model.ObservedResponse `json:"observed,omitempty"`
	Redacted         bool                     `json:"redacted,omitempty"`

	line line // for every level
	js   bool
}

// newRecord returns the exported form of a URL, encoded in the formats.
func newRecord(r model.URLRecord, redact bool, formats []string) (*record, error) {
	out := exported(r, redact)
	var err error
	out.line, err = newLine(formats, out, r.URL.Origin()+r.URL.Path, out.URL, out.cells)
	return out, err
}

func exported(r model.URLRecord, redact bool) *record {
	u := r.URL
	out := &record{URL: u.Normalized, Scheme: u.Scheme, Host: u.Host, Port: u.Port, RegisteredDomain: r.RegisteredDomain,
		Path: u.Path, Query: u.Query, Params: u.ParamNames(), Extension: u.Extension(), Sources: r.Tools,
		Provenance: r.Provenance, FirstSeen: stamp(r.FirstSeen), LastSeen: stamp(r.LastSeen), Observed: r.Observed, js: u.IsJavaScript()}
	if !redact {
		return out
	}
	out.URL = urlx.Redact(u.Normalized)
	_, out.Query, _ = strings.Cut(out.URL, "?")
	out.Redacted = out.URL != u.Normalized
	out.Provenance = slices.Clone(r.Provenance)
	for i := range out.Provenance {
		p := &out.Provenance[i]
		original := urlx.Redact(p.Original)
		out.Redacted = out.Redacted || original != p.Original
		p.Original, p.Parent = original, urlx.Redact(p.Parent)
	}
	out.Observed = slices.Clone(r.Observed)
	for i := range out.Observed {
		out.Observed[i].Title = analyze.Hide(out.Observed[i].Title)
	}
	return out
}

// Endpoint is the exported form of everything known about an address without
// its query.
type Endpoint struct {
	Endpoint         string         `json:"endpoint"`
	Host             string         `json:"host"`
	RegisteredDomain string         `json:"registered_domain"`
	Path             string         `json:"path"`
	Title            string         `json:"title,omitempty"`
	Score            int            `json:"score"`
	Reasons          []intel.Factor `json:"reasons"`
	Groups           []string       `json:"groups"`
	Tags             []string       `json:"tags,omitempty"`
	Params           []string       `json:"params"`
	Variants         int            `json:"url_variants"`
	Sources          []string       `json:"sources"`
	Methods          []string       `json:"observed_methods,omitempty"`
	CodeMethods      []string       `json:"code_methods,omitempty"`
	Statuses         []int          `json:"observed_statuses,omitempty"`
	FirstSeen        string         `json:"first_seen"`
	LastSeen         string         `json:"last_seen"`
}

var endpointColumns = []string{"endpoint", "host", "registered_domain", "path", "title", "score", "reasons", "groups", "tags", "params", "url_variants",
	"sources", "observed_methods", "code_methods", "observed_statuses", "first_seen", "last_seen"}

// NewEndpoint returns the exported form of an endpoint.
func NewEndpoint(in *intel.Endpoint, redact bool) *Endpoint {
	e := &Endpoint{Endpoint: in.Key, Host: in.URL.Host, RegisteredDomain: in.RegisteredDomain, Path: in.URL.Path, Title: in.Title, Score: in.Score,
		Reasons: append([]intel.Factor{}, in.Factors...), Groups: in.Groups.IDs(), Tags: in.Tags, Params: append([]string{}, in.Params...), Variants: in.Variants,
		Sources: in.Sources, Methods: in.Methods, CodeMethods: in.NamedMethods, Statuses: in.Statuses, FirstSeen: stamp(in.FirstSeen), LastSeen: stamp(in.LastSeen)}
	if redact {
		e.Endpoint, e.Path, e.Title = analyze.Hide(e.Endpoint), analyze.Hide(e.Path), analyze.Hide(e.Title)
		for i := range e.Params {
			e.Params[i] = analyze.Hide(e.Params[i])
		}
		for i := range e.Reasons {
			e.Reasons[i].Why = analyze.Hide(e.Reasons[i].Why)
		}
	}
	return e
}

func (e *Endpoint) cells() []string {
	var st []string
	for _, s := range e.Statuses {
		st = append(st, strconv.Itoa(s))
	}
	return []string{e.Endpoint, e.Host, e.RegisteredDomain, e.Path, e.Title, strconv.Itoa(e.Score), report.Why(e.Reasons), strings.Join(e.Groups, " "),
		strings.Join(e.Tags, " "), strings.Join(e.Params, " "), strconv.Itoa(e.Variants), strings.Join(e.Sources, " "), strings.Join(e.Methods, " "),
		strings.Join(e.CodeMethods, " "), strings.Join(st, " "), e.FirstSeen, e.LastSeen}
}

var urlColumns = []string{"url", "scheme", "host", "port", "registered_domain", "path", "params", "extension",
	"sources", "observed_statuses", "first_seen", "last_seen"}

func (r *record) cells() []string {
	var st []string
	for _, o := range r.Observed {
		st = append(st, strconv.Itoa(o.Status))
	}
	return []string{r.URL, r.Scheme, r.Host, strconv.Itoa(r.Port), r.RegisteredDomain, r.Path, strings.Join(r.Params, " "),
		r.Extension, strings.Join(r.Sources, " "), strings.Join(slices.Compact(st), " "), r.FirstSeen, r.LastSeen}
}

// level writes the files of one directory level.
type level struct {
	urls       *list
	endpoints  *list // not as text
	js, params *file // text only
	priority   *file // text only; the other formats have the score of every endpoint
	top        intel.Top[*Endpoint]
}

// maxPriority is how many endpoints priority.txt lists.
const maxPriority = 500

func newLevel(dir string, o Options) (*level, error) {
	l := &level{top: intel.Top[*Endpoint]{Limit: maxPriority}}
	var err error
	l.urls, err = newList(dir, "urls", o.Formats, urlColumns)
	if f := only(o.Formats, "json", "jsonl", "csv"); err == nil && len(f) > 0 {
		l.endpoints, err = newList(dir, "endpoints", f, endpointColumns)
	}
	if slices.Contains(o.Formats, "txt") {
		if err == nil {
			l.js, err = create(filepath.Join(dir, "javascript.txt"))
		}
		if err == nil {
			l.params, err = create(filepath.Join(dir, "parameterized.txt"))
		}
		if err == nil {
			l.priority, err = create(filepath.Join(dir, "priority.txt"))
		}
	}
	if err != nil {
		return nil, errors.Join(err, l.closeFiles())
	}
	return l, nil
}

func (l *level) add(r *record) error {
	errs := []error{l.urls.write(r.line)}
	if l.js != nil && r.js {
		errs = append(errs, l.js.uniqueLine(r.line.key, r.URL))
	}
	if l.params != nil && len(r.Params) > 0 {
		errs = append(errs, l.params.uniqueLine(r.line.key, r.URL))
	}
	return errors.Join(errs...)
}

// addEndpoint takes an endpoint and its encoded form.
func (l *level) addEndpoint(e *Endpoint, encoded line) error {
	if l.priority != nil {
		l.top.Add(e.Score, e.Endpoint, e)
	}
	if l.endpoints == nil {
		return nil
	}
	return l.endpoints.write(encoded)
}

func (l *level) close() error {
	var errs []error
	if l.priority != nil {
		_, err := l.priority.w.WriteString("# score\tendpoint\treasons\n")
		errs = append(errs, err)
		for _, e := range l.top.List() {
			_, err := fmt.Fprintf(l.priority.w, "%d\t%s\t%s\n", e.Score, e.Endpoint, report.Why(e.Reasons))
			errs = append(errs, err)
		}
	}
	return errors.Join(append(errs, l.closeFiles())...)
}

func (l *level) closeFiles() error {
	var errs []error
	for _, f := range []*list{l.urls, l.endpoints} {
		if f != nil {
			errs = append(errs, f.close())
		}
	}
	for _, f := range []*file{l.js, l.params, l.priority} {
		if f != nil {
			errs = append(errs, f.close())
		}
	}
	return errors.Join(errs...)
}

// file is a buffered output file.
type file struct {
	f    *os.File
	w    *bufio.Writer
	key  string
	seen map[string]struct{}
}

func create(path string) (*file, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &file{f: f, w: bufio.NewWriter(f), seen: map[string]struct{}{}}, nil
}

// uniqueLine writes a line unless it was already written for the same
// endpoint. Two URLs can become equal once secrets are redacted.
func (f *file) uniqueLine(key, line string) error {
	if key != f.key {
		f.key = key
		clear(f.seen)
	}
	if _, dup := f.seen[line]; dup {
		return nil
	}
	f.seen[line] = struct{}{}
	_, err := f.w.WriteString(line + "\n")
	return err
}

// marshal encodes without HTML escaping, so "&" stays readable in URLs.
func marshal(v any) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return []byte(strings.TrimSuffix(b.String(), "\n")), err
}

func (f *file) json(v any) error {
	b, err := marshal(v)
	if err != nil {
		return err
	}
	_, err = f.w.Write(append(b, '\n'))
	return err
}

func (f *file) close() error { return errors.Join(f.w.Flush(), f.f.Close()) }

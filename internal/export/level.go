package export

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/model"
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

	endpointKey string
	js          bool
}

func newRecord(r model.URLRecord, redact bool) *record {
	u := r.URL
	out := &record{URL: u.Normalized, Scheme: u.Scheme, Host: u.Host, Port: u.Port, RegisteredDomain: r.RegisteredDomain,
		Path: u.Path, Query: u.Query, Params: u.ParamNames(), Extension: u.Extension(), Sources: r.Tools,
		Provenance: r.Provenance, FirstSeen: stamp(r.FirstSeen), LastSeen: stamp(r.LastSeen), Observed: r.Observed,
		endpointKey: u.Origin() + u.Path, js: u.IsJavaScript()}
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
	return out
}

// endpoint groups URLs with the same scheme, host, port and path.
type endpoint struct {
	Endpoint         string   `json:"endpoint"`
	Host             string   `json:"host"`
	RegisteredDomain string   `json:"registered_domain"`
	Path             string   `json:"path"`
	Params           []string `json:"params"`
	Variants         int      `json:"url_variants"`
	Sources          []string `json:"sources"`
	Methods          []string `json:"observed_methods,omitempty"`
	Statuses         []int    `json:"observed_statuses,omitempty"`
	FirstSeen        string   `json:"first_seen"`
	LastSeen         string   `json:"last_seen"`
}

func union[T string | int](a, b []T) []T {
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	return slices.Compact(out)
}

func (e *endpoint) merge(r *record) {
	e.Variants++
	e.Params, e.Sources = union(e.Params, r.Params), union(e.Sources, r.Sources)
	for _, o := range r.Observed {
		e.Methods, e.Statuses = union(e.Methods, []string{o.Method}), union(e.Statuses, []int{o.Status})
	}
	if e.FirstSeen == "" || r.FirstSeen < e.FirstSeen { // fixed-width timestamps sort as text
		e.FirstSeen = r.FirstSeen
	}
	e.LastSeen = max(e.LastSeen, r.LastSeen)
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
	endpoints  *list // JSON formats only
	js, params *file // text only
	cur        *endpoint
}

func newLevel(dir string, o Options) (*level, error) {
	l := &level{}
	var err error
	l.urls, err = newList(dir, "urls", o.Formats, urlColumns)
	if f := only(o.Formats, "json", "jsonl"); err == nil && len(f) > 0 {
		l.endpoints, err = newList(dir, "endpoints", f, nil)
	}
	if slices.Contains(o.Formats, "txt") {
		if err == nil {
			l.js, err = create(filepath.Join(dir, "javascript.txt"))
		}
		if err == nil {
			l.params, err = create(filepath.Join(dir, "parameterized.txt"))
		}
	}
	if err != nil {
		return nil, errors.Join(err, l.closeFiles())
	}
	return l, nil
}

func (l *level) add(r *record) error {
	errs := []error{l.urls.add(r, r.endpointKey, r.URL, r.cells)}
	if l.js != nil && r.js {
		errs = append(errs, l.js.uniqueLine(r.endpointKey, r.URL))
	}
	if l.params != nil && len(r.Params) > 0 {
		errs = append(errs, l.params.uniqueLine(r.endpointKey, r.URL))
	}
	if l.endpoints != nil {
		if l.cur == nil || l.cur.Endpoint != r.endpointKey {
			errs = append(errs, l.flushEndpoint())
			l.cur = &endpoint{Endpoint: r.endpointKey, Host: r.Host, RegisteredDomain: r.RegisteredDomain, Path: r.Path, Params: []string{}}
		}
		l.cur.merge(r)
	}
	return errors.Join(errs...)
}

func (l *level) flushEndpoint() error {
	if l.cur == nil {
		return nil
	}
	return l.endpoints.add(l.cur, "", "", nil)
}

func (l *level) close() error {
	return errors.Join(l.flushEndpoint(), l.closeFiles())
}

func (l *level) closeFiles() error {
	var errs []error
	for _, f := range []*list{l.urls, l.endpoints} {
		if f != nil {
			errs = append(errs, f.close())
		}
	}
	for _, f := range []*file{l.js, l.params} {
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

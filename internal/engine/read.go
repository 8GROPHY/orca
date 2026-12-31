package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/8GROPHY/orca/internal/adapter"
	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/mine"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/proxy"
	"github.com/8GROPHY/orca/internal/urlx"
)

// fromMapComment is the source of the address of a source map.
const fromMapComment = "source-map-reference"

// maxText is how much text of one response is read. Source maps may be larger.
const (
	maxText    = 4 << 20
	maxMapText = 32 << 20
)

// pages remembers what a run has read, so that a page which two crawlers open
// is read once.
type pages struct {
	mu    sync.Mutex
	title map[string]string            // by URL and hash of the content
	ranBy map[string]urlx.URL          // the first page that runs a script of another host, by the URL of the script or of its source map
	bases map[string]map[string]string // values of names such as API_URL, by the site whose scripts have them
}

func newPages() pages {
	return pages{title: map[string]string{}, ranBy: map[string]urlx.URL{}, bases: map[string]map[string]string{}}
}

func (p *pages) known(key string) (title string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	title, ok = p.title[key]
	return title, ok
}

func (p *pages) remember(key, title string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.title[key] = title
}

// runs notes which page runs scripts of other hosts. Their source maps count
// as scripts too.
func (p *pages) runs(page urlx.URL, scripts []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range scripts {
		if u, err := urlx.Parse(s); err == nil && u.Host != page.Host {
			if _, ok := p.ranBy[u.Normalized]; !ok {
				p.ranBy[u.Normalized] = page
			}
		}
	}
}

func (p *pages) document(script urlx.URL) urlx.URL {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ranBy[script.Normalized]
}

// site returns the origin that addresses in a script are relative to.
func (p *pages) site(script urlx.URL) string {
	if d := p.document(script); d.Host != "" {
		return d.Origin()
	}
	return script.Origin()
}

// learn adds the bases of one script to those of its site.
func (p *pages) learn(script urlx.URL, bases map[string]string) {
	site := p.site(script)
	p.mu.Lock()
	defer p.mu.Unlock()
	known := p.bases[site]
	if known == nil {
		known = map[string]string{}
		p.bases[site] = known
	}
	for name, v := range bases {
		if old, ok := known[name]; ok && old != v {
			v = mine.Ambiguous
		}
		known[name] = v
	}
}

// base returns the value of a name in the scripts of a site.
func (p *pages) base(site, name string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.bases[site][name]
	return v, ok && v != mine.Ambiguous
}

// content reads a response: for patterns, for the endpoints it names, and for
// what identifies it later. The response itself is not kept, and evidence of a
// credential is shortened.
func (s *sink) content(c proxy.Content) {
	limit := maxText
	if c.URL.Extension() == "map" {
		limit = maxMapText
	}
	text, state := analyze.Text(c.Body, c.Header.Get("Content-Type"), c.Header.Get("Content-Encoding"), c.Truncated, limit)
	out := model.Content{URL: c.URL, Method: c.Method, Status: c.Status, State: state, Size: int64(len(text))}
	var found mine.Result
	if len(text) > 0 {
		hash := fingerprint(c, text)
		if state == model.ContentRead {
			out.Hash = hash
		}
		key := hash + " " + c.URL.Normalized
		title, known := s.x.pages.known(key)
		if out.Title = title; !known {
			found = mine.Read(mine.Page{URL: c.URL, Type: c.Header.Get("Content-Type"), Body: string(text), SourceMap: c.Header.Get("SourceMap"),
				Document: s.x.pages.document(c.URL)})
			out.Title = found.Title
			out.Matches = matches(c.URL.Host, text, found.Files)
			s.x.pages.remember(key, found.Title)
			s.x.pages.runs(c.URL, found.Scripts)
			s.x.pages.learn(c.URL, found.Bases)
			if page := s.x.pages.document(c.URL); page.Host != "" {
				s.x.pages.runs(page, found.Maps)
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range found.Routes {
		if r.Host != "" && !s.route(r, c.URL) {
			continue
		}
		out.Routes = append(out.Routes, r)
	}
	for _, m := range found.Maps {
		if u, err := urlx.Parse(m); err == nil && s.x.gate.Check(u).Allowed {
			s.own(u, fromMapComment, c.URL)
		}
	}
	s.batch.Contents = append(s.batch.Contents, out)
	_ = s.maybeFlush() // the error is kept and returned by flush
}

// What differs between two copies of the same page: random tokens, times and
// other long numbers, and the address that was asked for.
var volatile = regexp.MustCompile(`[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|[A-Za-z0-9+_=]{16,}|[0-9]{6,}`)

// fingerprint identifies the content of a response. For pages it leaves out
// what is different every time.
func fingerprint(c proxy.Content, text []byte) string {
	if isPage(c) {
		if len(c.URL.Path) > 1 {
			text = bytes.ReplaceAll(text, []byte(c.URL.Path), nil)
		}
		text = volatile.ReplaceAllFunc(text, func(m []byte) []byte {
			if bytes.IndexFunc(m, unicode.IsDigit) < 0 {
				return m // a long word
			}
			return nil
		})
	}
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:8])
}

func isPage(c proxy.Content) bool {
	return strings.Contains(strings.ToLower(c.Header.Get("Content-Type")), "html")
}

// maxCopies is how many addresses with the same page a tool may read.
const maxCopies = 5

// repeated reports whether the tool has read the same page under enough other
// addresses, see proxy.Hooks.
func (s *sink) repeated(c proxy.Content) bool {
	text, _ := analyze.Text(c.Body, c.Header.Get("Content-Type"), c.Header.Get("Content-Encoding"), c.Truncated, maxText)
	if len(text) == 0 {
		return false
	}
	hash, address := fingerprint(c, text), c.URL.Origin()+c.URL.Path
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.copies == nil {
		s.copies = map[string]map[string]bool{}
	}
	seen := s.copies[hash]
	if seen == nil {
		seen = map[string]bool{}
		s.copies[hash] = seen
	}
	if seen[address] {
		return false
	}
	if len(seen) == maxCopies {
		return true
	}
	seen[address] = true
	return false
}

// matches applies the patterns to a page, or to the original files in a source
// map, where a line number means something.
func matches(host string, text []byte, files []mine.File) []model.ContentMatch {
	if len(files) == 0 {
		return analyze.Content(host, text)
	}
	var out []model.ContentMatch
	for _, f := range files {
		for _, m := range analyze.Content(host, []byte(f.Text)) {
			m.File = f.Name
			out = append(out, m)
		}
	}
	return out
}

// route records the address of a route and reports whether it is in scope.
func (s *sink) route(r model.Route, page urlx.URL) bool {
	u, err := urlx.Parse(r.Target)
	if err != nil {
		return false
	}
	d := s.x.gate.Check(u)
	switch {
	case !d.Allowed && r.URL != "":
		s.batch.Rejected = append(s.batch.Rejected, model.Rejected{URL: u.Normalized, Tool: adapter.Builtin, Reason: d.Reason})
	case d.Allowed && r.URL != "":
		if u, err = urlx.Parse(r.URL); err == nil {
			s.own(u, r.Source, page)
		}
	}
	return d.Allowed
}

// own records an in-scope URL that ORCA itself read on a page.
func (s *sink) own(u urlx.URL, source string, page urlx.URL) {
	s.batch.Discoveries = append(s.batch.Discoveries, model.Discovery{URL: u, Tool: adapter.Builtin, Source: source, Parent: page.Normalized, Seen: time.Now()})
}

// named records a host in scope that a response named.
func (s *sink) named(from urlx.URL, source, host string) {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	u, err := urlx.Parse("https://" + host + "/")
	if err != nil || !s.x.gate.Check(u).Allowed {
		return
	}
	u.Original = host
	s.mu.Lock()
	defer s.mu.Unlock()
	s.own(u, source, from)
	_ = s.maybeFlush()
}

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"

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
	title map[string]string   // by URL and hash of the content
	ranBy map[string]urlx.URL // the first page that runs a script of another host, by the URL of the script or of its source map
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
		sum := sha256.Sum256(text)
		hash := hex.EncodeToString(sum[:8])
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

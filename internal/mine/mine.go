// Package mine finds endpoints that nothing links to: addresses in scripts,
// the original sources in source maps, forms, and API descriptions.
//
// It only reads text that a crawler already received. It sends no requests and
// does not know about scope; the caller decides what may be recorded.
package mine

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

// Sources of a route.
const (
	FromScript    = "javascript"
	FromSourceMap = "source-map"
	FromForm      = "form"
	FromAPI       = "api-description"
	FromGraphQL   = "graphql"
)

// maxRoutes bounds what one page can add.
const maxRoutes = 5000

// Page is a response to look at.
type Page struct {
	URL  urlx.URL
	Type string // the Content-Type header
	Body string // decompressed
	// SourceMap is the SourceMap header, if there is one.
	SourceMap string
	// Document is the page that runs a script. Addresses in a script are
	// relative to it, and not to the server that the script comes from. It may
	// be left empty when it is the same server.
	Document urlx.URL
}

// Result is what a page gave.
type Result struct {
	Routes []model.Route
	Title  string
	// Maps are the addresses of source maps that the page names.
	Maps []string
	// Scripts are the addresses of the scripts that an HTML page runs.
	Scripts []string
	// Files are the original sources that a source map holds.
	Files []File
	// Bases are the names that scripts give to the start of addresses, such as
	// API_URL, with their values: an address, or nothing for the site itself.
	// Other scripts of the site may use a name without saying what it is. A
	// name with several values has the value Ambiguous.
	Bases map[string]string
}

// File is an original source file inside a source map.
type File struct{ Name, Text string }

// Read looks for endpoints in a page.
func Read(p Page) Result {
	var r Result
	c := &collector{page: p.URL}
	if p.Document.Host != "" {
		c.page = p.Document
	}
	if p.SourceMap != "" {
		r.addMap(p.URL, p.SourceMap)
	}
	kind, _, _ := strings.Cut(strings.ToLower(p.Type), ";")
	kind = strings.TrimSpace(kind)
	start := strings.TrimLeft(p.Body[:min(len(p.Body), 1024)], "\ufeff \t\r\n")
	script := p.URL.IsJavaScript() || strings.Contains(kind, "javascript") || strings.Contains(kind, "ecmascript")
	switch {
	case strings.HasPrefix(start, "<") && !strings.Contains(kind, "json"):
		// Also when it was asked for as a script: many sites answer unknown
		// addresses with a page.
		c.page, c.inline = p.URL, true
		r.Title = c.html(p.Body)
		r.Scripts = c.scripts
	case script:
		c.script(p.Body, FromScript, "")
		r.scriptMap(p.URL, p.Body)
	case strings.HasPrefix(start, "{") || strings.HasPrefix(start, ")]}'"):
		if files := sourceFiles(p.Body); files != nil {
			r.Files = files
			for _, f := range files {
				c.script(f.Text, FromSourceMap, f.Name)
			}
			break
		}
		c.describe([]byte(p.Body), false)
	case strings.Contains(kind, "yaml") || p.URL.Extension() == "yaml" || p.URL.Extension() == "yml":
		c.describe([]byte(p.Body), true)
	}
	r.Routes, r.Bases = c.result(), c.bases
	return r
}

var mapComment = regexp.MustCompile(`(?m)^[ \t]*//[#@] ?sourceMappingURL=([^\s'"]+)[ \t]*$|/[*/][#@] ?sourceMappingURL=([^\s'"]+?)[ \t]*(\*/)?\s*$`)

// scriptMap finds the comment that names the source map. It is at the end.
func (r *Result) scriptMap(u urlx.URL, body string) {
	tail := body[max(0, len(body)-4096):]
	all := mapComment.FindAllStringSubmatch(tail, -1)
	if len(all) == 0 {
		return
	}
	last := all[len(all)-1]
	r.addMap(u, cmp.Or(last[1], last[2]))
}

func (r *Result) addMap(u urlx.URL, ref string) {
	if strings.HasPrefix(ref, "data:") {
		return
	}
	if abs, ok := resolve(u, ref); ok && !slices.Contains(r.Maps, abs) {
		r.Maps = append(r.Maps, abs)
	}
}

// resolve turns a reference on a page into an absolute address without
// changing its text more than needed.
func resolve(u urlx.URL, ref string) (string, bool) {
	ref, _, _ = strings.Cut(ref, "#")
	path, query, hasQuery := strings.Cut(ref, "?")
	switch {
	case ref == "":
		return "", false
	case strings.Contains(path, "://"):
		return ref, true
	case strings.HasPrefix(path, "//"):
		return u.Scheme + ":" + ref, true
	case strings.HasPrefix(path, "/"):
	case path == "":
		path = u.Path
	default:
		path = u.Path[:strings.LastIndexByte(u.Path, '/')+1] + path
	}
	var out []string
	segs := strings.Split(path, "/")
	for i, s := range segs {
		switch s {
		case ".", "..":
			if s == ".." && len(out) > 1 {
				out = out[:len(out)-1]
			}
			if i == len(segs)-1 {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	abs := u.Origin() + strings.Join(out, "/")
	if hasQuery {
		abs += "?" + query
	}
	return abs, true
}

// collector gathers the routes of one page without duplicates.
type collector struct {
	page    urlx.URL
	inline  bool // page is certainly the one that runs the scripts
	scripts []string

	order  []string
	routes map[string]*model.Route
	bases  map[string]string
}

const maxParams = 50

func (c *collector) add(r model.Route) {
	key := r.Method + " " + r.Target
	if old := c.routes[key]; old != nil {
		old.Params = mergeParams(old.Params, r.Params)
		return
	}
	if len(c.order) == maxRoutes || len(r.Target) > maxAddress {
		return
	}
	if c.routes == nil {
		c.routes = map[string]*model.Route{}
	}
	r.Params = mergeParams(nil, r.Params)
	c.routes[key] = &r
	c.order = append(c.order, key)
}

func mergeParams(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxParams)]
}

// result returns the routes. A route without a method is left out when the
// same page also names it with one.
func (c *collector) result() []model.Route {
	known := map[string]bool{}
	for _, r := range c.routes {
		if r.Method != "" {
			known[r.Target] = true
		}
	}
	var out []model.Route
	for _, k := range c.order {
		if r := c.routes[k]; r.Method != "" || !known[r.Target] {
			out = append(out, *r)
		}
	}
	return out
}

// address builds a route from a value found in code. base names the unknown
// part in front of it.
func (c *collector) address(r model.Route, base, value string) {
	value, _, _ = strings.Cut(value, "#")
	path, query, _ := strings.Cut(value, "?")
	for pair := range strings.SplitSeq(query, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if name = strings.TrimPrefix(strings.Trim(name, mark), this); name != "" && paramName.MatchString(name) {
			r.Params = append(r.Params, name)
		}
	}
	path, dynamic := placeholders(path)
	if base != "" {
		r.Target = "{" + base + "}" + path
		c.add(r)
		return
	}
	abs, ok := resolve(c.page, path)
	if !ok {
		return
	}
	u, err := urlx.Parse(abs)
	if err != nil {
		return
	}
	if namespaces[u.Host] {
		return
	}
	r.Target, r.Host = u.Normalized, u.Host
	// Values in a query are kept only when all of them are fixed.
	if r.URL = r.Target; query != "" && !strings.Contains(query, mark) {
		r.URL = abs + "?" + query
	}
	if dynamic {
		r.URL = ""
	}
	c.add(r)
}

// namespaces are hosts in the names of XML and JSON formats. Nobody opens
// these addresses.
var namespaces = map[string]bool{"www.w3.org": true, "schemas.xmlsoap.org": true, "schemas.microsoft.com": true, "schemas.openxmlformats.org": true,
	"schemas.android.com": true, "ns.adobe.com": true, "purl.org": true, "json-schema.org": true}

var (
	paramName = regexp.MustCompile(`^[A-Za-z0-9_.$\[\]-]{1,64}$`)
	// colonParam is how routers write a variable part of a path: /users/:id or
	// /users/:id?
	colonParam = regexp.MustCompile(`^:([A-Za-z_][A-Za-z0-9_]*)[?+]?$`)
	// templatePart is a variable part that is not written as code.
	templatePart = regexp.MustCompile(`\$\{[^{}/]*\}|\{\{[^{}/]*\}\}`)
	badName      = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

// placeholders writes the variable parts of a path as {name} and reports
// whether there are any.
func placeholders(path string) (string, bool) {
	dynamic := false
	if strings.Contains(path, mark) {
		dynamic = true
		parts := strings.Split(path, mark)
		for i := 1; i < len(parts); i += 2 {
			parts[i] = "{" + placeholderName(parts[i]) + "}"
		}
		path = strings.Join(parts, "")
	}
	if strings.Contains(path, "{") { // "/users/${id}" or "/users/{{id}}", filled in by other code
		path = templatePart.ReplaceAllStringFunc(path, func(s string) string { return "{" + placeholderName(s) + "}" })
	}
	if strings.ContainsAny(path, ":[") {
		segs := strings.Split(path, "/")
		for i := 1; i < len(segs); i++ {
			if i == 1 && segs[0] != "" || i == 2 && strings.HasSuffix(segs[0], ":") {
				continue // the host
			}
			if m := colonParam.FindStringSubmatch(segs[i]); m != nil {
				segs[i], dynamic = "{"+m[1]+"}", true
			} else if s := segs[i]; len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']' {
				segs[i], dynamic = "{"+placeholderName(strings.Trim(s, "[]."))+"}", true
			}
		}
		path = strings.Join(segs, "/")
	}
	return path, dynamic || strings.Contains(path, "{")
}

// placeholderName leaves out the one-letter names that minifiers give.
func placeholderName(s string) string {
	s = badName.ReplaceAllString(strings.TrimPrefix(s, this), "")
	if len(s) < 2 || len(s) > 40 {
		return "param"
	}
	return s
}

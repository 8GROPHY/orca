package source

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

// Finding is a URL or an asset that a source knows.
type Finding struct {
	Source string
	URL    string       // empty for an asset
	Parent string       // the page that names the URL, if there is one
	Asset  *model.Asset // nil for a URL
}

// errFull ends a query that has found as much as allowed.
var errFull = errors.New("limit reached")

// Query is what a source is asked: everything about one domain. A source gives
// what it knows to URL, Host, Service and Text, in any form and as often as it
// likes: they clean it up, leave out other domains and drop duplicates.
type Query struct {
	Domain string
	// Subdomains says that subdomains may be in scope. Without it, sources of
	// URLs ask for the domain alone.
	Subdomains bool

	source   *Source
	keys     *Keys
	client   *client
	state    *state
	requests atomic.Int64

	inScope func(host string) bool // nil means all
	emit    func(Finding)
	count   func(what string) // of findings that no other source has, see tally
	stop    context.CancelCauseFunc
	limit   int

	mu    sync.Mutex
	seen  map[string]bool
	urls  int64
	hosts int64
}

// key returns the source's key with this position, or "".
func (q *Query) key(i int) string { return q.keys.Get(q.source.Keys[i].Env) }

// bearer returns the value of an Authorization header, or "" without a key.
func (q *Query) bearer() string {
	if k := q.key(0); k != "" {
		return "Bearer " + k
	}
	return ""
}

// covers reports whether a host belongs to the domain.
func (q *Query) covers(host string) bool {
	return host == q.Domain || strings.HasSuffix(host, "."+q.Domain)
}

// first records a finding and reports whether it is new for this source.
func (q *Query) first(key string, n *int64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.seen[key] || len(q.seen) >= q.limit {
		return false
	}
	q.seen[key] = true
	if *n++; len(q.seen) == q.limit {
		q.stop(errFull)
	}
	q.count(key)
	return true
}

// URL reports a URL. Without a scheme, https is assumed.
func (q *Query) URL(raw string) { q.urlOn("", raw) }

func (q *Query) urlOn(page, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	} else if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := urlx.Parse(raw)
	if err != nil || !q.covers(u.Host) {
		return
	}
	q.Host(u.Host)
	// Some services hide parts of what they know behind such characters.
	if strings.ContainsAny(raw, "•…") || q.inScope != nil && !q.inScope(u.Host) {
		return // the host says enough about what is out of scope
	}
	if q.first(u.Normalized, &q.urls) {
		q.emit(Finding{Source: q.source.Name, URL: raw, Parent: page})
	}
}

// Host reports a hostname. A leading *. and a port are ignored.
func (q *Query) Host(name string) { q.Service(model.Asset{Host: name}) }

// Label reports a name relative to the domain, such as "www" or "@".
func (q *Query) Label(label string) {
	label = strings.Trim(strings.TrimSpace(label), ".")
	switch {
	case label == "" || label == "@":
		q.Host(q.Domain)
	case q.covers(strings.ToLower(label)):
		q.Host(label)
	default:
		q.Host(label + "." + q.Domain)
	}
}

// Service reports a host with an address, a port or what runs there. Only Host
// is required.
func (q *Query) Service(a model.Asset) {
	host, ok := cleanHost(a.Host)
	if !ok || !q.covers(host) {
		return
	}
	a.Host, a.Address, a.Detail = host, cleanAddress(a.Address), cleanText(a.Detail)
	if a.Port < 0 || a.Port > 65535 {
		a.Port = 0
	}
	if q.first(host, &q.hosts) {
		q.emit(Finding{Source: q.source.Name, Asset: &model.Asset{Host: host}})
	}
	if a.Address == "" && a.Port == 0 {
		return
	}
	var ignored int64
	if q.first(strings.Join([]string{host, a.Address, strconv.Itoa(a.Port)}, " "), &ignored) {
		q.emit(Finding{Source: q.source.Name, Asset: &a})
	}
}

// Web reports a service that speaks HTTP, and its address as a URL. A scheme
// that is not http or https is left out.
func (q *Query) Web(scheme string, a model.Asset) {
	q.Service(a)
	if scheme = strings.ToLower(scheme); scheme != "http" && scheme != "https" {
		return
	}
	if host, ok := cleanHost(a.Host); ok {
		address := scheme + "://" + host
		if a.Port > 0 {
			address += ":" + strconv.Itoa(a.Port)
		}
		q.URL(address + "/")
	}
}

var textURLRE = regexp.MustCompile("(?i)\\bhttps?://[^\\s\"'<>\\\\^`{|}]+")

var (
	unescapeJSON = strings.NewReplacer(`\/`, `/`, `\u002F`, `/`, `\u002f`, `/`, `\u0026`, `&`, `\n`, ` `, `\r`, ` `, `\t`, ` `, `&amp;`, `&`)
	unescapeURL  = strings.NewReplacer(`%2F`, `/`, `%2f`, `/`, `%3A`, `:`, `%3a`, `:`, `%2E`, `.`, `%2e`, `.`)
)

// Text reports every URL and hostname of the domain in a text, such as a piece
// of code.
func (q *Query) Text(text string) { q.TextOn("", text) }

// TextOn is Text for a piece of a public page, which becomes the parent of the
// URLs.
func (q *Query) TextOn(page, text string) {
	text = unescapeJSON.Replace(text)
	for _, u := range textURLRE.FindAllString(text, -1) {
		q.urlOn(page, strings.TrimRight(u, ".,;:!?)]*'"))
	}
	text = strings.ToLower(unescapeURL.Replace(text))
	for rest := text; ; {
		i := strings.Index(rest, q.Domain)
		if i < 0 {
			return
		}
		start, end := i, i+len(q.Domain)
		for start > 0 && hostChar(rest[start-1]) {
			start--
		}
		name := strings.TrimLeft(rest[start:end], ".-")
		next := rest[end:]
		// example.com.evil.test and example.community are other domains, but a
		// name can end a sentence.
		if !(len(next) > 0 && (hostChar(next[0]) && next[0] != '.' || next[0] == '.' && len(next) > 1 && hostChar(next[1]))) {
			if q.covers(name) {
				q.Host(name)
			}
		}
		rest = next
	}
}

func hostChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}

func cleanHost(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	s, _, _ = strings.Cut(s, "/")
	if s == "" || strings.ContainsAny(s, "@ ") { // certificates also name e-mail addresses
		return "", false
	}
	if h, _, err := urlx.SplitHostPort(s); err == nil {
		s = h
	}
	for strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	s = strings.TrimLeft(s, ".")
	h, err := urlx.NormalizeHost(s)
	return h, err == nil
}

func cleanAddress(s string) string {
	if s = strings.TrimSpace(s); s == "" || !urlx.IsIP(s) {
		return ""
	}
	h, err := urlx.NormalizeHost(s)
	if err != nil {
		return ""
	}
	return h
}

// cleanText makes a short text of a service safe to print.
func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r < 0xa0 {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText-1]) + "…"
	}
	return s
}

const maxText = 200

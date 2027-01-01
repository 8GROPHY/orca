// Package urlx parses and conservatively normalizes discovered URLs.
//
// It does not use net/url for parsing because discovered URLs are frequently
// malformed (for example "/100%"), and rejecting or silently rewriting them
// would lose attack surface.
package urlx

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// NormalizationVersion identifies the rule set documented in docs/SPEC.md
// section 5. Change it whenever Parse would yield a different Normalized value.
const NormalizationVersion = "v1"

const maxURLLength = 16 << 10

var defaultPorts = map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443}

// URL is a parsed URL. Path and Query keep the normalized but otherwise
// undecoded text.
type URL struct {
	Original    string
	Normalized  string
	Scheme      string
	Host        string // A-label hostname or canonical IP, without brackets
	Port        int    // effective port
	Path        string
	Query       string
	HasQuery    bool
	Fragment    string
	HasUserinfo bool
}

// Parse parses an absolute http, https, ws or wss URL.
func Parse(raw string) (URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return URL{}, errors.New("empty URL")
	}
	if len(s) > maxURLLength {
		return URL{}, fmt.Errorf("URL longer than %d bytes", maxURLLength)
	}
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029' || r == '\ufffd' {
			return URL{}, errors.New("URL contains control or invalid characters")
		}
	}
	u := URL{Original: s}
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return URL{}, errors.New("URL has no scheme")
	}
	u.Scheme = strings.ToLower(scheme)
	def, ok := defaultPorts[u.Scheme]
	if !ok {
		return URL{}, fmt.Errorf("unsupported scheme %q", scheme)
	}

	// Browsers treat a backslash like a slash here, so end the authority at
	// one: "https://a.com\@b.com" must not be read as host b.com.
	end := strings.IndexAny(rest, `/?#\`)
	authority, tail := rest, ""
	if end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		u.HasUserinfo = true
		authority = authority[i+1:]
	}
	host, port, err := SplitHostPort(authority)
	if err != nil {
		return URL{}, err
	}
	if u.Host, err = NormalizeHost(host); err != nil {
		return URL{}, err
	}
	u.Port = def
	if port != 0 {
		u.Port = port
	}

	tail, u.Fragment, _ = strings.Cut(tail, "#")
	path, query, hasQuery := strings.Cut(tail, "?")
	u.HasQuery = hasQuery
	if path == "" {
		path = "/"
	}
	u.Path = normalizeEscapes(path)
	u.Query = normalizeEscapes(query)

	u.Normalized = u.Origin() + u.Path
	if hasQuery {
		u.Normalized += "?" + u.Query
	}
	return u, nil
}

// HostPort returns host[:port] with the port omitted when it is the default.
func (u URL) HostPort() string {
	h := u.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if u.DefaultPort() {
		return h
	}
	return h + ":" + strconv.Itoa(u.Port)
}

// DefaultPort reports whether the port is the scheme's default.
func (u URL) DefaultPort() bool { return u.Port == defaultPorts[u.Scheme] }

// Origin returns scheme://host[:port].
func (u URL) Origin() string { return u.Scheme + "://" + u.HostPort() }

// Extension returns the lowercase file extension of the last path segment
// without the dot, or "".
func (u URL) Extension() string {
	seg := u.Path[strings.LastIndexByte(u.Path, '/')+1:]
	i := strings.LastIndexByte(seg, '.')
	if i < 0 || i == len(seg)-1 || len(seg)-i > 12 {
		return ""
	}
	ext := strings.ToLower(seg[i+1:])
	for _, c := range []byte(ext) {
		if !isAlnum(c) {
			return ""
		}
	}
	return ext
}

// IsJavaScript reports whether the extension names a JavaScript resource.
func (u URL) IsJavaScript() bool {
	switch u.Extension() {
	case "js", "mjs", "cjs", "jsx":
		return true
	}
	return false
}

// ParamNames returns the sorted unique query parameter names.
func (u URL) ParamNames() []string {
	seen := map[string]bool{}
	for _, p := range strings.Split(u.Query, "&") {
		name, _, _ := strings.Cut(p, "=")
		if name != "" {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// SplitHostPort splits host[:port], accepting bracketed IPv6. Port is 0 when
// absent.
func SplitHostPort(s string) (string, int, error) {
	host, port := s, ""
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", 0, errors.New("unterminated IPv6 address")
		}
		host = s[1:end]
		if !strings.Contains(host, ":") {
			return "", 0, errors.New("invalid IPv6 address")
		}
		rest := s[end+1:]
		if rest != "" && rest[0] != ':' {
			return "", 0, errors.New("unexpected text after IPv6 address")
		}
		port = strings.TrimPrefix(rest, ":")
	} else if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host, port = s[:i], s[i+1:]
		if strings.Contains(host, ":") {
			return "", 0, errors.New("IPv6 addresses must be in brackets")
		}
	}
	if port == "" {
		return host, 0, nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("invalid port %q", port)
	}
	return host, int(n), nil
}

var idnaProfile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.StrictDomainName(false), // underscores are common in real hostnames
	idna.BidiRule(),
)

// NormalizeHost returns the lowercase A-label form of a hostname or the
// canonical form of an IP address.
func NormalizeHost(h string) (string, error) {
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", errors.New("empty hostname")
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("IPv6 zones are not allowed")
		}
		return ip.Unmap().String(), nil
	}
	a, err := idnaProfile.ToASCII(h)
	if err != nil {
		return "", fmt.Errorf("invalid hostname %q: %w", h, err)
	}
	a = strings.TrimSuffix(strings.ToLower(a), ".")
	if len(a) > 253 {
		return "", errors.New("hostname longer than 253 characters")
	}
	labels := strings.Split(a, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("invalid hostname %q", h)
		}
		for _, c := range []byte(l) {
			if !isAlnum(c) && c != '-' && c != '_' {
				return "", fmt.Errorf("invalid hostname %q", h)
			}
		}
	}
	// Resolvers may read "2130706433", "127.1" or "0x7f.1" as an address. Refuse
	// the ambiguity instead of guessing.
	last := labels[len(labels)-1]
	if isDigits(last) || strings.HasPrefix(last, "0x") {
		return "", fmt.Errorf("ambiguous numeric hostname %q", h)
	}
	// Full-width digits and dots only become an address after mapping.
	if ip, err := netip.ParseAddr(a); err == nil {
		return ip.Unmap().String(), nil
	}
	return a, nil
}

// RegisteredDomain returns the Public Suffix List based registrable domain.
// IP addresses, single labels and public suffixes are returned unchanged.
func RegisteredDomain(host string) string {
	if IsIP(host) {
		return host
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return d
}

// IsPublicSuffix reports whether host is a domain such as co.uk, under which a
// registry sells names. Suffixes that companies run for their customers, such
// as github.io, are not included: they have an owner.
func IsPublicSuffix(host string) bool {
	suffix, icann := publicsuffix.PublicSuffix(host)
	return icann && suffix == host
}

// IsPublic reports whether a hostname belongs to a domain that can exist on the
// internet, unlike localhost or db.corp.internal. A public suffix itself does
// not.
func IsPublic(host string) bool {
	suffix, icann := publicsuffix.PublicSuffix(host)
	return host != suffix && (icann || strings.Contains(suffix, "."))
}

// IsIP reports whether host is an IP literal.
func IsIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// normalizeEscapes uppercases percent-encoding hex and decodes only RFC 3986
// unreserved characters. Everything else, including invalid escapes, is kept.
func normalizeEscapes(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			c := unhex(s[i+1])<<4 | unhex(s[i+2])
			if isAlnum(c) || c == '-' || c == '.' || c == '_' || c == '~' {
				b.WriteByte(c)
			} else {
				b.WriteString(strings.ToUpper(s[i : i+3]))
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Unescape decodes every valid percent escape once and keeps invalid ones.
func Unescape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isDigits(s string) bool {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

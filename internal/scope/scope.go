// Package scope decides whether hosts, URLs and network addresses are
// authorized. Nothing is in scope by default and exclusions always win.
package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strings"

	"github.com/8GROPHY/orca/internal/urlx"
)

// Rule is one parsed scope rule.
type Rule struct {
	Exclude bool
	Pattern string // canonical text form

	kind   kind
	host   string
	port   int // 0 means any port
	scheme string
	path   string
	open   bool // an exclusion of every path that starts with path
	prefix netip.Prefix
}

type kind int

const (
	kindHost kind = iota
	kindWildcard
	kindURL
	kindCIDR
)

// ParseRule parses one of the forms documented in docs/SPEC.md section 6.
func ParseRule(text string, exclude bool) (Rule, error) {
	s := strings.TrimSpace(text)
	r := Rule{Exclude: exclude}
	if s == "" {
		return r, errors.New("empty scope rule")
	}
	if strings.Contains(s, "://") {
		if strings.ContainsAny(s, "?#") {
			return r, fmt.Errorf("scope rule %q: query strings and fragments are not supported", s)
		}
		trimmed := strings.TrimSuffix(s, "*")
		if strings.Contains(trimmed, "*") {
			return r, fmt.Errorf("scope rule %q: only a trailing * is supported in URL rules", s)
		}
		if r.open = trimmed != s && !strings.HasSuffix(trimmed, "/"); r.open && !exclude {
			return r, fmt.Errorf("scope rule %q: a trailing * must follow a slash, except in an exclusion", s)
		}
		u, err := urlx.Parse(trimmed)
		if err != nil {
			return r, fmt.Errorf("scope rule %q: %w", s, err)
		}
		if u.HasUserinfo {
			return r, fmt.Errorf("scope rule %q: credentials are not allowed", s)
		}
		r.kind, r.host, r.port, r.scheme = kindURL, u.Host, u.Port, u.Scheme
		r.path = strings.TrimRight(decodePath(u.Path), "/")
		r.Pattern = u.Origin() + u.Path
		if r.open {
			r.Pattern += "*"
		}
		return r, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return cidrRule(r, p)
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return cidrRule(r, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	if strings.Contains(s, "/") {
		return r, fmt.Errorf("scope rule %q: path rules need a scheme, for example https://%s", s, s)
	}
	host, port, err := urlx.SplitHostPort(s)
	if err != nil {
		return r, fmt.Errorf("scope rule %q: %w", s, err)
	}
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		r.kind, host = kindWildcard, rest
	}
	if strings.Contains(host, "*") {
		return r, fmt.Errorf("scope rule %q: only a leading *. wildcard is supported", s)
	}
	if r.host, err = urlx.NormalizeHost(host); err != nil {
		return r, fmt.Errorf("scope rule %q: %w", s, err)
	}
	if r.kind == kindWildcard && !strings.Contains(r.host, ".") {
		return r, fmt.Errorf("scope rule %q: refusing a wildcard over a whole top-level domain", s)
	}
	r.port = port
	r.Pattern = r.host
	if r.kind == kindWildcard {
		r.Pattern = "*." + r.host
	}
	if port != 0 {
		r.Pattern += fmt.Sprintf(":%d", port)
	}
	return r, nil
}

// ParseInclude parses a rule that a user adds to a scope. Unlike ParseRule it
// refuses a wildcard over a suffix that belongs to everyone, such as *.co.uk:
// nobody can authorize that, so it is a mistake.
func ParseInclude(text string) (Rule, error) {
	r, err := ParseRule(text, false)
	if err == nil && r.kind == kindWildcard && urlx.IsPublicSuffix(r.host) {
		return r, fmt.Errorf("scope rule %q: refusing a wildcard over %s, under which anyone can register a domain", r.Pattern, r.host)
	}
	return r, err
}

func cidrRule(r Rule, p netip.Prefix) (Rule, error) {
	if p.Addr().Is4In6() {
		return r, errors.New("use the IPv4 form for IPv4-mapped ranges")
	}
	r.kind, r.prefix = kindCIDR, p.Masked()
	r.Pattern = r.prefix.String()
	return r, nil
}

// ReasonNotIncluded is the reason of a Decision when nothing mentions the host.
const ReasonNotIncluded = "no include rule matches"

// Decision explains a scope check.
type Decision struct {
	Allowed bool   `json:"allowed"`
	Rule    string `json:"rule,omitempty"`
	Reason  string `json:"reason"`
}

// Policy is an immutable rule set.
type Policy struct{ rules []Rule }

// NewPolicy builds a policy from rules.
func NewPolicy(rules []Rule) *Policy { return &Policy{rules: append([]Rule(nil), rules...)} }

// Rules returns a copy of the rules.
func (p *Policy) Rules() []Rule { return append([]Rule(nil), p.rules...) }

// CheckURL decides whether a URL may be requested.
func (p *Policy) CheckURL(u urlx.URL) Decision {
	readings := pathReadings(u.Path)
	for _, r := range p.rules {
		if r.Exclude && r.excludesURL(u, readings) {
			return Decision{Rule: r.Pattern, Reason: "excluded by rule"}
		}
	}
	for _, r := range p.rules {
		if !r.Exclude && r.includesURL(u, readings) {
			return Decision{Allowed: true, Rule: r.Pattern, Reason: "included by rule"}
		}
	}
	return Decision{Reason: ReasonNotIncluded}
}

// CheckHost decides whether a host as a whole is in scope on at least one
// port. A host covered only by a path rule is not: callers need a URL.
func (p *Policy) CheckHost(host string) Decision {
	for _, r := range p.rules {
		if r.Exclude && r.port == 0 && r.kind != kindURL && r.matchesHost(host) {
			return Decision{Rule: r.Pattern, Reason: "excluded by rule"}
		}
	}
	pathOnly := false
	for _, r := range p.rules {
		if r.Exclude || !r.matchesHost(host) {
			continue
		}
		if r.kind == kindURL && r.path != "" {
			pathOnly = true
			continue
		}
		return Decision{Allowed: true, Rule: r.Pattern, Reason: "included by rule"}
	}
	if pathOnly {
		return Decision{Reason: "only specific paths of this host are in scope; use a full URL"}
	}
	return Decision{Reason: ReasonNotIncluded}
}

// Below reports whether a rule includes hosts under the domain, without saying
// which.
func (p *Policy) Below(domain string) bool {
	for _, r := range p.rules {
		if r.Exclude || r.kind == kindCIDR {
			continue
		}
		if strings.HasSuffix(r.host, "."+domain) || r.kind == kindWildcard && (r.host == domain || strings.HasSuffix(domain, "."+r.host)) {
			return true
		}
	}
	return false
}

// CheckAddr decides whether a connection to addr may be opened. Public
// addresses are allowed because the hostname was already checked; reserved
// ones need an explicit CIDR rule.
func (p *Policy) CheckAddr(addr netip.Addr) Decision {
	addr = addr.Unmap()
	for _, r := range p.rules {
		if r.Exclude && r.kind == kindCIDR && r.prefix.Contains(addr) {
			return Decision{Rule: r.Pattern, Reason: "address excluded by rule"}
		}
	}
	if !IsReserved(addr) {
		return Decision{Allowed: true, Reason: "public address"}
	}
	for _, r := range p.rules {
		if !r.Exclude && r.kind == kindCIDR && r.prefix.Contains(addr) {
			return Decision{Allowed: true, Rule: r.Pattern, Reason: "reserved address authorized by rule"}
		}
	}
	return Decision{Reason: "private or reserved address without a CIDR rule"}
}

func (r Rule) matchesHost(host string) bool {
	switch r.kind {
	case kindWildcard:
		return strings.HasSuffix(host, "."+r.host)
	case kindCIDR:
		a, err := netip.ParseAddr(host)
		return err == nil && r.prefix.Contains(a)
	}
	return host == r.host
}

func (r Rule) includesURL(u urlx.URL, readings []string) bool {
	if !r.matchesHost(u.Host) || (r.port != 0 && r.port != u.Port) {
		return false
	}
	if r.kind != kindURL {
		return true
	}
	if httpScheme(u.Scheme) != httpScheme(r.scheme) {
		return false
	}
	for _, p := range readings {
		if !underPath(p, r.path) {
			return false
		}
	}
	return true
}

func (r Rule) excludesURL(u urlx.URL, readings []string) bool {
	if !r.matchesHost(u.Host) {
		return false
	}
	if r.kind != kindURL {
		return r.port == 0 || r.port == u.Port
	}
	// An exclusion written for https also covers http, but one written for a
	// specific non-default port covers only that port.
	ruleDefault := r.port == 80 || r.port == 443
	urlDefault := u.Port == 80 || u.Port == 443
	if r.port != u.Port && !(ruleDefault && urlDefault) {
		return false
	}
	want := strings.ToLower(r.path)
	for _, p := range readings {
		if p = strings.ToLower(p); underPath(p, want) || r.open && strings.HasPrefix(p, want) {
			return true
		}
	}
	return false
}

func httpScheme(s string) string {
	switch s {
	case "ws":
		return "http"
	case "wss":
		return "https"
	}
	return s
}

// underPath reports whether p equals prefix or lies below it. The prefix has
// no trailing slash.
func underPath(p, prefix string) bool {
	return prefix == "" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// pathReadings returns the ways different servers may interpret a path.
func pathReadings(p string) []string {
	full := decodePath(p)
	slashes := strings.ReplaceAll(full, `\`, "/")
	// Some servers drop ";params" from each segment before routing.
	segs := strings.Split(slashes, "/")
	for i, s := range segs {
		segs[i], _, _ = strings.Cut(s, ";")
	}
	stripped := strings.Join(segs, "/")
	cand := []string{
		p, urlx.Unescape(p), full, slashes,
		path.Clean("/" + slashes), path.Clean("/" + stripped),
	}
	out := cand[:0:0]
	seen := map[string]bool{}
	for _, c := range cand {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// decodePath removes up to three layers of percent encoding.
func decodePath(p string) string {
	for i := 0; i < 3; i++ {
		next := urlx.Unescape(p)
		if next == p {
			break
		}
		p = next
	}
	return p
}

// Package scopefile reads the scope of a bug bounty program from files that
// platforms and tools export. A file may say more than ORCA's rules can: what
// it includes and cannot be translated is skipped and reported, but an
// exclusion that cannot be translated is an error, because ignoring it could
// lead to requests that the program forbids.
package scopefile

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/scope"
	"github.com/8GROPHY/orca/internal/target"
)

// Formats that Read recognizes.
const (
	HackerOne = "HackerOne CSV"
	Burp      = "Burp Suite JSON"
	Rules     = "list of rules"
)

const maxFile = 64 << 20

// File is the content of a scope file.
type File struct {
	Format  string            `json:"format"`
	Rules   []model.ScopeRule `json:"rules"`
	Skipped []Skipped         `json:"skipped"` // not in the rules, on purpose
	Notes   []string          `json:"notes"`
}

// Skipped is an entry that authorizes nothing.
type Skipped struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// Options change what is read.
type Options struct {
	BountyOnly bool // skip assets that pay no bounty
}

// Read recognizes the format by the content.
func Read(r io.Reader, o Options) (*File, error) {
	data, err := io.ReadAll(io.LimitReader(target.Text(r), maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, errors.New("the file is too large for a scope")
	}
	x := &reader{o: o, f: &File{Rules: []model.ScopeRule{}, Skipped: []Skipped{}, Notes: []string{}}, seen: map[model.ScopeRule]bool{}}
	text := bytes.TrimSpace(data)
	head, _, _ := bytes.Cut(text, []byte("\n"))
	header := strings.ToLower(string(head))
	switch {
	case len(text) > 0 && text[0] == '{':
		x.f.Format = Burp
		err = x.burp(text)
	case strings.Contains(header, "identifier") && strings.Contains(header, "asset_type"):
		x.f.Format = HackerOne
		err = x.hackerOne(text, header)
	case o.BountyOnly:
		err = errors.New("only a file from HackerOne says what pays a bounty")
	default:
		x.f.Format = Rules
		err = x.lines(text)
	}
	if err = errors.Join(append(x.errs, err)...); err != nil {
		return nil, err
	}
	if len(x.f.Rules) == 0 {
		return x.f, errors.New("the file has no rule that ORCA can use")
	}
	return x.f, nil
}

type reader struct {
	o    Options
	f    *File
	seen map[model.ScopeRule]bool
	errs []error
}

// add adds rules for one entry of the file: all of them or none.
func (x *reader) add(entry string, exclude bool, rules ...string) {
	var parsed []model.ScopeRule
	for _, text := range rules {
		r, err := scope.ParseRule(text, exclude)
		if !exclude && err == nil {
			r, err = scope.ParseInclude(text)
		}
		if err != nil {
			x.reject(entry, exclude, err)
			return
		}
		parsed = append(parsed, model.ScopeRule{Pattern: r.Pattern, Exclude: exclude})
	}
	for _, r := range parsed {
		if !x.seen[r] {
			x.seen[r] = true
			x.f.Rules = append(x.f.Rules, r)
		}
	}
}

func (x *reader) reject(entry string, exclude bool, why error) {
	if exclude {
		x.errs = append(x.errs, fmt.Errorf("exclusion %q: %w; remove it from the file and exclude more with a rule of your own", entry, why))
		return
	}
	x.skip(entry, why.Error())
}

func (x *reader) skip(entry, why string) {
	x.f.Skipped = append(x.f.Skipped, Skipped{entry, why})
}

// lines reads one rule per line. A leading ! makes it an exclusion.
func (x *reader) lines(text []byte) error {
	var errs []error
	sc := bufio.NewScanner(bytes.NewReader(text))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		rule, exclude := strings.CutPrefix(line, "!")
		r, err := scope.ParseRule(rule, exclude)
		if err == nil && !exclude {
			_, err = scope.ParseInclude(rule)
		}
		if err != nil { // the researcher wrote it, so it is a mistake
			errs = append(errs, fmt.Errorf("line %d: %w", n, err))
			continue
		}
		x.add(line, exclude, r.Pattern)
	}
	return errors.Join(append(errs, sc.Err())...)
}

// webAssets are the asset types of HackerOne that can name a website, without
// case, spaces and underscores.
var webAssets = []string{"url", "domain", "wildcard", "cidr", "ipaddress", "api"}

// hackerOne reads the file that HackerOne offers on a program's scope page.
func (x *reader) hackerOne(text []byte, header string) error {
	cr := csv.NewReader(bytes.NewReader(text))
	cr.FieldsPerRecord = -1
	for _, sep := range []rune{'\t', ';'} { // of a file that a spreadsheet saved
		if strings.Count(header, string(sep)) > strings.Count(header, string(cr.Comma)) {
			cr.Comma = sep
		}
	}
	names, err := cr.Read()
	if err != nil {
		return err
	}
	col := map[string]int{}
	for i, n := range names {
		col[strings.ToLower(strings.TrimSpace(n))] = i
	}
	if _, ok := col["eligible_for_submission"]; !ok {
		return errors.New("the column eligible_for_submission is missing, so it is not clear what is in scope")
	}
	instructions, unpaid := 0, 0
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		get := func(name string) string {
			if i, ok := col[name]; ok && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
			return ""
		}
		id, kind := get("identifier"), get("asset_type")
		if id == "" {
			continue
		}
		included, err := yes(get("eligible_for_submission"))
		if err != nil {
			return fmt.Errorf("%s: eligible_for_submission: %w", id, err)
		}
		if !slices.Contains(webAssets, strings.NewReplacer("_", "", " ", "").Replace(strings.ToLower(kind))) {
			if included {
				x.skip(id, "not a website: "+kind)
			}
			continue
		}
		pays := get("eligible_for_bounty")
		paid, err := yes(pays)
		if included && err == nil && !paid {
			if x.o.BountyOnly {
				x.skip(id, "pays no bounty")
				continue
			}
			unpaid++
		}
		if included && get("instruction") != "" {
			instructions++
		}
		for _, entry := range strings.FieldsFunc(id, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
			if !included {
				entry = wide(entry)
			}
			x.add(entry, !included, withScheme(entry, !included)...)
		}
	}
	if instructions > 0 {
		x.f.Notes = append(x.f.Notes, fmt.Sprintf("The program has instructions for %d of these assets. Read them on HackerOne: they can forbid more than the rules show.", instructions))
	}
	if unpaid > 0 {
		x.f.Notes = append(x.f.Notes, fmt.Sprintf("%d of these assets pay no bounty.", unpaid))
	}
	return nil
}

func yes(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "true", "yes", "1":
		return true, nil
	case "false", "no", "0":
		return false, nil
	}
	return false, fmt.Errorf("%q is neither true nor false", s)
}

var rootURL = regexp.MustCompile(`^(?i)https?://([^/:]+)(:[0-9]+)?/?\*?$`)

// wide turns the exclusion of a whole website into one of the host.
func wide(entry string) string {
	if m := rootURL.FindStringSubmatch(entry); m != nil && (m[2] == "" || m[2] == ":80" || m[2] == ":443") {
		return m[1]
	}
	return entry
}

// withScheme completes an address with a path but without a scheme.
func withScheme(entry string, exclude bool) []string {
	if _, err := netip.ParsePrefix(entry); err == nil || strings.Contains(entry, "://") || !strings.Contains(entry, "/") {
		return []string{entry}
	}
	if exclude {
		return []string{"https://" + entry} // covers http, too
	}
	return []string{"https://" + entry, "http://" + entry}
}

// burpEntry is one line of Burp's target scope, in both of its modes.
type burpEntry struct {
	Enabled *bool `json:"enabled"`

	Protocol string `json:"protocol"` // http, https or any
	Host     string `json:"host"`     // regular expressions
	Port     string `json:"port"`
	File     string `json:"file"`

	Prefix     string `json:"prefix"`
	Subdomains bool   `json:"include_subdomains"`
}

func (x *reader) burp(text []byte) error {
	var doc struct {
		Target struct {
			Scope *struct {
				Include []burpEntry `json:"include"`
				Exclude []burpEntry `json:"exclude"`
			} `json:"scope"`
		} `json:"target"`
	}
	if err := json.Unmarshal(text, &doc); err != nil {
		return fmt.Errorf("not a Burp Suite project file: %w", err)
	}
	if doc.Target.Scope == nil {
		return errors.New(`the file has no "target" with a "scope", as Burp Suite writes it`)
	}
	for i, list := range [][]burpEntry{doc.Target.Scope.Include, doc.Target.Scope.Exclude} {
		exclude := i == 1
		for _, e := range list {
			if e.Enabled != nil && !*e.Enabled {
				continue
			}
			rules, err := e.rules(exclude)
			if err != nil {
				x.reject(e.String(), exclude, err)
				continue
			}
			x.add(e.String(), exclude, rules...)
		}
	}
	return nil
}

func (e burpEntry) String() string {
	if e.Prefix != "" {
		return e.Prefix
	}
	return strings.TrimSpace(strings.Join([]string{e.Protocol, e.Host, e.Port, e.File}, " "))
}

// rules translates an entry. Where ORCA's rules cannot say the same, an
// inclusion becomes narrower and an exclusion wider.
func (e burpEntry) rules(exclude bool) ([]string, error) {
	if e.Prefix != "" {
		return e.prefix(exclude)
	}
	hosts, err := hostsOf(e.Host, exclude)
	if err != nil {
		return nil, err
	}
	ports, err := portsOf(e.Port, exclude)
	if err != nil {
		return nil, err
	}
	path, err := pathOf(e.File, exclude)
	if err != nil {
		return nil, err
	}
	protocol := strings.ToLower(e.Protocol)
	if protocol != "http" && protocol != "https" {
		protocol = ""
	}
	if len(ports) == 0 && protocol != "" && !exclude {
		ports = []string{map[string]string{"http": "80", "https": "443"}[protocol]}
	}
	var out []string
	for _, h := range hosts {
		// A protocol fits only into a rule for one host. For a wildcard, the
		// port has to do.
		if path == "" && (protocol == "" || exclude || strings.HasPrefix(h, "*.")) {
			if len(ports) == 0 {
				out = append(out, h)
			}
			for _, p := range ports {
				out = append(out, h+":"+p)
			}
			continue
		}
		if strings.HasPrefix(h, "*.") {
			return nil, errors.New("ORCA has no rule for a path on all subdomains")
		}
		if exclude && len(ports) == 0 {
			return nil, errors.New("ORCA has no rule for a path on all ports")
		}
		schemes := []string{protocol}
		if protocol == "" {
			schemes = []string{"http", "https"}
		}
		for _, s := range schemes {
			if len(ports) == 0 {
				out = append(out, s+"://"+h+path)
			}
			for _, p := range ports {
				if protocol == "" && (s == "http" && p == "443" || s == "https" && p == "80") {
					continue
				}
				out = append(out, s+"://"+h+":"+p+path) // the path may be empty
			}
		}
	}
	return out, nil
}

// prefix translates an entry of the normal mode, such as
// https://example.com/app or example.com.
func (e burpEntry) prefix(exclude bool) ([]string, error) {
	rule := e.Prefix
	if exclude {
		rule = wide(rule)
	}
	if !e.Subdomains {
		rules := withScheme(rule, exclude)
		if exclude && strings.Contains(rules[0], "://") && !strings.HasSuffix(rules[0], "/") && !strings.HasSuffix(rules[0], "*") {
			rules[0] += "*" // it is a prefix of the whole address
		}
		return rules, nil
	}
	m := rootURL.FindStringSubmatch(e.Prefix)
	switch {
	case m != nil && m[2] == "" && !exclude:
		port := ":443"
		if strings.HasPrefix(strings.ToLower(e.Prefix), "http:") {
			port = ":80"
		}
		return []string{rule, "*." + m[1] + port}, nil
	case m != nil:
		return []string{rule, "*." + m[1] + m[2]}, nil
	case strings.Contains(e.Prefix, "/"):
		return nil, errors.New("ORCA has no rule for a path on all subdomains")
	}
	return []string{rule, "*." + rule}, nil
}

// Beginnings of an expression for hosts.
var (
	mayBeSubdomain = []string{`(.*\.)?`, `(.+\.)?`, `(?:.*\.)?`, `(?:.+\.)?`, `([^.]+\.)*`, `([\w-]+\.)*`}
	anySubdomain   = []string{`.*\.`, `.+\.`, `[\w.-]+\.`, `([\w-]+\.)+`, `(.+\.)`, `(.*\.)`}
	oneSubdomain   = []string{`[^.]+\.`, `[^.]*\.`, `[\w-]+\.`} // without a dot in it, which ORCA's wildcard has
)

var errHost = errors.New("ORCA cannot translate this expression for hosts")

// hostsOf translates a regular expression for hosts into hosts and wildcards.
func hostsOf(expr string, exclude bool) ([]string, error) {
	s, start := strings.CutPrefix(expr, "^")
	s, end := strings.CutSuffix(s, "$")
	if s == "" || !end || exclude && !start { // it matches in the middle of a name
		return nil, errHost
	}
	cut := func(prefixes []string) bool {
		for _, p := range prefixes {
			if rest, ok := strings.CutPrefix(s, p); ok {
				s = rest
				return true
			}
		}
		return false
	}
	exact, below := true, false
	switch {
	case cut(mayBeSubdomain):
		below = true
	case cut(anySubdomain), exclude && cut(oneSubdomain):
		exact, below = false, true
	}
	name, ok := literal(s)
	if !ok || !strings.Contains(name, ".") {
		return nil, errHost
	}
	var out []string
	if exact {
		out = append(out, name)
	}
	if below {
		out = append(out, "*."+name)
	}
	return out, nil
}

var portList = regexp.MustCompile(`^(\^?)\(?([0-9]+(?:\|[0-9]+)*)\)?(\$?)$`)

// portsOf returns the ports of an expression, or nothing for all of them.
func portsOf(expr string, exclude bool) ([]string, error) {
	switch strings.Trim(expr, "^$") {
	case "", ".*", ".+", `\d+`, "[0-9]+":
		return nil, nil
	}
	m := portList.FindStringSubmatch(expr)
	if m == nil {
		return nil, errors.New("ORCA cannot translate this expression for ports")
	}
	if exclude && (m[1] == "" || m[3] == "") {
		return nil, nil // 443 also matches 8443
	}
	return strings.Split(m[2], "|"), nil
}

// pathOf returns the path that a file expression starts with, or nothing for
// a whole website.
func pathOf(expr string, exclude bool) (string, error) {
	s, start := strings.CutPrefix(expr, "^")
	s, end := strings.CutSuffix(s, "$")
	s, more := strings.CutSuffix(s, ".*")
	path, ok := literal(s)
	switch {
	case path == "" && ok && (more || !end), path == "/" && start && (more || !end):
		return "", nil
	case !ok || !start || path == "" || path[0] != '/':
		return "", errors.New("ORCA cannot translate this expression for paths")
	case end && !more && (!exclude || path == "/"):
		return "", errors.New("ORCA has no rule for one page alone")
	case exclude && !strings.HasSuffix(path, "/") && !(end && !more):
		return path + "*", nil
	}
	return strings.TrimSuffix(path, "/"), nil
}

// literal returns the text that an expression without any choice matches. A
// dot that is not escaped counts as a dot, which is what people mean.
func literal(expr string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case c == '\\' && i+1 < len(expr) && strings.IndexByte(`./-_~`, expr[i+1]) >= 0:
			i++
			b.WriteByte(expr[i])
		case strings.IndexByte(`\*+?()[]{}|^$`, c) >= 0:
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

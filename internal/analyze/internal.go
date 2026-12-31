package analyze

import (
	"bytes"
	"regexp"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/urlx"
)

// Kind is a kind of internal detail: something about the systems behind a
// website that pages and scripts give away. The report lists the values
// themselves, because they are useful together.
type Kind struct {
	ID, Title, Detail string
}

// Kinds are all kinds in the order of the report.
var Kinds = []Kind{
	{"internal-hosts", "Internal hosts", "Names that only work inside the network, and addresses of developers' computers"},
	{"private-addresses", "Private addresses", "Addresses of machines and networks behind the website"},
	{"test-hosts", "Test and staging hosts", "Hosts of the same domain with names such as dev, staging or internal"},
	{"internal-paths", "Internal paths", "Paths with names such as internal, private or staff"},
	{"server-paths", "File paths of the server", "Folders and files on the server or on a developer's computer"},
	{"cloud-resources", "Cloud resources", "Accounts, storage and services at cloud providers"},
}

// HostOf returns the host in a value such as http://db.corp:8080/x, or nothing
// for a path.
func HostOf(value string) string {
	if _, rest, ok := strings.Cut(value, "://"); ok {
		value = rest
	}
	if i := strings.IndexAny(value, ":/"); i >= 0 {
		value = value[:i]
	}
	return strings.ToLower(value)
}

// split takes a value of the rules about hosts and addresses apart.
func split(value string) (scheme, host, port, path string) {
	if s, rest, ok := strings.Cut(value, "://"); ok {
		scheme, value = s, rest
	}
	if i := strings.IndexByte(value, '/'); i >= 0 {
		value, path = value[:i], value[i:]
	}
	host, port, _ = strings.Cut(value, ":")
	return scheme, strings.ToLower(host), port, path
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isWord(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$' || c == '-'
}

// goesOn reports whether the name or number continues after the match.
func (f found) goesOn() bool {
	return len(f.after) > 0 && (isWord(f.after[0]) || f.after[0] == '.' && len(f.after) > 1 && isWord(f.after[1]))
}

// quoted reports whether the value is a complete string of a script.
func (f found) quoted() bool {
	if len(f.before) == 0 || len(f.after) == 0 {
		return false
	}
	q := f.before[len(f.before)-1]
	return q == f.after[0] && strings.IndexByte("\"'`", q) >= 0
}

// named finds a setting such as DB_HOST=, "server": " or host: in front of a
// value.
var named = regexp.MustCompile("(?i)(host|hostname|server|domain|addr|address|endpoint|url|uri|proxy|broker|origin)[\"']?[ \t]*[:=][ \t]*[\"'`]?$")

// internalHost tells host names from the many scripts that contain
// this.state.local, e.private or "settings.internal".
func internalHost(f found) bool {
	scheme, host, port, _ := split(f.value)
	if f.goesOn() || len(f.after) > 0 && (f.after[0] == '(' || f.after[0] == '=') {
		return false
	}
	if scheme != "" {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels[0]) < 2 {
		return false // e.local
	}
	before := f.before[max(0, len(f.before)-40):]
	switch {
	case bytes.HasSuffix(before, []byte("@")), named.Match(before):
		return true
	case !f.quoted():
		return port != "" && len(before) > 0 && strings.IndexByte(" \t\n>", before[len(before)-1]) >= 0 && !bytes.ContainsAny(before[max(0, len(before)-3):], "?&|(")
	case port != "", strings.ContainsAny(host, "-0123456789"):
		return true
	}
	// These endings are hardly ever the name of anything else.
	last := labels[len(labels)-1]
	return last == "corp" || last == "lan" || last == "intranet" || last == "localdomain" || last == "arpa" ||
		strings.HasSuffix(host, ".cluster.local") || strings.HasSuffix(host, ".compute.internal")
}

// privateAddress drops impossible addresses, version numbers, whole networks,
// and the addresses that documentation and home routers use.
func privateAddress(f found) bool {
	scheme, host, port, path := split(f.value)
	if f.goesOn() {
		return false
	}
	for part := range strings.SplitSeq(host, ".") {
		if len(part) > 1 && part[0] == '0' || len(part) == 3 && part > "255" {
			return false
		}
	}
	if scheme == "" && len(path) > 1 && isDigit(path[1]) { // a network, such as 10.20.0.0/16
		return !slices.Contains([]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "10.0.0.0/16", "10.0.0.0/24", "192.168.0.0/24", "192.168.1.0/24"}, f.value)
	}
	if strings.HasSuffix(host, ".0") || strings.HasSuffix(host, ".255") {
		return false
	}
	return port != "" || !slices.Contains([]string{"10.0.0.1", "192.168.0.1", "192.168.1.1"}, host)
}

// otherHost keeps hosts of the page's own domain. Pages name the test hosts of
// many other companies, which say nothing about this one.
func otherHost(f found) bool {
	host := strings.ToLower(f.value)
	return host != f.host && urlx.RegisteredDomain(host) == urlx.RegisteredDomain(f.host)
}

// ownPath drops the files of the website itself and paths on other websites.
func ownPath(f found) bool {
	path := f.value
	if u, err := urlx.Parse(path); err == nil && u.Host != "" {
		if urlx.RegisteredDomain(u.Host) != urlx.RegisteredDomain(f.host) {
			return false
		}
		path = u.Path
	}
	i := strings.LastIndexByte(path, '.')
	ext := strings.ToLower(path[i+1:])
	return !staticExtensions[ext] && ext != "js" && ext != "mjs" && ext != "ts" && ext != "map" &&
		!strings.Contains(path, "node_modules") && !strings.HasPrefix(path, "/private/var/")
}

var examplePath = regexp.MustCompile(`(?i)foo|\\path\\|/path/|^/home/user(name)?/`)

func realPath(f found) bool { return !examplePath.MatchString(f.value) }

func realAccount(f found) bool {
	for _, example := range []string{":123456789012:", ":000000000000:", ":012345678901:", ":111122223333:", ":111111111111:"} {
		if strings.Contains(f.value, example) {
			return false
		}
	}
	return !placeholder.MatchString(f.value)
}

package export

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/8GROPHY/orca/internal/report"
)

// Names used by the layout itself, and device names that Windows reserves.
var reservedNames = func() map[string]bool {
	names := map[string]bool{"_all": true, "by-tool": true, "con": true, "prn": true, "aux": true, "nul": true}
	for _, name := range []string{"manifest", "summary", "hosts", "out-of-scope", "assets", "subdomains"} {
		for _, f := range Formats {
			names[name+"."+f] = true
		}
	}
	for _, f := range report.Formats { // report.md could also be a domain
		names["report."+f] = true
	}
	return names
}()

// safeName maps a validated host to a directory name. Hosts that would clash,
// contain unsafe characters or be too long get a hash of the original, so
// different hosts never share a directory.
func safeName(name string) string {
	stem, _, _ := strings.Cut(name, ".")
	ok := name != "" && len(name) <= 200 && name[0] != '.' && name[len(name)-1] != '.' && !reservedNames[name] &&
		!reservedNames[stem] && !(len(stem) == 4 && (strings.HasPrefix(stem, "com") || strings.HasPrefix(stem, "lpt")) && stem[3] >= '0' && stem[3] <= '9')
	clean := []byte(name)
	for i, c := range clean {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			clean[i] = '_'
			ok = false
		}
	}
	// "~" cannot occur in a host, so a hashed name never equals a plain one.
	if ok {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	s := strings.TrimLeft(string(clean), ".")
	if len(s) > 100 {
		s = s[:100]
	}
	return "host_" + strings.TrimRight(s, ".") + "~" + hex.EncodeToString(sum[:6])
}

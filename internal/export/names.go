package export

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Names used by the layout itself, and device names that Windows reserves.
var reservedNames = map[string]bool{
	"_all": true, "by-tool": true, "manifest.json": true, "summary.json": true, "out-of-scope.jsonl": true,
	"con": true, "prn": true, "aux": true, "nul": true,
}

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

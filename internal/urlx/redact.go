package urlx

import "strings"

// Redacted replaces secret values in exports and logs.
const Redacted = "REDACTED"

var sensitiveExact = map[string]bool{
	"auth": true, "authorization": true, "code": true, "jwt": true, "key": true, "otp": true,
	"pass": true, "passwd": true, "pin": true, "pwd": true, "sid": true, "sig": true, "ticket": true,
}

var sensitiveParts = []string{
	"apikey", "accesskey", "authkey", "connectsid", "credential", "jsessionid", "passcode", "passphrase", "password", "privatekey",
	"samlresponse", "secret", "sessionid", "phpsessid", "signature", "token",
}

var separators = strings.NewReplacer("_", "", "-", "", ".", "")

// SensitiveParam reports whether a parameter name conventionally carries a
// credential.
func SensitiveParam(name string) bool {
	n := strings.ToLower(Unescape(name))
	if sensitiveExact[n] {
		return true
	}
	n = separators.Replace(n)
	for _, p := range sensitiveParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// Redact hides user information and sensitive parameter values in the query
// and fragment. It works on text so that malformed URLs are also covered.
func Redact(raw string) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return redactTail(raw)
	}
	end := strings.IndexAny(rest, `/?#\`)
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = Redacted + authority[i:]
	}
	return scheme + "://" + authority + redactTail(rest[end:])
}

func redactTail(s string) string {
	main, frag, hasFrag := strings.Cut(s, "#")
	path, query, hasQuery := strings.Cut(main, "?")
	out := path
	if hasQuery {
		out += "?" + redactPairs(query)
	}
	if hasFrag {
		// OAuth implicit flows return tokens as "#access_token=…", and
		// single-page apps use "#/route?token=…".
		route, q, ok := strings.Cut(frag, "?")
		if ok {
			out += "#" + redactPairs(route) + "?" + redactPairs(q)
		} else {
			out += "#" + redactPairs(frag)
		}
	}
	return out
}

func redactPairs(q string) string {
	if !strings.Contains(q, "=") {
		return q
	}
	parts := strings.Split(q, "&")
	for i, p := range parts {
		name, value, ok := strings.Cut(p, "=")
		if ok && value != "" && SensitiveParam(name) {
			parts[i] = name + "=" + Redacted
		}
	}
	return strings.Join(parts, "&")
}

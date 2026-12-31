package analyze

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Checks that drop matches which are clearly not real.

var keyBody = regexp.MustCompile(`^(\s|\\r|\\n|"|'|\+|,)*[0-9A-Za-z+/=]{40}`)

// keyFollows requires key material. Scripts that handle keys contain the
// header line on its own.
func keyFollows(f found) bool {
	rest := f.after[:min(len(f.after), 400)]
	if bytes.HasPrefix(bytes.TrimLeft(rest, "\r\n\\rn"), []byte("Proc-Type:")) {
		return true // an encrypted key starts with headers
	}
	return keyBody.Match(rest)
}

// notExample drops made-up credentials, and the key IDs in signed addresses,
// which are not secret.
func notExample(f found) bool {
	if strings.HasSuffix(f.value, "EXAMPLE") || distinct(f.value[4:]) < 6 || signedWith.Match(f.before[max(0, len(f.before)-20):]) {
		return false
	}
	// These two start like many pieces of base64.
	if strings.HasPrefix(f.value, "EAA") || strings.Contains(f.value, ":AA") {
		return distinct(f.value) >= 20 && (len(f.before) == 0 || strings.IndexByte("+/", f.before[len(f.before)-1]) < 0)
	}
	return true
}

var signedWith = regexp.MustCompile(`(?i)credential(=|%3d)$`)

var placeholder = regexp.MustCompile(`(?i)example|placeholder|change[_-]?(me|this|it)|your[_-]|(my|some)[_-]?(secret|password|token|key)|xxxx|\*\*\*|\.\.\.|dummy|sample|todo|redacted|\$\{|\{\{|%s|<[a-z]|^[$%{]`)

func notPlaceholder(f found) bool { return !placeholder.MatchString(f.value) }

// looksRandom accepts values with letters and digits that repeat little.
// Translated labels such as password:"forgot-password-link" have no digits.
func looksRandom(f found) bool {
	v := f.value
	return strings.ContainsAny(v, "0123456789") && strings.ContainsFunc(v, unicode.IsLetter) && distinct(v) >= 8 &&
		notPlaceholder(f) && !hasCredential(v) // that rule reports it
}

// looksPassword accepts random values, and shorter ones that mix characters
// as passwords do.
func looksPassword(f found) bool {
	v := f.value
	if !strings.ContainsAny(v, "0123456789") || !strings.ContainsFunc(v, unicode.IsLetter) || distinct(v) < 5 ||
		labelled.MatchString(v) || !notPlaceholder(f) || hasCredential(v) {
		return false
	}
	return strings.ContainsAny(v, "!@#$%&*?+") || strings.ContainsFunc(v, unicode.IsUpper) && strings.ContainsFunc(v, unicode.IsLower)
}

// labelled recognizes names of fields, settings and styles.
var labelled = regexp.MustCompile(`(?i)passw|pwd|^[a-z]+([._-][a-z]+)*[._-]?[0-9]$|^[./#&]|://`)

// realSetting drops values that name another setting or a type.
func realSetting(f found) bool {
	switch strings.ToLower(f.value) {
	case "null", "none", "true", "false", "undefined", "string", "password", "secret", "token":
		return false
	}
	return notPlaceholder(f) && !strings.Contains(f.value, "process.env")
}

// realPrefill drops the texts and dots that some forms show in the field.
func realPrefill(f found) bool {
	v := strings.ToLower(f.value)
	return distinct(v) >= 3 && !strings.Contains(v, "passw") && notPlaceholder(f)
}

// realLogin accepts name:password, also in base64, and tokens.
func realLogin(f found) bool {
	if raw, err := base64.StdEncoding.DecodeString(f.value); err == nil && utf8.Valid(raw) && bytes.IndexByte(raw, ':') > 0 {
		f.value = string(raw)
	}
	if name, password, ok := strings.Cut(f.value, ":"); ok {
		return !commonPassword(password) && notPlaceholder(f) && len(name) > 0 && len(password) > 2
	}
	return looksRandom(f)
}

// ordinaryToken drops tokens that another rule reports, and the key that
// Supabase means to be public.
func ordinaryToken(f found) bool {
	if supabaseKey.re.MatchString(f.value) {
		return false
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(f.value, ".")[1])
	return !bytes.Contains(payload, []byte(`"role":"anon"`))
}

// atTop accepts code in a file that is not a script: libraries for showing
// code contain such text too.
func atTop(f found) bool {
	first := bytes.TrimLeft(f.before, "\ufeff \t\r\n")
	return len(first) == 0 || first[0] == '<'
}

func realPassword(f found) bool {
	_, rest, _ := strings.Cut(f.value, "://")
	info, host, _ := strings.Cut(rest, "@")
	_, password, _ := strings.Cut(info, ":")
	return !commonPassword(password) && !placeholder.MatchString(info) && !strings.HasPrefix(strings.ToLower(host), "example.")
}

// commonPassword recognizes the words that documentation uses.
func commonPassword(s string) bool {
	switch strings.ToLower(s) {
	case "password", "passwd", "pass", "pwd", "pw", "secret":
		return true
	}
	return false
}

func distinct(s string) int {
	seen := map[rune]bool{}
	for _, c := range s {
		seen[c] = true
	}
	return len(seen)
}

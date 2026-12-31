package analyze

import (
	"bytes"
	"cmp"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

const (
	// MaxContent is how much of a response is read, before and after
	// decompression.
	MaxContent = 4 << 20
	// maxPerRule is how many different matches of a rule one response reports.
	maxPerRule = 5
	// maxTries bounds the work on content that matches a pattern very often.
	maxTries    = 500
	maxEvidence = 120
)

// MediaType reports whether a content type names images, sound, video or
// fonts, which are not worth reading.
func MediaType(contentType string) bool {
	kind, sub, _ := strings.Cut(strings.ToLower(strings.TrimSpace(contentType)), "/")
	return kind == "audio" || kind == "video" || kind == "font" || kind == "image" && !strings.HasPrefix(sub, "svg")
}

// Content applies the content rules to the body of a response. encoding is its
// Content-Encoding, and truncated says that body is not complete.
func Content(body []byte, contentType, encoding string, truncated bool) (model.ContentState, []model.ContentMatch) {
	if MediaType(contentType) {
		return model.ContentMedia, nil
	}
	body, cut, ok := decode(body, encoding)
	if !ok {
		return model.ContentUnreadable, nil
	}
	if bytes.IndexByte(body[:min(len(body), 1024)], 0) >= 0 {
		return model.ContentMedia, nil // binary, whatever it was called
	}
	state := model.ContentRead
	if cut || truncated {
		state = model.ContentPartial
	}
	return state, match(body)
}

func decode(body []byte, encoding string) (out []byte, cut, ok bool) {
	if len(body) == 0 {
		return nil, false, true
	}
	var r io.Reader
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, false, true
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate": // zlib by the standard, raw in practice
		if r, err = zlib.NewReader(bytes.NewReader(body)); err != nil {
			r, err = flate.NewReader(bytes.NewReader(body)), nil
		}
	default:
		return nil, false, false
	}
	if err != nil {
		return nil, false, false
	}
	out, err = io.ReadAll(io.LimitReader(r, MaxContent+1))
	if len(out) > MaxContent {
		return out[:MaxContent], true, true
	}
	// A broken stream still yields what came before the damage.
	return out, err != nil, err == nil || len(out) > 0
}

func match(body []byte) []model.ContentMatch {
	var out []model.ContentMatch
	var folded []byte
	for _, r := range contentRules {
		text := body
		if !r.caseSensitive {
			if folded == nil {
				folded = foldASCII(body)
			}
			text = folded
		}
		if spans := r.spans(text); len(spans) > 0 {
			out = append(out, r.matches(body, spans)...)
		}
	}
	return out
}

func foldASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// span is a part of the content, from start up to end.
type span struct{ start, end int }

// How far around a hint a rule looks unless it says otherwise. Addresses and
// tokens are shorter than this.
const defaultBefore, defaultAfter = 300, 400

// spans returns the parts of text that can match, in order and apart.
func (r *Rule) spans(text []byte) []span {
	before, after := cmp.Or(r.before, defaultBefore), cmp.Or(r.after, defaultAfter)
	var out []span
	for _, h := range r.hints {
		for at := 0; ; {
			i := bytes.Index(text[at:], []byte(h))
			if i < 0 {
				break
			}
			at += i
			s := span{max(0, at-before), min(len(text), at+len(h)+after)}
			if n := len(out); n > 0 && s.start <= out[n-1].end && s.start >= out[n-1].start {
				out[n-1].end = max(out[n-1].end, s.end)
			} else {
				out = append(out, s)
			}
			at += len(h)
		}
	}
	slices.SortFunc(out, func(a, b span) int { return cmp.Compare(a.start, b.start) })
	n := 0
	for i, s := range out {
		if i > 0 && s.start <= out[n-1].end {
			out[n-1].end = max(out[n-1].end, s.end)
			continue
		}
		out[n] = s
		n++
	}
	return out[:n]
}

func (r *Rule) matches(body []byte, spans []span) []model.ContentMatch {
	var out []model.ContentMatch
	line, counted, tries := 1, 0, 0
	for _, s := range spans {
		for _, loc := range r.re.FindAllSubmatchIndex(body[s.start:s.end], maxTries-tries) {
			tries++
			start, end := s.start+loc[2*r.value], s.start+loc[2*r.value+1]
			value := string(body[start:end])
			if r.verify != nil && !r.verify(value, body[s.start+loc[1]:]) {
				continue
			}
			line += bytes.Count(body[counted:start], []byte("\n"))
			counted = start
			evidence := r.evidence(value)
			if i := slices.IndexFunc(out, func(m model.ContentMatch) bool { return m.Evidence == evidence }); i >= 0 {
				out[i].Count++
			} else if len(out) < maxPerRule {
				out = append(out, model.ContentMatch{Rule: r.ID, Evidence: evidence, Line: line, Count: 1})
			}
		}
		if tries == maxTries {
			break
		}
	}
	return out
}

// evidence is the text that is stored and shown. Credentials are shortened
// before they leave this package, so none is ever stored in full.
func (r *Rule) evidence(value string) string {
	switch {
	case r.ID == "connection-string":
		value = urlx.Redact(value)
	case r.ID == "chat-webhook":
		value = value[:strings.LastIndexByte(value, '/')+1] + "…"
	case r.secret:
		return Mask(clean(value))
	}
	value = clean(value)
	if len(value) > maxEvidence {
		cut := maxEvidence
		for !utf8.RuneStart(value[cut]) {
			cut--
		}
		value = value[:cut] + "…"
	}
	return value
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

// Mask keeps just enough of a credential to recognize it and to tell two
// apart.
func Mask(s string) string {
	keep := 0
	switch {
	case len(s) >= 20:
		keep = 4
	case len(s) >= 12:
		keep = 2
	}
	for _, c := range []byte(s) {
		if c >= utf8.RuneSelf {
			keep = 0 // do not cut a character in half
		}
	}
	return s[:keep] + "…" + s[len(s)-keep:]
}

// Checks that drop matches which are clearly not real.

var keyBody = regexp.MustCompile(`^(\s|\\r|\\n|"|'|\+|,)*[0-9A-Za-z+/=]{40}`)

// keyFollows requires key material. Scripts that handle keys contain the
// header line on its own.
func keyFollows(_ string, rest []byte) bool {
	rest = rest[:min(len(rest), 400)]
	if bytes.HasPrefix(bytes.TrimLeft(rest, "\r\n\\rn"), []byte("Proc-Type:")) {
		return true // an encrypted key starts with headers
	}
	return keyBody.Match(rest)
}

func notExample(v string, _ []byte) bool {
	return !strings.HasSuffix(v, "EXAMPLE") && distinct(v[4:]) >= 6
}

var placeholder = regexp.MustCompile(`(?i)example|placeholder|change[_-]?me|your[_-]|xxxx|\*\*\*|dummy|sample|todo|\$\{|\{\{|<[a-z]`)

func notPlaceholder(v string, _ []byte) bool { return !placeholder.MatchString(v) }

// looksRandom accepts values with letters and digits that repeat little.
// Translated labels such as password:"forgot-password-link" have no digits.
func looksRandom(v string, _ []byte) bool {
	if !strings.ContainsAny(v, "0123456789") || !strings.ContainsFunc(v, unicode.IsLetter) || distinct(v) < 8 || placeholder.MatchString(v) {
		return false
	}
	for _, r := range credentialRules {
		if r.re.MatchString(v) {
			return false // that rule reports it
		}
	}
	return true
}

func realPassword(v string, _ []byte) bool {
	_, rest, _ := strings.Cut(v, "://")
	info, host, _ := strings.Cut(rest, "@")
	_, password, _ := strings.Cut(info, ":")
	switch strings.ToLower(password) {
	case "password", "pass", "pwd", "pw", "secret":
		return false
	}
	return !placeholder.MatchString(info) && !strings.HasPrefix(strings.ToLower(host), "example.")
}

// address drops impossible addresses, whole networks and the addresses that
// documentation and home routers use.
func address(v string, _ []byte) bool {
	if strings.Contains(v, "://") {
		return true
	}
	if slices.Contains([]string{"10.0.0.1", "192.168.0.1", "192.168.1.1"}, v) || strings.HasSuffix(v, ".0") || strings.HasSuffix(v, ".255") {
		return false
	}
	for part := range strings.SplitSeq(v, ".") {
		if len(part) > 1 && part[0] == '0' || len(part) == 3 && part > "255" {
			return false
		}
	}
	return true
}

func distinct(s string) int {
	seen := map[rune]bool{}
	for _, c := range s {
		seen[c] = true
	}
	return len(seen)
}

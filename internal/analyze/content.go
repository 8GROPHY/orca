package analyze

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

const (
	// maxPerRule is how many different matches of a rule one response reports,
	// and maxDetails is the same for internal details.
	maxPerRule = 5
	maxDetails = 50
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

// Text returns the text of a response, up to limit bytes, and how much of it
// could be read. encoding is its Content-Encoding, and truncated says that body
// is not complete. The text is empty when there is nothing to read.
func Text(body []byte, contentType, encoding string, truncated bool, limit int) ([]byte, model.ContentState) {
	if MediaType(contentType) {
		return nil, model.ContentMedia
	}
	body, cut, ok := decode(body, encoding, limit)
	if !ok {
		return nil, model.ContentUnreadable
	}
	if bytes.IndexByte(body[:min(len(body), 1024)], 0) >= 0 {
		return nil, model.ContentMedia // binary, whatever it was called
	}
	if cut || truncated {
		return body, model.ContentPartial
	}
	return body, model.ContentRead
}

func decode(body []byte, encoding string, limit int) (out []byte, cut, ok bool) {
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
	out, err = io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if len(out) > limit {
		return out[:limit], true, true
	}
	// A broken stream still yields what came before the damage.
	return out, err != nil, err == nil || len(out) > 0
}

// Content applies the content rules to the text of a response from a host.
func Content(host string, body []byte) []model.ContentMatch {
	var out []model.ContentMatch
	folded := foldASCII(body)
	spans := hints.spans(body, folded)
	domain := urlx.RegisteredDomain(host)
	for i, r := range contentRules {
		if r.ownDomain && !urlx.IsIP(host) && strings.Contains(domain, ".") {
			hint := []byte("." + domain)
			for at := 0; ; at += len(hint) {
				j := bytes.Index(folded[at:], hint)
				if j < 0 {
					break
				}
				at += j
				spans[i] = r.widen(spans[i], at, at+len(hint), len(body))
			}
		}
		if len(spans[i]) > 0 {
			out = append(out, r.matches(host, body, spans[i])...)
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

func (r *Rule) matches(host string, body []byte, spans []span) []model.ContentMatch {
	var out []model.ContentMatch
	most := maxPerRule
	if r.Kind != "" {
		most = maxDetails
	}
	line, counted, tries, last := 1, 0, 0, 0
	for i, s := range spans {
		for _, loc := range r.re.FindAllSubmatchIndex(body[s.start:s.end], maxTries-tries) {
			tries++
			if s.start+loc[0] < last {
				continue // found in the span before
			}
			if s.start+loc[1] == s.end && i+1 < len(spans) && spans[i+1].start <= s.start+loc[0] {
				continue // cut off here, complete in the next span
			}
			last = s.start + loc[1]
			group := r.value
			for loc[2*group] < 0 {
				group++
			}
			start, end := s.start+loc[2*group], s.start+loc[2*group+1]
			value := string(body[start:end])
			if r.verify != nil && !r.verify(found{value: value, before: body[:start], after: body[end:], host: host}) {
				continue
			}
			line += bytes.Count(body[counted:start], []byte("\n"))
			counted = start
			evidence := r.evidence(value)
			if i := slices.IndexFunc(out, func(m model.ContentMatch) bool { return m.Evidence == evidence }); i >= 0 {
				out[i].Count++
			} else if len(out) < most {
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
		_, rest, _ := strings.Cut(value, "://")
		host, path, _ := strings.Cut(rest, "/")
		first, _, _ := strings.Cut(path, "/")
		value = "https://" + host + "/" + first + "/" + Mask(value)[len("http"):]
	case r.ID == "signed-address":
		value, _, _ = strings.Cut(value, "?")
		value += "?…"
	case r.services != nil:
		return r.serviceEvidence(value)
	case r.secret:
		return Mask(clean(value))
	default:
		value = Display(value)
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

// Package target reads reconnaissance inputs and normalizes them.
package target

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

// Kinds of target.
const (
	KindHost       = "host"
	KindURL        = "url"
	KindInvalid    = "invalid"
	KindDiscovered = "discovered"
)

const maxLine = 64 << 10

// Parse turns one input into a target. Host targets may carry a port, which
// makes them URL-like without a scheme; those are rejected with advice.
func Parse(input string) model.Target {
	s := strings.TrimSpace(input)
	t := model.Target{Original: s}
	fail := func(err error) model.Target {
		t.Kind, t.Reason = KindInvalid, err.Error()
		return t
	}
	if strings.Contains(s, "://") {
		u, err := urlx.Parse(s)
		if err != nil {
			return fail(err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fail(fmt.Errorf("targets must use http or https, not %s", u.Scheme))
		}
		t.Kind, t.Value, t.Host = KindURL, u.Normalized, u.Host
		return t
	}
	if strings.HasPrefix(s, "*.") {
		return fail(errors.New("wildcards are scope rules, not targets; use the parent domain"))
	}
	if strings.ContainsAny(s, "/?#") {
		return fail(fmt.Errorf("has a path but no scheme; did you mean https://%s", s))
	}
	host, port, err := urlx.SplitHostPort(s)
	if strings.Count(s, ":") > 1 && !strings.HasPrefix(s, "[") {
		host, port, err = s, 0, nil // bare IPv6
	}
	if err != nil {
		return fail(err)
	}
	if port != 0 {
		return fail(fmt.Errorf("has a port but no scheme; did you mean https://%s/", s))
	}
	if host, err = urlx.NormalizeHost(host); err != nil {
		return fail(err)
	}
	t.Kind, t.Value, t.Host = KindHost, host, host
	return t
}

// Text decodes a text file as UTF-8, or as UTF-16 when it starts with that
// byte order mark: Windows PowerShell 5 writes UTF-16 when output is
// redirected to a file.
func Text(r io.Reader) io.Reader {
	return transform.NewReader(r, unicode.BOMOverride(transform.Nop))
}

// Read parses one target per line. It accepts plain hosts and URLs, comments
// starting with '#', and JSON Lines with a "url", "host" or "input" field,
// which covers ORCA's urls.jsonl and most reconnaissance tools. Text after a
// tab is ignored, which covers ORCA's hosts.txt. Lines that are malformed
// become invalid targets instead of stopping the import.
func Read(r io.Reader) ([]model.Target, error) {
	var out []model.Target
	br := bufio.NewReaderSize(Text(r), maxLine)
	for n := 1; ; n++ {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			out = append(out, model.Target{Original: fmt.Sprintf("line %d", n), Kind: KindInvalid, Reason: "line too long"})
			line = nil
		}
		if s := strings.TrimSpace(string(line)); s != "" && s[0] != '#' {
			out = append(out, parseLine(s))
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("read targets: %w", err)
		}
	}
}

func parseLine(s string) model.Target {
	if s[0] != '{' {
		s, _, _ = strings.Cut(s, "\t")
		return Parse(s)
	}
	var rec struct{ URL, Host, Input string }
	if err := json.Unmarshal([]byte(s), &rec); err != nil {
		return model.Target{Original: s, Kind: KindInvalid, Reason: "invalid JSON"}
	}
	for _, v := range []string{rec.URL, rec.Host, rec.Input} {
		if v != "" {
			return Parse(v)
		}
	}
	return model.Target{Original: s, Kind: KindInvalid, Reason: "JSON object has no url, host or input field"}
}

// Dedup removes targets with the same normalized value, keeping the first.
func Dedup(ts []model.Target) []model.Target {
	seen := make(map[string]bool, len(ts))
	out := ts[:0:0]
	for _, t := range ts {
		k := t.Kind + "\x00" + t.Value
		if t.Kind == KindInvalid {
			k += t.Original
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	return out
}

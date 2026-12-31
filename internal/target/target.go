// Package target reads reconnaissance inputs and normalizes them.
package target

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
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

// fields are the names under which tools write a target, best first.
var fields = []string{"url", "host", "input"}

// Read parses one target per line. It accepts plain hosts and URLs, comments
// starting with '#', and JSON Lines with a "url", "host" or "input" field.
// Text after a tab is ignored. A file that starts like a JSON array or like a
// CSV header with one of those fields is read as such. This covers the urls
// and hosts files of ORCA in every format, and most reconnaissance tools.
// Entries that are malformed become invalid targets instead of stopping the
// import.
func Read(r io.Reader) ([]model.Target, error) {
	br := bufio.NewReaderSize(Text(r), maxLine)
	start, _ := br.Peek(maxLine)
	first, _, _ := bytes.Cut(bytes.TrimSpace(start), []byte("\n"))
	if isArray(first) {
		return readArray(br)
	}
	if i := column(string(first)); i >= 0 {
		return readCSV(br, i)
	}
	return readLines(br)
}

// isArray tells the start of a JSON array from an IPv6 address in brackets.
func isArray(line []byte) bool {
	rest, ok := bytes.CutPrefix(line, []byte("["))
	rest = bytes.TrimSpace(rest)
	return ok && (len(rest) == 0 || strings.IndexByte(`{"]`, rest[0]) >= 0)
}

func readArray(r io.Reader) ([]model.Target, error) {
	var out []model.Target
	dec := json.NewDecoder(r)
	_, err := dec.Token() // the opening bracket
	for err == nil && dec.More() {
		var item json.RawMessage
		if err = dec.Decode(&item); err != nil {
			break
		}
		var s string
		if json.Unmarshal(item, &s) == nil {
			out = append(out, Parse(s))
		} else {
			out = append(out, parseJSON(string(item)))
		}
	}
	if err == nil {
		_, err = dec.Token() // the closing bracket
	}
	if err != nil {
		return out, fmt.Errorf("read targets: invalid JSON array: %w", err)
	}
	return out, nil
}

// column returns the position of the targets in a CSV file with this header,
// or -1 if it is no such header.
func column(line string) int {
	names := strings.Split(strings.ToLower(strings.TrimSpace(line)), ",")
	if len(names) < 2 || line[0] == '#' || strings.Contains(line, "://") {
		return -1
	}
	for i, n := range names {
		names[i] = strings.Trim(n, `" `)
	}
	for _, f := range fields {
		if i := slices.Index(names, f); i >= 0 {
			return i
		}
	}
	return -1
}

func readCSV(r io.Reader, col int) ([]model.Target, error) {
	var out []model.Target
	cr := csv.NewReader(r)
	cr.FieldsPerRecord, cr.LazyQuotes, cr.ReuseRecord = -1, true, true
	for n := 0; ; n++ {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("read targets: %w", err)
		}
		if n == 0 || len(rec) == 1 && strings.TrimSpace(rec[0]) == "" {
			continue
		}
		if col >= len(rec) || strings.TrimSpace(rec[col]) == "" {
			line, _ := cr.FieldPos(0)
			out = append(out, model.Target{Original: fmt.Sprintf("line %d", line), Kind: KindInvalid, Reason: "no target in this row"})
			continue
		}
		out = append(out, Parse(rec[col]))
	}
}

func readLines(br *bufio.Reader) ([]model.Target, error) {
	var out []model.Target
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
	return parseJSON(s)
}

func parseJSON(s string) model.Target {
	var rec struct{ URL, Host, Input string }
	if err := json.Unmarshal([]byte(s), &rec); err != nil {
		return model.Target{Original: s, Kind: KindInvalid, Reason: "not a JSON object with a url, host or input field"}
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

package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func init() { register(urlfinder{}) }

// urlfinder integrates github.com/projectdiscovery/urlfinder, verified with
// v0.0.3. It queries web archives, never the target.
type urlfinder struct{}

func (urlfinder) Name() string          { return "urlfinder" }
func (urlfinder) Mode() Mode            { return Passive }
func (urlfinder) VersionArgs() []string { return []string{"-version", "-duc"} }

func (urlfinder) RequiredFlags() []string {
	return []string{"list", "jsonl", "collect-sources", "proxy", "no-color", "disable-update-check", "max-time", "timeout", "field-scope"}
}

func (urlfinder) ParseVersion(out string) string { return firstMatch(pdVersionRE, out) }

func (urlfinder) Validate(s Spec) error {
	if s.Seed == "" || strings.ContainsAny(s.Seed, ":/, ") {
		return fmt.Errorf("urlfinder needs a hostname, got %q", s.Seed)
	}
	return nil
}

func (urlfinder) Command(s Spec) ([]string, error) {
	// URLFinder prints nothing until it finishes, so killing it loses all its
	// results. -max-time takes whole minutes, one at least.
	minutes := max(1, int(softLimit(s.Timeout).Minutes()))
	args := []string{
		"-list", s.Seed, "-jsonl", "-collect-sources", "-no-color", "-disable-update-check",
		"-field-scope", "rdn", // ORCA applies the real scope to the results
		"-timeout", "30", "-max-time", strconv.Itoa(minutes),
	}
	if s.ProxyURL != "" { // URLFinder ignores the proxy environment variables
		args = append(args, "-proxy", s.ProxyURL)
	}
	return args, nil
}

var urlfinderSourceRE = regexp.MustCompile(`Could not run source (\w+)`)

// ParseWarning implements WarningParser. URLFinder exits successfully even
// when every source failed.
func (urlfinder) ParseWarning(line string) string {
	if s := firstMatch(urlfinderSourceRE, line); s != "" {
		return "source " + s + " failed"
	}
	return ""
}

func (urlfinder) Parse(line []byte) ([]Finding, error) {
	var r struct {
		URL     string
		Sources []string
	}
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, fmt.Errorf("urlfinder: %w", err)
	}
	if r.URL == "" {
		return nil, errors.New("urlfinder: no url in output line")
	}
	if len(r.Sources) == 0 {
		return []Finding{{URL: r.URL}}, nil
	}
	slices.Sort(r.Sources)
	fs := make([]Finding, len(r.Sources))
	for i, s := range r.Sources {
		fs[i] = Finding{URL: r.URL, Source: s}
	}
	return fs, nil
}

package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func init() { register(katana{}) }

// katana integrates github.com/projectdiscovery/katana, verified with v1.9.0.
type katana struct{}

func (katana) Name() string          { return "katana" }
func (katana) Mode() Mode            { return Active }
func (katana) VersionArgs() []string { return []string{"-version", "-duc"} }

func (katana) RequiredFlags() []string {
	return []string{"list", "jsonl", "silent", "no-color", "disable-update-check", "omit-raw", "omit-body", "config",
		"depth", "concurrency", "parallelism", "rate-limit", "timeout", "retry", "crawl-duration", "proxy",
		"field-scope", "display-out-scope", "js-crawl", "known-files", "disable-unique-filter", "headless", "no-sandbox", "system-chrome"}
}

var pdVersionRE = regexp.MustCompile(`(?i)current version:\s*(v[0-9][0-9A-Za-z.+-]*)`)

func (katana) ParseVersion(out string) string { return firstMatch(pdVersionRE, out) }

func firstMatch(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

func (katana) Validate(s Spec) error {
	if s.ProxyURL == "" {
		return errors.New("katana must run behind the scope proxy")
	}
	return nil
}

// seedLines lists the seeds one per line.
func (s Spec) seedLines() string {
	if len(s.URLs) > 0 {
		return strings.Join(s.URLs, "\n") + "\n"
	}
	return s.Seed + "\n"
}

func (katana) Command(s Spec) ([]string, error) {
	// -list splits its argument at commas but reads files line by line, so the
	// seed goes into a file. An empty config file keeps the user's own Katana
	// defaults from changing results.
	seeds := filepath.Join(s.WorkDir, "seeds.txt")
	if err := os.WriteFile(seeds, []byte(s.seedLines()), 0o600); err != nil {
		return nil, err
	}
	conf := filepath.Join(s.WorkDir, "katana.yaml")
	if err := os.WriteFile(conf, nil, 0o600); err != nil {
		return nil, err
	}
	args := []string{
		"-list", seeds, "-config", conf,
		"-jsonl", "-silent", "-no-color", "-disable-update-check", "-omit-raw", "-omit-body",
		"-field-scope", "fqdn", "-display-out-scope",
		// Without this, Katana drops URLs whose response body equals an earlier
		// one, which hides routes of single-page applications.
		"-disable-unique-filter",
		"-depth", strconv.Itoa(s.Depth),
		"-concurrency", strconv.Itoa(s.Concurrency), "-parallelism", "1",
		"-rate-limit", strconv.Itoa(max(1, s.RatePerSec)),
		"-timeout", "30", "-retry", "1",
		"-crawl-duration", strconv.Itoa(int(softLimit(s.Timeout).Seconds())) + "s",
		"-proxy", s.ProxyURL,
	}
	if s.JavaScript {
		args = append(args, "-js-crawl")
	}
	if s.Depth >= 3 && len(s.URLs) == 0 { // Katana documents 3 as the minimum for known files
		args = append(args, "-known-files", "all")
	}
	if s.Headless {
		args = append(args, "-headless", "-system-chrome")
		if os.Geteuid() == 0 {
			args = append(args, "-no-sandbox") // Chrome refuses to start as root otherwise
		}
	}
	return args, nil
}

// softLimit asks a tool to stop before ORCA has to kill it.
func softLimit(d time.Duration) time.Duration { return max(d-max(d/10, 5*time.Second), time.Second) }

func (katana) Parse(line []byte) ([]Finding, error) {
	var r struct {
		Request *struct {
			Endpoint, Source, Tag, Attribute string
		}
	}
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, fmt.Errorf("katana: %w", err)
	}
	if r.Request == nil || r.Request.Endpoint == "" {
		return nil, errors.New("katana: no endpoint in output line")
	}
	f := Finding{URL: r.Request.Endpoint, Parent: r.Request.Source, Source: "seed"}
	if r.Request.Tag != "" {
		f.Source = r.Request.Tag
		if r.Request.Attribute != "" {
			f.Source += ":" + r.Request.Attribute
		}
	}
	return []Finding{f}, nil
}

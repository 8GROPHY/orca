package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

func init() { register(gospider{}) }

// gospider integrates github.com/jaeles-project/gospider, verified with v1.1.6.
type gospider struct{}

func (gospider) Name() string          { return "gospider" }
func (gospider) Mode() Mode            { return Active }
func (gospider) VersionArgs() []string { return []string{"--version"} }

func (gospider) RequiredFlags() []string {
	return []string{"site", "sites", "threads", "json", "depth", "concurrent", "timeout", "proxy", "js", "robots", "sitemap"}
}

var gospiderVersionRE = regexp.MustCompile(`Version:\s*(v[0-9][0-9A-Za-z.+-]*)`)

func (gospider) ParseVersion(out string) string { return firstMatch(gospiderVersionRE, out) }

func (gospider) Validate(s Spec) error {
	if s.ProxyURL == "" {
		return errors.New("gospider must run behind the scope proxy")
	}
	u, err := url.Parse(s.Seed)
	if err != nil {
		return err
	}
	// GoSpider exits at once when it cannot derive a registrable domain.
	if _, err := publicsuffix.EffectiveTLDPlusOne(u.Hostname()); err != nil {
		return fmt.Errorf("gospider cannot crawl %s: it needs a host with a registrable domain", u.Hostname())
	}
	return nil
}

func (gospider) Command(s Spec) ([]string, error) {
	// GoSpider appends "/robots.txt" to the seed text, so a root seed must not
	// end in a slash, and the lookup makes no sense below a path.
	seed, root := s.Seed, false
	if u, err := url.Parse(seed); err == nil && (u.Path == "/" || u.Path == "") && u.RawQuery == "" {
		seed, root = strings.TrimSuffix(seed, "/"), true
	}
	input := []string{"--site", seed}
	if len(s.URLs) > 0 {
		file := filepath.Join(s.WorkDir, "seeds.txt")
		if err := os.WriteFile(file, []byte(s.seedLines()), 0o600); err != nil {
			return nil, err
		}
		input, root = []string{"--sites", file, "--threads", "1"}, false
	}
	return append(input,
		"--json",
		"--depth", strconv.Itoa(s.Depth),
		"--concurrent", strconv.Itoa(s.Concurrency),
		"--timeout", "30",
		"--proxy", s.ProxyURL,
		"--js="+strconv.FormatBool(s.JavaScript),
		"--robots="+strconv.FormatBool(root),
		"--sitemap="+strconv.FormatBool(root && s.Depth >= 3),
	), nil
}

// GoSpider prints this plain form even in JSON mode for files its JavaScript
// collector fetched.
var gospiderPlainRE = regexp.MustCompile(`^\[url\] - \[code-\d+\] - (\S+)$`)

func (gospider) Parse(line []byte) ([]Finding, error) {
	if line[0] != '{' {
		if m := gospiderPlainRE.FindSubmatch(line); m != nil {
			return []Finding{{URL: string(m[1]), Source: "javascript"}}, nil
		}
		return nil, errors.New("gospider: unrecognized output line")
	}
	var r struct{ Input, Source, Type, Output string }
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, fmt.Errorf("gospider: %w", err)
	}
	switch r.Type {
	case "subdomain", "aws":
		return nil, nil // names, not URLs
	case "url", "form", "upload-form", "javascript", "linkfinder":
	default:
		return nil, fmt.Errorf("gospider: unknown record type %q", r.Type)
	}
	f := Finding{URL: r.Output, Source: r.Type}
	if strings.Contains(r.Source, "://") {
		f.Parent = r.Source
	} else if r.Source != "" && r.Source != "body" {
		f.Source = r.Source
	}
	// "form" also labels plain links in this version, so say what is certain.
	if f.Source == "form" {
		f.Source = "body"
	}
	if r.Type == "linkfinder" && !strings.Contains(r.Output, "://") {
		return nil, nil // relative match; the resolved URL follows on its own line
	}
	return []Finding{f}, nil
}

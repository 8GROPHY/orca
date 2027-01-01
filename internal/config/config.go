// Package config loads and validates ORCA's configuration.
//
// Precedence, lowest to highest: built-in defaults, YAML file, ORCA_*
// environment variables, command-line flags (applied by the caller). Program
// ceilings are applied last by Resolve.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/8GROPHY/orca/internal/urlx"
)

// Layouts for exported results.
const (
	LayoutFlat = "flat"
	LayoutTree = "tree"
)

// Duration is a time.Duration written as "90s" or "20m".
type Duration time.Duration

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = Duration(v)
	return err
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// Profile controls how much work a run does.
type Profile struct {
	Tools              []string `yaml:"tools" json:"tools"`
	Depth              int      `yaml:"depth" json:"depth"`
	Concurrency        int      `yaml:"concurrency" json:"concurrency"`
	RatePerHost        float64  `yaml:"rate_per_host" json:"rate_per_host"`
	RateTotal          float64  `yaml:"rate_total" json:"rate_total"`
	MaxRequestsPerHost int      `yaml:"max_requests_per_host" json:"max_requests_per_host"`
	Timeout            Duration `yaml:"timeout" json:"timeout"`
	Retries            int      `yaml:"retries" json:"retries"`
	JavaScript         bool     `yaml:"javascript" json:"javascript"`
	Headless           bool     `yaml:"headless" json:"headless"`
	SharePages         bool     `yaml:"share_pages" json:"share_pages"`
	ExpandHosts        int      `yaml:"expand_hosts" json:"expand_hosts"`
	FollowURLs         int      `yaml:"follow_urls" json:"follow_urls"`
	ProbeURLs          int      `yaml:"probe_urls" json:"probe_urls"`
	// Sources are the external sources, or categories of them, that osint asks.
	// Empty means all that can be asked.
	Sources []string `yaml:"sources" json:"sources,omitempty"`
}

// Program holds per-program ceilings and request headers.
type Program struct {
	RatePerHost        float64           `yaml:"rate_per_host"`
	RateTotal          float64           `yaml:"rate_total"`
	MaxRequestsPerHost int               `yaml:"max_requests_per_host"`
	Concurrency        int               `yaml:"concurrency"`
	Headers            map[string]string `yaml:"headers"`
	// AllowWriteMethods lets the crawlers send requests other than GET, HEAD
	// and OPTIONS. Without it, ORCA refuses them.
	AllowWriteMethods bool `yaml:"allow_write_methods"`
}

// Tool locates an external tool.
type Tool struct {
	Path string `yaml:"path"`
}

// Output controls exports written after a run.
type Output struct {
	Dir    string `yaml:"dir"`
	Layout string `yaml:"layout"`
	ByTool bool   `yaml:"by_tool"`
}

// Config is the complete configuration.
type Config struct {
	DataDir  string             `yaml:"data_dir"`
	Profile  string             `yaml:"profile"`
	Workers  int                `yaml:"workers"`
	LogLevel string             `yaml:"log_level"`
	Output   Output             `yaml:"output"`
	Tools    map[string]Tool    `yaml:"tools"`
	Resolve  map[string]string  `yaml:"resolve"`
	Scoring  Scoring            `yaml:"scoring"`
	Notify   Notify             `yaml:"notify"`
	Sources  Sources            `yaml:"sources"`
	Profiles map[string]Profile `yaml:"-"`
	Programs map[string]Program `yaml:"programs"`
}

// Sources says how ORCA asks external data sources. The keys do not belong
// here, but into the environment or a file of their own.
type Sources struct {
	KeysFile string              `yaml:"keys_file"`
	Disabled []string            `yaml:"disabled"` // names or categories
	Limit    int                 `yaml:"limit"`    // findings per source and domain
	Timeout  Duration            `yaml:"timeout"`  // per source and domain
	Every    map[string]Duration `yaml:"every"`    // time between two requests, by source
	Custom   []CustomSource      `yaml:"custom"`
}

// CustomSource is a source that ORCA does not know.
type CustomSource struct {
	Name    string            `yaml:"name"`
	URL     string            `yaml:"url"` // with {domain}; ${VAR} is replaced by a key
	Headers map[string]string `yaml:"headers"`
	Every   Duration          `yaml:"every"`
}

// Notify says where orca monitor sends its messages.
type Notify struct {
	URL      string `yaml:"url"`       // webhook; ${VAR} is replaced from the environment
	Format   string `yaml:"format"`    // slack, discord or json; empty: from the address
	MinScore int    `yaml:"min_score"` // of new endpoints that are worth a message
}

// Scoring changes how endpoints are scored.
type Scoring struct {
	Weights map[string]int `yaml:"weights"` // replace built-in weights by name
	Rules   []ScoreRule    `yaml:"rules"`
}

// ScoreRule gives points to endpoints whose address or parameters match.
type ScoreRule struct {
	Name    string `yaml:"name"`
	Pattern string `yaml:"pattern"` // regular expression, in any case
	Score   int    `yaml:"score"`   // may be negative
	Tag     string `yaml:"tag"`
}

// Default returns the built-in configuration.
func Default() Config {
	all := []string{"katana", "gospider", "urlfinder", "osint"}
	return Config{
		DataDir: defaultDataDir(), Profile: "standard", Workers: 2, LogLevel: "warn",
		Output: Output{Dir: "results", Layout: LayoutFlat, ByTool: true},
		Profiles: map[string]Profile{
			"quick": {Tools: []string{"katana", "urlfinder", "osint"}, Depth: 2, Concurrency: 5, RatePerHost: 5, RateTotal: 20,
				MaxRequestsPerHost: 500, Timeout: Duration(5 * time.Minute), Retries: 1, SharePages: true, ExpandHosts: 2, FollowURLs: 20},
			"standard": {Tools: all, Depth: 3, Concurrency: 10, RatePerHost: 10, RateTotal: 50,
				MaxRequestsPerHost: 5000, Timeout: Duration(20 * time.Minute), Retries: 2, JavaScript: true, SharePages: true, ExpandHosts: 10, FollowURLs: 200},
			"deep": {Tools: all, Depth: 5, Concurrency: 10, RatePerHost: 10, RateTotal: 50,
				MaxRequestsPerHost: 50000, Timeout: Duration(90 * time.Minute), Retries: 2, JavaScript: true, SharePages: true, ExpandHosts: 50, FollowURLs: 2000, ProbeURLs: 2000},
		},
	}
}

func defaultDataDir() string {
	if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "orca")
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".local", "share", "orca")
	}
	return ".orca"
}

// Load applies the file at path (optional) and the environment to the
// defaults. The result still needs Validate once flags are applied.
func Load(path string, getenv func(string) string) (Config, error) {
	c := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return c, fmt.Errorf("read config: %w", err)
		}
		if err := c.merge(data); err != nil {
			return c, fmt.Errorf("config %s: %w", path, err)
		}
	}
	str := func(name string, dst *string) {
		if v := getenv(name); v != "" {
			*dst = v
		}
	}
	str("ORCA_DATA_DIR", &c.DataDir)
	str("ORCA_PROFILE", &c.Profile)
	str("ORCA_LOG_LEVEL", &c.LogLevel)
	str("ORCA_OUTPUT_DIR", &c.Output.Dir)
	str("ORCA_OUTPUT_LAYOUT", &c.Output.Layout)
	str("ORCA_KEYS_FILE", &c.Sources.KeysFile)
	if v := getenv("ORCA_WORKERS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return c, fmt.Errorf("ORCA_WORKERS: %q is not a number", v)
		}
		c.Workers = n
	}
	return c, nil
}

func (c *Config) merge(data []byte) error {
	// Profiles are decoded over their base, so a file can change one field of
	// a built-in profile.
	file := struct {
		*Config  `yaml:",inline"`
		Profiles map[string]yaml.Node `yaml:"profiles"`
	}{Config: c}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for name, node := range file.Profiles {
		p, ok := c.Profiles[name]
		if !ok {
			p = c.Profiles["standard"]
		}
		// Node.Decode cannot reject unknown fields, so go through the decoder.
		raw, err := yaml.Marshal(&node)
		if err != nil {
			return err
		}
		pd := yaml.NewDecoder(bytes.NewReader(raw))
		pd.KnownFields(true)
		if err := pd.Decode(&p); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("profile %s: %w", name, err)
		}
		c.Profiles[name] = p
	}
	return nil
}

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	envRefRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	tokenRE  = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
)

// ValidName checks a program or profile name. Names become directory names.
func ValidName(name string) error {
	if !nameRE.MatchString(name) || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return fmt.Errorf("invalid name %q: use 1 to 64 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit", name)
	}
	return nil
}

// Validate checks everything that does not depend on the chosen program.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.DataDir == "" {
		bad("data_dir must not be empty")
	}
	if c.Workers < 1 || c.Workers > 64 {
		bad("workers must be between 1 and 64, got %d", c.Workers)
	}
	if c.Output.Layout != LayoutFlat && c.Output.Layout != LayoutTree {
		bad("output layout must be flat or tree, got %q", c.Output.Layout)
	}
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, c.LogLevel) {
		bad("log_level must be debug, info, warn or error, got %q", c.LogLevel)
	}
	if c.Sources.Limit < 0 || c.Sources.Timeout < 0 {
		bad("sources: limit and timeout must not be negative")
	}
	for host, ip := range c.Resolve {
		if h, err := urlx.NormalizeHost(host); err != nil || h != host {
			bad("resolve: %q is not a lowercase hostname", host)
		}
		if _, err := netip.ParseAddr(ip); err != nil {
			bad("resolve: %q is not an IP address", ip)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(c.Profiles)) {
		if err := ValidName(name); err != nil {
			errs = append(errs, err)
		}
		if err := c.Profiles[name].Validate(); err != nil {
			bad("profile %s: %w", name, err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(c.Programs)) {
		p := c.Programs[name]
		if p.RatePerHost < 0 || p.RateTotal < 0 || p.MaxRequestsPerHost < 0 || p.Concurrency < 0 {
			bad("program %s: limits must not be negative", name)
		}
	}
	return errors.Join(errs...)
}

// Validate checks a profile's ranges.
func (p Profile) Validate() error {
	var errs []error
	check := func(ok bool, msg string) {
		if !ok {
			errs = append(errs, errors.New(msg))
		}
	}
	check(len(p.Tools) > 0, "at least one tool is required")
	check(p.Depth >= 1 && p.Depth <= 20, "depth must be between 1 and 20")
	check(p.Concurrency >= 1 && p.Concurrency <= 100, "concurrency must be between 1 and 100")
	check(p.RatePerHost > 0 && p.RatePerHost <= 1000, "rate_per_host must be above 0 and at most 1000")
	check(p.RateTotal > 0 && p.RateTotal <= 10000, "rate_total must be above 0 and at most 10000")
	check(p.MaxRequestsPerHost >= 1, "max_requests_per_host must be at least 1")
	check(time.Duration(p.Timeout) >= 10*time.Second && time.Duration(p.Timeout) <= 24*time.Hour, "timeout must be between 10s and 24h")
	check(p.Retries >= 0 && p.Retries <= 10, "retries must be between 0 and 10")
	check(p.ExpandHosts >= 0 && p.ExpandHosts <= 10000, "expand_hosts must be between 0 and 10000")
	check(p.ProbeURLs >= 0 && p.ProbeURLs <= 100000, "probe_urls must be between 0 and 100000")
	check(p.FollowURLs >= 0 && p.FollowURLs <= 100000, "follow_urls must be between 0 and 100000")
	return errors.Join(errs...)
}

// Capped returns the profile with the program's ceilings applied.
func (p Profile) Capped(pr Program) Profile {
	if pr.RatePerHost > 0 {
		p.RatePerHost = min(p.RatePerHost, pr.RatePerHost)
	}
	if pr.RateTotal > 0 {
		p.RateTotal = min(p.RateTotal, pr.RateTotal)
	}
	if pr.MaxRequestsPerHost > 0 {
		p.MaxRequestsPerHost = min(p.MaxRequestsPerHost, pr.MaxRequestsPerHost)
	}
	if pr.Concurrency > 0 {
		p.Concurrency = min(p.Concurrency, pr.Concurrency)
	}
	return p
}

// ExpandEnv substitutes ${VAR} references. It fails when a variable is not set.
func ExpandEnv(value string, getenv func(string) string) (string, error) {
	var missing string
	v := envRefRE.ReplaceAllStringFunc(value, func(m string) string {
		got := getenv(m[2 : len(m)-1])
		if got == "" {
			missing = m
		}
		return got
	})
	if missing != "" {
		return "", fmt.Errorf("environment variable %s is not set", missing)
	}
	return v, nil
}

// ExpandHeaders substitutes ${VAR} references and validates the result.
func (pr Program) ExpandHeaders(getenv func(string) string) (http.Header, error) {
	h := http.Header{}
	for name, value := range pr.Headers {
		v, err := ExpandEnv(value, getenv)
		if err != nil {
			return nil, fmt.Errorf("header %s: %w", name, err)
		}
		if !tokenRE.MatchString(name) || strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("header %q is not a valid HTTP header", name)
		}
		switch http.CanonicalHeaderKey(name) {
		case "Host", "Content-Length", "Transfer-Encoding", "Connection":
			return nil, fmt.Errorf("header %s cannot be overridden", name)
		}
		h.Set(name, v)
	}
	return h, nil
}

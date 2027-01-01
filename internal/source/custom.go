package source

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// CustomSource is a source that the researcher describes in the configuration.
// ORCA takes every URL and hostname of the domain from the answer, whatever
// its format is.
type CustomSource struct {
	Name    string
	URL     string // {domain} stands for the domain, ${VAR} for a key
	Headers map[string]string
	Every   time.Duration
}

var (
	customNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	varRE        = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
)

// vars returns the names of the variables that the source uses.
func (c CustomSource) vars() []string {
	texts := []string{c.URL}
	for _, v := range c.Headers {
		texts = append(texts, v)
	}
	var out []string
	for _, t := range texts {
		for _, m := range varRE.FindAllStringSubmatch(t, -1) {
			out = append(out, m[1])
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func customSources(list []CustomSource) ([]*Source, error) {
	var out []*Source
	for _, c := range list {
		switch {
		case !customNameRE.MatchString(c.Name):
			return nil, fmt.Errorf("sources.custom: invalid name %q: use a-z, 0-9, _ and -", c.Name)
		case registry[c.Name] != nil || slices.ContainsFunc(Categories, func(k struct {
			ID    Category
			Title string
		}) bool {
			return string(k.ID) == c.Name
		}):
			return nil, fmt.Errorf("sources.custom: the name %s is already in use", c.Name)
		case slices.ContainsFunc(out, func(s *Source) bool { return s.Name == c.Name }):
			return nil, fmt.Errorf("sources.custom: %s is there twice", c.Name)
		case !strings.Contains(c.URL, "{domain}"):
			return nil, fmt.Errorf("sources.custom: the url of %s needs {domain} where the domain belongs", c.Name)
		}
		u, err := url.Parse(varRE.ReplaceAllString(strings.ReplaceAll(c.URL, "{domain}", "example.com"), "x"))
		if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname())) {
			return nil, fmt.Errorf("sources.custom: the url of %s has to start with https://", c.Name)
		}
		s := &Source{Name: c.Name, Title: c.Name, Category: Custom, Site: u.Scheme + "://" + u.Host, Finds: "URLs and hosts", Every: c.Every, run: c.run}
		for _, v := range c.vars() {
			s.Keys = append(s.Keys, Key{Env: v})
		}
		out = append(out, s)
	}
	return out, nil
}

func (c CustomSource) run(ctx context.Context, q *Query) error {
	fill := func(s string, escape func(string) string) string {
		return varRE.ReplaceAllStringFunc(s, func(m string) string { return escape(q.keys.Get(m[2 : len(m)-1])) })
	}
	r := request{url: fill(strings.ReplaceAll(c.URL, "{domain}", url.QueryEscape(q.Domain)), url.QueryEscape), header: map[string]string{}}
	for name, v := range c.Headers {
		r.header[name] = fill(v, func(s string) string { return s })
	}
	data, err := q.body(ctx, r)
	if err != nil {
		return err
	}
	q.Text(string(data))
	return nil
}

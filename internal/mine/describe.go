package mine

import (
	"bytes"
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/8GROPHY/orca/internal/model"
)

// sourceMap is the part of a source map (ECMA-426) that holds the sources.
type sourceMap struct {
	Version        int
	SourceRoot     string
	Sources        []*string
	SourcesContent []*string
	Sections       []struct{ Map *sourceMap }
}

// sourceFiles returns the original files in a source map, or nil if the text
// is no source map. Code of libraries is left out.
func sourceFiles(body string) []File {
	head := body[:min(len(body), 4096)]
	if !strings.Contains(head, `"version"`) && !strings.Contains(head, `"mappings"`) && !strings.Contains(head, `"sources"`) && !strings.Contains(head, `"sections"`) {
		return nil
	}
	if i := strings.IndexByte(body, '\n'); strings.HasPrefix(body, ")]}'") && i > 0 {
		body = body[i:]
	}
	var m sourceMap
	if json.Unmarshal([]byte(body), &m) != nil || m.Version != 3 || len(m.Sources)+len(m.Sections) == 0 {
		return nil
	}
	files := []File{}
	all := []*sourceMap{&m}
	for _, s := range m.Sections {
		if s.Map != nil {
			all = append(all, s.Map)
		}
	}
	for _, m := range all {
		for i, content := range m.SourcesContent {
			if content == nil || i >= len(m.Sources) || m.Sources[i] == nil {
				continue
			}
			name := sourceName(*m.Sources[i])
			if name == "" || strings.Contains(name, "node_modules/") || strings.HasPrefix(name, "webpack/") {
				continue
			}
			files = append(files, File{Name: name, Text: *content})
		}
	}
	return files
}

// sourceName shortens names such as webpack:///./src/api.ts?a1b2.
func sourceName(s string) string {
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	s, _, _ = strings.Cut(s, "?")
	s = strings.TrimLeft(path.Clean("/"+cleanTitle(s)), "/")
	for strings.HasPrefix(s, "../") {
		s = s[3:]
	}
	return s
}

// api is the part of an OpenAPI 3 or Swagger 2 description that says what can
// be requested.
type api struct {
	OpenAPI  string
	Swagger  string
	Servers  []server
	Host     string
	BasePath string `json:"basePath" yaml:"basePath"`
	Schemes  []string
	Paths    map[string]map[string]any
	// Where shared parts are, by version.
	Components struct {
		Schemas, Parameters map[string]map[string]any
		RequestBodies       map[string]map[string]any `json:"requestBodies" yaml:"requestBodies"`
	}
	Definitions map[string]map[string]any
	Parameters  map[string]map[string]any
}

type server struct {
	URL       string
	Variables map[string]struct{ Default string }
}

// describe records the operations of an API description.
func (c *collector) describe(body []byte, asYAML bool) {
	if !bytes.Contains(body, []byte("paths")) || !bytes.Contains(body, []byte("openapi")) && !bytes.Contains(body, []byte("swagger")) {
		return
	}
	var a api
	if asYAML {
		if yaml.Unmarshal(body, &a) != nil {
			return
		}
	} else if json.Unmarshal(body, &a) != nil {
		return
	}
	if a.OpenAPI == "" && a.Swagger == "" {
		return
	}
	bases := a.bases(c.page.Origin())
	for _, p := range slices.Sorted(maps.Keys(a.Paths)) {
		if !strings.HasPrefix(p, "/") {
			continue
		}
		item := a.Paths[p]
		shared := a.params(item["parameters"])
		for _, name := range slices.Sorted(maps.Keys(item)) {
			method := httpMethod(name)
			op, ok := item[name].(map[string]any)
			if method == "" || !ok {
				continue
			}
			params := slices.Concat(shared, a.params(op["parameters"]), a.body(op["requestBody"]))
			for _, base := range bases {
				c.address(model.Route{Method: method, Params: params, Source: FromAPI}, "", strings.TrimSuffix(base, "/")+p)
			}
		}
	}
}

const maxServers = 5

// bases returns the addresses in front of the paths.
func (a *api) bases(origin string) []string {
	var out []string
	if a.Swagger != "" {
		base := "/" + strings.Trim(a.BasePath, "/")
		if a.Host == "" {
			return []string{base}
		}
		scheme := "https"
		if len(a.Schemes) > 0 && !slices.Contains(a.Schemes, "https") {
			scheme = a.Schemes[0]
		}
		return []string{scheme + "://" + a.Host + base}
	}
	for _, s := range a.Servers[:min(len(a.Servers), maxServers)] {
		u := s.URL
		for name, v := range s.Variables {
			u = strings.ReplaceAll(u, "{"+name+"}", v.Default)
		}
		if absolute.MatchString(u) || strings.HasPrefix(u, "/") {
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return []string{origin}
	}
	return out
}

// shared follows a reference to another part of the same description.
func (a *api) shared(v any) map[string]any {
	m, _ := v.(map[string]any)
	ref, ok := m["$ref"].(string)
	if !ok {
		return m
	}
	name := ref[strings.LastIndexByte(ref, '/')+1:]
	switch strings.TrimSuffix(ref, "/"+name) {
	case "#/components/schemas":
		return a.Components.Schemas[name]
	case "#/components/parameters":
		return a.Components.Parameters[name]
	case "#/components/requestBodies":
		return a.Components.RequestBodies[name]
	case "#/definitions":
		return a.Definitions[name]
	case "#/parameters":
		return a.Parameters[name]
	}
	return nil
}

// params returns the names of parameters, except those in the path and in
// headers.
func (a *api) params(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, item := range list {
		p := a.shared(item)
		name, _ := p["name"].(string)
		switch p["in"] {
		case "query", "formData":
			if paramName.MatchString(name) {
				out = append(out, name)
			}
		case "body":
			out = append(out, a.properties(p["schema"], 0)...)
		}
	}
	return out
}

// body returns the fields of a request body.
func (a *api) body(v any) []string {
	content, _ := a.shared(v)["content"].(map[string]any)
	var out []string
	for _, kind := range slices.Sorted(maps.Keys(content)) {
		media, _ := content[kind].(map[string]any)
		out = append(out, a.properties(media["schema"], 0)...)
	}
	return out
}

const maxSchemaDepth = 4

func (a *api) properties(v any, depth int) []string {
	s := a.shared(v)
	if s == nil || depth == maxSchemaDepth {
		return nil
	}
	var out []string
	props, _ := s["properties"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(props)) {
		if paramName.MatchString(name) {
			out = append(out, name)
		}
	}
	for _, key := range []string{"allOf", "oneOf", "anyOf"} {
		list, _ := s[key].([]any)
		for _, item := range list {
			out = append(out, a.properties(item, depth+1)...)
		}
	}
	if s["type"] == "array" {
		out = append(out, a.properties(s["items"], depth+1)...)
	}
	return out
}

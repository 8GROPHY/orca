package export

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

// ManyHostsError says that an API description needs one host.
type ManyHostsError struct{ Hosts []string }

func (e *ManyHostsError) Error() string { return "the run has several hosts" }

// apiDoc is an OpenAPI 3.0 description.
type apiDoc struct {
	OpenAPI string `json:"openapi"`
	Info    struct {
		Title       string `json:"title"`
		Version     string `json:"version"`
		Description string `json:"description"`
	} `json:"info"`
	Servers []apiServer                         `json:"servers"`
	Paths   map[string]map[string]*apiOperation `json:"paths"`
}

type apiServer struct {
	URL string `json:"url"`
}

type apiOperation struct {
	Summary     string                       `json:"summary,omitempty"`
	Parameters  []apiParameter               `json:"parameters,omitempty"`
	RequestBody *apiBody                     `json:"requestBody,omitempty"`
	Responses   map[string]map[string]string `json:"responses"`
	Sources     []string                     `json:"x-orca-sources"`

	query, body map[string]bool
}

type apiParameter struct {
	Name     string    `json:"name"`
	In       string    `json:"in"`
	Required bool      `json:"required,omitempty"`
	Schema   apiSchema `json:"schema"`
}

type apiSchema struct {
	Type       string               `json:"type"`
	Properties map[string]apiSchema `json:"properties,omitempty"`
}

type apiBody struct {
	Content map[string]map[string]apiSchema `json:"content"`
}

// OpenAPI describes the endpoints of one host. Scripts, images and the like
// are left out.
func OpenAPI(ctx context.Context, in *intel.Reader) (any, error) {
	paths := map[string]map[string]*apiOperation{}
	servers, hosts := map[string]bool{}, map[string]bool{}
	op := func(path, method string) *apiOperation {
		if paths[path] == nil {
			paths[path] = map[string]*apiOperation{}
		}
		method = strings.ToLower(method)
		o := paths[path][method]
		if o == nil {
			o = &apiOperation{Responses: map[string]map[string]string{}, query: map[string]bool{}, body: map[string]bool{}}
			paths[path][method] = o
		}
		return o
	}
	query := map[string]bool{} // of the URLs of the current endpoint
	err := in.Each(ctx, func(u model.URLRecord) error {
		for _, p := range u.URL.ParamNames() {
			query[analyze.Hide(p)] = true
		}
		return nil
	}, func(e *intel.Endpoint) error {
		defer clear(query)
		if !e.Reported || e.Groups.Static() || e.Groups.Script() {
			return nil
		}
		hosts[e.URL.Host], servers[e.URL.Origin()] = true, true
		path := variables(analyze.Hide(e.URL.Path))
		methods := map[string]bool{}
		for _, m := range slices.Concat(e.Methods, e.NamedMethods) {
			if m != "HEAD" {
				methods[m] = true
			}
		}
		if len(methods) == 0 {
			methods["GET"] = true
		}
		for m := range methods {
			o := op(path, m)
			o.Summary = analyze.Hide(e.Title)
			maps.Copy(o.query, query)
			if slices.Contains(e.Methods, m) {
				for _, s := range e.Statuses {
					o.Responses[strconv.Itoa(s)] = map[string]string{"description": "Seen by ORCA"}
				}
			}
			for _, s := range e.Sources {
				o.source(s)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(hosts) > 1 {
		return nil, &ManyHostsError{slices.Sorted(maps.Keys(hosts))}
	}
	if !in.Filter.ByURL() {
		routes, err := in.Store.Routes(ctx, in.Job.Seq, in.Filter.Filter)
		if err != nil {
			return nil, err
		}
		for _, r := range routes {
			u, err := urlx.Parse(r.Target)
			if err != nil || !hosts[u.Host] {
				continue // GraphQL, an unknown server, or the page of a route to another host
			}
			servers[u.Origin()] = true
			method := r.Method
			if method == "" {
				method = "GET"
			}
			o := op(variables(u.Path), method)
			fields := o.query
			if method != "GET" && method != "HEAD" && method != "DELETE" {
				fields = o.body
			}
			for _, p := range r.Params {
				fields[analyze.Hide(p)] = true
			}
			o.source(r.Source)
		}
	}
	doc := apiDoc{OpenAPI: "3.0.3", Paths: paths}
	doc.Info.Title = "Endpoints of " + strings.Join(slices.Collect(maps.Keys(hosts)), "")
	doc.Info.Version = in.Job.ID
	doc.Info.Description = "Written by ORCA from what a crawl saw and what code names. It is neither complete nor confirmed."
	for _, s := range slices.Sorted(maps.Keys(servers)) {
		doc.Servers = append(doc.Servers, apiServer{s})
	}
	if doc.Servers == nil {
		doc.Servers = []apiServer{}
	}
	for path, methods := range paths {
		for _, o := range methods {
			o.finish(path)
		}
	}
	return doc, nil
}

func (o *apiOperation) source(s string) {
	if !slices.Contains(o.Sources, s) {
		o.Sources = append(o.Sources, s)
		slices.Sort(o.Sources)
	}
}

func (o *apiOperation) finish(path string) {
	text := apiSchema{Type: "string"}
	for _, segment := range strings.Split(path, "/") {
		for {
			_, rest, ok := strings.Cut(segment, "{")
			name, after, closed := strings.Cut(rest, "}")
			if !ok || !closed {
				break
			}
			o.Parameters = append(o.Parameters, apiParameter{Name: name, In: "path", Required: true, Schema: text})
			segment = after
		}
	}
	for _, name := range slices.Sorted(maps.Keys(o.query)) {
		o.Parameters = append(o.Parameters, apiParameter{Name: name, In: "query", Schema: text})
	}
	if len(o.body) > 0 {
		body := apiSchema{Type: "object", Properties: map[string]apiSchema{}}
		for name := range o.body {
			body.Properties[name] = text
		}
		o.RequestBody = &apiBody{Content: map[string]map[string]apiSchema{"application/json": {"schema": body}}}
	}
	if len(o.Responses) == 0 {
		o.Responses["default"] = map[string]string{"description": "ORCA has not sent this request"}
	}
}

// variables writes the IDs in a path as {id}, {id2} and so on, and gives every
// variable of a path its own name.
func variables(path string) string {
	segs := strings.Split(path, "/")
	used := map[string]int{}
	for i, s := range segs {
		if analyze.IsID(s) {
			s = "{id}"
		}
		var out strings.Builder
		for {
			head, rest, ok := strings.Cut(s, "{")
			name, after, closed := strings.Cut(rest, "}")
			if !ok || !closed {
				break
			}
			if used[name]++; used[name] > 1 {
				name += fmt.Sprint(used[name])
			}
			out.WriteString(head + "{" + name + "}")
			s = after
		}
		segs[i] = out.String() + s
	}
	return strings.Join(segs, "/")
}

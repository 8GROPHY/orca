package mine

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/8GROPHY/orca/internal/urlx"
)

func read(t *testing.T, address, contentType, body string) Result {
	t.Helper()
	u, err := urlx.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	return Read(Page{URL: u, Type: contentType, Body: body})
}

// lines writes routes in a short form: method, target, parameters.
func lines(r Result) []string {
	var out []string
	for _, x := range r.Routes {
		s := strings.TrimSpace(x.Method + " " + strings.TrimPrefix(x.Target, "https://app.test"))
		if len(x.Params) > 0 {
			s += " ?" + strings.Join(x.Params, "&")
		}
		out = append(out, s)
	}
	return out
}

func TestScript(t *testing.T) {
	for _, c := range []struct {
		name, code string
		want       []string
	}{
		{"fetch", `fetch("/api/v1/users")`, []string{"GET /api/v1/users"}},
		{"fetch with options", `fetch("/api/login",{method:"POST",headers:{"x":"y"},body:JSON.stringify({email:e,password:t})})`, []string{"POST /api/login ?email&password"}},
		{"fetch with unknown options", `fetch("/api/login", opts)`, []string{"/api/login"}},
		{"axios", `axios.post("/api/orders",{item:1,quantity});n.delete("/api/orders/"+e.orderId)`, []string{"POST /api/orders ?item&quantity", "DELETE /api/orders/{orderId}"}},
		{"axios config", `axios({url:"/api/me",method:"patch",data:{name:n}})`, []string{"PATCH /api/me ?name"}},
		{"axios params", `http.get("/api/search",{params:{term:q,page:1}})`, []string{"GET /api/search ?page&term"}},
		{"jquery", `$.ajax({type:"POST",url:"/cart/add.php",data:{sku:s}})`, []string{"POST /cart/add.php ?sku"}},
		{"xhr", `x.open("PUT","/api/avatar",!0)`, []string{"PUT /api/avatar"}},
		{"template", "fetch(`/api/users/${user.id}/posts?limit=${n}&sort=asc`)", []string{"GET /api/users/{id}/posts ?limit&sort"}},
		{"template with options", "fetch(`/api/users/${userId}`,{method:'DELETE'})", []string{"DELETE /api/users/{userId}"}},
		{"code in a template", "x(`<a>${items.map(i=>fetch(\"/api/items/\"+i.key))}</a>`)", []string{"GET /api/items/{key}"}},
		{"sum", `var u="/api/teams/"+encodeURIComponent(t.teamId)+"/members/"+m(x).userId;`, []string{"/api/teams/{teamId}/members/{userId}"}},
		{"short names say nothing", `get("/a");e.get("/api/x/"+t+"/y")`, []string{"GET /api/x/{param}/y"}},
		{"unknown start", `fetch(cfg.apiBase+"/v2/invoices");fetch(` + "`${API_HOST}/v2/refunds`" + `)`, []string{"GET {apiBase}/v2/invoices", "GET {API_HOST}/v2/refunds"}},
		{"constant", `const API_URL="https://api.app.test/v3";fetch(API_URL+"/me");fetch(` + "`${API_URL}/teams`" + `)`, []string{"https://api.app.test/v3", "GET https://api.app.test/v3/me", "GET https://api.app.test/v3/teams"}},
		{"not a constant", `x.root="/aa/one";x.root="/bb/two";fetch(root+"/me/x")`, []string{"/aa/one", "/bb/two", "GET {root}/me/x"}},
		{"constant with a slash", `const API="/api/v1/";fetch(API+"users");fetch(` + "`${API}teams/${id}`" + `)`, []string{"/api/v1/", "GET /api/v1/users", "GET /api/v1/teams/{id}"}},
		{"the site itself", `env={apiUrl:".",cdnHost:""};fetch(env.apiUrl+"/v1/me");x=cdnHost+"/img/a"`, []string{"GET /v1/me", "/img/a"}},
		{"fields", "class A{http=i(H);server=e.server;host=this.server+`/api/Users`;all(){return this.http.get(this.host+`/`)}one(t){return this.http.put(`${this.host}/${t}`)}}" +
			"class B{host=this.server+`/api/Cards`;del(t){return this.http.delete(this.host+`/`+t)}}class C{get(){return this.http.get(this.host+`/list/all`)}}",
			[]string{"{server}/api/Users", "GET {server}/api/Users/", "PUT {server}/api/Users/{param}", "{server}/api/Cards", "DELETE {server}/api/Cards/{param}", "GET {host}/list/all"}},
		{"a short start in a field", "class A{server=env.API_URL;host=this.server+'/users';me(){return this.http.get(this.host+'/me')}}", []string{"GET {API_URL}/users/me"}},
		{"typed fields", "const env={apiUrl:'https://api.app.test/v1'};class A{private readonly url: string = `${env.apiUrl}/teams`;constructor(){this.base=env.apiUrl;}\nall(){return http.get(this.url+'/all')}me(){return http.get(this.base+'/me')}}",
			[]string{"https://api.app.test/v1", "https://api.app.test/v1/teams", "GET https://api.app.test/v1/teams/all", "GET https://api.app.test/v1/me"}},
		{"absolute", `var a="https://other.test/hook?id=1&x=2",b="wss://live.app.test/socket"`, []string{"https://other.test/hook ?id&x", "wss://live.app.test/socket"}},
		{"without a scheme", `var a="//cdn.app.test/x.js",b="//comment"`, []string{"https://cdn.app.test/x.js"}},
		{"client routes", `[{path:"/admin/users/:userId(\\d+)",component:A},{path:"/blog/[slug]"}]`, []string{"/admin/users/{userId}", "/blog/{slug}"}},
		{"relative", `fetch("api/v1/ping");var a="text/html",b="./local"`, []string{"GET {page}/api/v1/ping"}},
		{"escapes", `fetch("\/api\/v1\/\u0075sers")`, []string{"GET /api/v1/users"}},
		{"regex and division", `var r=/["'\/]+/g,z=a/b/c;fetch("/api/after")`, []string{"GET /api/after"}},
		{"comments", "// it's\n/* \"/api/no\" */ fetch('/api/yes')", []string{"GET /api/yes"}},
		{"text of JSX", "return <p>Don't</p>\nfetch('/api/jsx')", []string{"GET /api/jsx"}},
		{"noise", `var a="/",b="/>",c="/MM/YYYY",d="/* x */",e="/g",f="/\\s+/",g="a/b",h="/ x y",i=x+"/edit",j="/0/1"`, nil},
		{"method wins", `fetch("/api/a");var x="/api/a"`, []string{"GET /api/a"}},
		{"graphql", "const Q=gql`\n  mutation DeleteUser($id: ID!, $reason: String) { deleteUser(id:$id) { ok } }`", []string{"MUTATION DeleteUser ?id&reason"}},
		{"compiled graphql", `{kind:"OperationDefinition",operation:"query",name:{kind:"Name",value:"Viewer"},x:1}`, []string{"QUERY Viewer"}},
		{"beacon", `navigator.sendBeacon("/collect",d)`, []string{"POST /collect"}},
		{"text templates", `a("/users/${id}/keys");b("/orgs/{{org}}/teams")`, []string{"/users/{id}/keys", "/orgs/{org}/teams"}},
		{"map get is not a request", `m.get("users");m.get("a/b c")`, nil},
	} {
		got := lines(read(t, "https://app.test/js/app.js", "application/javascript", c.code))
		if !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

func TestScriptURLs(t *testing.T) {
	r := read(t, "https://app.test/js/app.js", "", "\n\nfetch('/a1/list?x=1&y=2');\nfetch(`/b1/${id}`);axios.post('/c1/new')")
	if len(r.Routes) != 3 {
		t.Fatalf("routes: %+v", r.Routes)
	}
	for i, want := range []struct {
		url  string
		line int
	}{{"https://app.test/a1/list?x=1&y=2", 3}, {"", 4}, {"https://app.test/c1/new", 4}} {
		if got := r.Routes[i]; got.URL != want.url || got.Line != want.line || got.Host != "app.test" {
			t.Errorf("route %d: %+v, want %+v", i, got, want)
		}
	}
}

func TestSourceMap(t *testing.T) {
	for text, want := range map[string]string{
		"a()\n//# sourceMappingURL=app.js.map\n":          "https://app.test/js/app.js.map",
		"a()\n//@ sourceMappingURL=/maps/app.map?v=1":     "https://app.test/maps/app.map?v=1",
		"a{}\n/*# sourceMappingURL=../m/style.map */":     "https://app.test/m/style.map",
		"a()\n//# sourceMappingURL=data:application/json": "",
		"var x = '//# sourceMappingURL='+y;a()":           "",
	} {
		r := read(t, "https://app.test/js/app.js", "text/javascript", text)
		if got := strings.Join(r.Maps, " "); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	body, err := json.Marshal(map[string]any{"version": 3, "mappings": "AAAA",
		"sources":        []string{"webpack:///./src/api/users.ts?1a2b", "webpack:///./node_modules/x/index.js", "webpack:///webpack/bootstrap", "../../src/deep.js"},
		"sourcesContent": []any{"\nexport const ban = (id: string) =>\n  http.post(`/internal/users/${id}/ban`, { reason });", `fetch("/lib/one")`, `fetch("/lib/two")`, nil}})
	if err != nil {
		t.Fatal(err)
	}
	r := read(t, "https://app.test/js/app.js.map", "application/json", string(body))
	if len(r.Files) != 1 || len(r.Routes) != 1 {
		t.Fatalf("%+v", r)
	}
	if got := r.Routes[0]; got.Target != "https://app.test/internal/users/{id}/ban" || got.Method != "POST" || got.File != "src/api/users.ts" || got.Line != 3 ||
		got.Source != FromSourceMap || !slices.Equal(got.Params, []string{"reason"}) {
		t.Errorf("route: %+v", got)
	}
}

func TestHTML(t *testing.T) {
	r := read(t, "https://app.test/account/", "text/html; charset=utf-8", `<!doctype html><title> My
 account &amp; more </title>
<form action="/account/save" method=post><input name=email><input name="csrf[token]"><select name=role></select></form>
<form><input name=q></form><form action="mailto:a@b.test"><input name=z></form>
<button hx-delete="/account/keys/7" data-endpoint="/api/widgets">x</button><b hx-post="keys/new" hx-get="{{ url }}"><i data-hx-put="https://api.app.test/v1/plan"></i></b>
<script type="application/json">{"u":"/not/code"}</script>
<script>
  fetch("/api/inline")
  fetch("rows.php?page=1")
</script><script src="https://cdn.test/app.js"></script>`)
	if r.Title != "My account & more" {
		t.Errorf("title %q", r.Title)
	}
	want := []string{"POST /account/save ?csrf[token]&email&role", "GET /account/ ?q", "DELETE /account/keys/7", "/api/widgets", "POST /account/keys/new", "PUT https://api.app.test/v1/plan", "GET /api/inline", "GET /account/rows.php ?page"}
	if got := lines(r); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if line := r.Routes[len(r.Routes)-2].Line; line != 8 {
		t.Errorf("inline script: line %d, want 8", line)
	}
	if !slices.Equal(r.Scripts, []string{"https://cdn.test/app.js"}) {
		t.Errorf("scripts %q", r.Scripts)
	}

	// A script on another server talks to the server of the page.
	u, _ := urlx.Parse("https://cdn.test/app.js")
	page, _ := urlx.Parse("https://app.test/account/")
	r = Read(Page{URL: u, Document: page, Body: "fetch('/api/x'); // http://www.w3.org/\nlet ns = 'http://www.w3.org/2000/svg';\n//# sourceMappingURL=app.js.map"})
	if len(r.Routes) != 1 || r.Routes[0].Target != "https://app.test/api/x" || !slices.Equal(r.Maps, []string{"https://cdn.test/app.js.map"}) {
		t.Errorf("script from another server: %+v", r)
	}
}

func TestDescriptions(t *testing.T) {
	v3 := `{"openapi":"3.0.1","servers":[{"url":"https://api.app.test/{ver}","variables":{"ver":{"default":"v2"}}}],
	"paths":{"/users/{id}":{"parameters":[{"name":"id","in":"path"}],"get":{"parameters":[{"name":"expand","in":"query"}]},
	"put":{"requestBody":{"$ref":"#/components/requestBodies/User"}}}},
	"components":{"requestBodies":{"User":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/User"}}}}},
	"schemas":{"User":{"allOf":[{"properties":{"email":{}}},{"$ref":"#/components/schemas/Role"}]},"Role":{"properties":{"is_admin":{}}}}}}`
	want := []string{"GET https://api.app.test/v2/users/{id} ?expand", "PUT https://api.app.test/v2/users/{id} ?email&is_admin"}
	if got := lines(read(t, "https://app.test/openapi.json", "application/json", v3)); !slices.Equal(got, want) {
		t.Errorf("OpenAPI 3: %q, want %q", got, want)
	}
	v2 := "swagger: '2.0'\nbasePath: /api\npaths:\n  /login:\n    post:\n      parameters:\n        - {name: user, in: formData}\n        - {name: body, in: body, schema: {$ref: '#/definitions/L'}}\n      responses: {200: {description: ok}}\ndefinitions:\n  L: {properties: {otp: {type: string}}}\n"
	if got := lines(read(t, "https://app.test/swagger.yaml", "text/plain", v2)); !slices.Equal(got, []string{"POST /api/login ?otp&user"}) {
		t.Errorf("Swagger 2: %q", got)
	}
	if got := lines(read(t, "https://app.test/data.json", "application/json", `{"paths":["/a"],"x":"openapi"}`)); got != nil {
		t.Errorf("ordinary JSON: %q", got)
	}
}

// Pages can be made to slow a reader down. Reading takes a fraction of a
// second each; work that grew with the square of the size would take minutes.
func TestHostileInput(t *testing.T) {
	for name, unit := range map[string]string{
		"templates": "`${", "braces": "{a:", "strings": `"/a/b"+`, "slashes": "/", "escapes": `"\u{`, "calls": `f("/a/b",{`, "brackets": "x[(", "queries": "`query a(", "tags": `<form action="/a/b">`,
		"nested templates": "`a${`b${`c${", "quotes": `'"`, "sums": `+a.b("/x/y")`, "comments": "/*",
	} {
		body := strings.Repeat(unit, (1<<20)/len(unit))
		start := time.Now()
		read(t, "https://app.test/a.js", "text/javascript", body)
		read(t, "https://app.test/a", "text/html", "<script>"+body)
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
}

func FuzzRead(f *testing.F) {
	for _, s := range []string{"fetch(`/a/${b}`,{method:'POST'})", `<form action=/a><input name=b>`, `{"version":3,"sources":["a"],"sourcesContent":["fetch('/x/y')"]}`, `{"openapi":"3","paths":{"/a":{"get":{}}}}`, "\"\\u{1F600}\"+`${`"} {
		f.Add(s, "text/javascript")
	}
	f.Fuzz(func(t *testing.T, body, kind string) {
		u, err := urlx.Parse("https://app.test/a/b.js")
		if err != nil {
			t.Fatal(err)
		}
		a, b := Read(Page{URL: u, Type: kind, Body: body}), Read(Page{URL: u, Type: kind, Body: body})
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Error("two readings differ")
		}
		for _, r := range a.Routes {
			if r.Host != "" {
				if _, err := urlx.Parse(r.Target); err != nil {
					t.Errorf("target %q: %v", r.Target, err)
				}
			}
		}
	})
}

func BenchmarkScript(b *testing.B) {
	unit := `function a(e){var t=e.id,n={x:1,y:"text"};return n.post("/api/v1/items/"+t,{name:e.name}).then(function(r){return r.data?r.data:null})}` + "\n"
	body := strings.Repeat(unit, (1<<20)/len(unit))
	u, err := urlx.Parse("https://app.test/a.js")
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		Read(Page{URL: u, Type: "text/javascript", Body: body})
	}
}

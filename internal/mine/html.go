package mine

import (
	"strings"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/8GROPHY/orca/internal/model"
)

const (
	maxTitle   = 120
	maxScripts = 500
)

// html reads the forms, inline scripts and script-driven links of a page and
// returns its title.
func (c *collector) html(body string) (title string) {
	z := html.NewTokenizer(strings.NewReader(body))
	z.SetMaxBuf(4 << 20)
	line := 1
	var form *model.Route
	var action string
	endForm := func() {
		if form != nil {
			c.address(*form, "", action)
			form = nil
		}
	}
	var inside atom.Atom // title or script
	for {
		kind := z.Next()
		at := line
		line += strings.Count(string(z.Raw()), "\n")
		switch kind {
		case html.ErrorToken:
			endForm()
			return title
		case html.TextToken:
			switch inside {
			case atom.Title:
				if title == "" {
					title = cleanTitle(string(z.Text()))
				}
			case atom.Script:
				before := len(c.order)
				c.script(string(z.Raw()), FromScript, "")
				for _, k := range c.order[before:] {
					c.routes[k].Line += at - 1
				}
			}
		case html.EndTagToken:
			inside = 0
			if name, _ := z.TagName(); atom.Lookup(name) == atom.Form {
				endForm()
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			attr := map[string]string{}
			for _, a := range t.Attr {
				if _, dup := attr[a.Key]; !dup {
					attr[a.Key] = strings.TrimSpace(a.Val)
				}
			}
			inside = 0
			switch t.DataAtom {
			case atom.Title:
				inside = t.DataAtom
			case atom.Script:
				if src, ok := resolve(c.page, attr["src"]); ok && len(c.scripts) < maxScripts {
					c.scripts = append(c.scripts, src)
				}
				if kind := strings.ToLower(attr["type"]); kind == "" || kind == "module" || strings.Contains(kind, "javascript") {
					inside = t.DataAtom
				}
			case atom.Form:
				endForm()
				method := httpMethod(attr["method"])
				if method == "" {
					method = "GET"
				}
				if a := attr["action"]; !strings.Contains(a, ":") || absolute.MatchString(a) {
					form, action = &model.Route{Method: method, Source: FromForm, Line: at}, a
					if action == "" {
						action = c.page.Path
					}
				}
			case atom.Input, atom.Select, atom.Textarea, atom.Button:
				if n := attr["name"]; form != nil && paramName.MatchString(n) {
					form.Params = append(form.Params, n)
				}
			}
			for key, m := range map[string]string{"hx-get": "GET", "hx-post": "POST", "hx-put": "PUT", "hx-patch": "PATCH", "hx-delete": "DELETE"} {
				v, ok := attr[key]
				if !ok {
					v, ok = attr["data-"+key]
				}
				if ok && (absolute.MatchString(v) || plausible(v) || plausible("/"+v)) {
					c.address(model.Route{Method: m, Source: FromForm, Line: at}, "", v)
				}
			}
			for _, a := range t.Attr {
				if v := strings.TrimSpace(a.Val); strings.HasPrefix(a.Key, "data-") && !strings.HasPrefix(a.Key, "data-hx-") && strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") && plausible(v) {
					c.address(model.Route{Source: FromScript, Line: at}, "", v)
				}
			}
		}
	}
}

func cleanTitle(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))), " ")
	if r := []rune(s); len(r) > maxTitle {
		s = string(r[:maxTitle]) + "…"
	}
	return s
}

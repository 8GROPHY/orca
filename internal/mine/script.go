package mine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/model"
)

// script finds the addresses in a script. file is the name of the original
// source, for scripts from a source map.
func (c *collector) script(src, source, file string) {
	s := &scriptReader{lexer: lex(src), c: c, source: source, file: file, line: 1, fields: map[string]base{}}
	s.constants()
	for i := 0; i < len(s.toks); i++ {
		switch {
		case s.isString(i):
			i = max(i, s.expression(i))
		case s.isIdent(i) && s.text(i) == "class" && !s.is(i-1, '.'):
			clear(s.fields)
		case s.is(i, '='):
			s.assignment(i)
		}
	}
	s.compiledGraphQL()
}

type scriptReader struct {
	*lexer
	c            *collector
	source, file string

	consts  map[string]string // names that always stand for the same address
	fields  map[string]base   // of the current class, by their latest value
	line    int               // of the byte at counted
	counted int
}

// base is the start of an address: something with a name whose value the code
// does not show, and what follows it.
type base struct{ name, value string }

// lookup returns what is known about a name.
func (s *scriptReader) lookup(name string) (b base, ok bool) {
	if field, isField := strings.CutPrefix(name, this); isField {
		if b, ok := s.fields[field]; ok {
			return b, true
		}
		name = field
	}
	v, ok := s.consts[name]
	return base{value: v}, ok && v != Ambiguous
}

// assignment follows the fields of a class, as in
//
//	class Users { url = this.server + "/api/users"; all() { return get(this.url + "/all") } }
//
// at is the position of an equals sign.
func (s *scriptReader) assignment(at int) {
	field := s.field(at)
	if field == "" {
		return
	}
	delete(s.fields, field)
	if s.isString(at + 1) {
		return // expression reads it
	}
	next, name, ok := s.operand(at + 1)
	if !ok || !s.is(next, ';') && !s.is(next, '}') && !s.is(next, ')') && !s.is(next, ',') {
		return
	}
	if b, ok := s.lookup(name); ok {
		s.fields[field] = b
	} else if n := placeholderName(name); n != "param" && baseName.MatchString(n) {
		s.fields[field] = base{name: n}
	}
}

// field returns the name of the field that the equals sign at sets.
func (s *scriptReader) field(at int) string {
	i := at - 1
	if s.is(i-1, ':') && s.isIdent(i-2) {
		i -= 2 // TypeScript: name: string = …
	}
	if !s.is(at, '=') || s.is(at-1, '=') || s.is(at+1, '=') || !s.isIdent(i) || len(s.text(i)) < 3 {
		return ""
	}
	switch before := s.text(i - 1); before {
	case ".":
		if s.text(i-2) == "this" {
			return s.text(i)
		}
	case "{", ";", "}", "private", "public", "protected", "readonly", "static":
		return s.text(i)
	}
	return ""
}

func (s *scriptReader) lineAt(token int) int {
	at := int(s.toks[token].start)
	if at < s.counted {
		return s.line - strings.Count(s.src[at:s.counted], "\n")
	}
	s.line += strings.Count(s.src[s.counted:at], "\n")
	s.counted = at
	return s.line
}

var (
	absolute = regexp.MustCompile(`^(https?|wss?)://[A-Za-z0-9\[]`)
	noScheme = regexp.MustCompile(`^//[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}([:/?]|$)`)
)

// Ambiguous is the value of a name that stands for more than one thing.
const Ambiguous = "\x00"

// baseName is what people call the start of addresses.
var baseName = regexp.MustCompile(`(?i)(url|uri|host|server|base|api|endpoint|origin|prefix|domain|gateway|backend)`)

// constants learns names such as API_URL whose value is an address. A name
// with two values is not a constant; minified code reuses short names.
func (s *scriptReader) constants() {
	s.consts = map[string]string{}
	for i := 2; i < len(s.toks); i++ {
		if s.toks[i].kind != text || !s.is(i-1, '=') && !s.is(i-1, ':') || !s.isIdent(i-2) && !s.isString(i-2) || s.is(i+1, '+') {
			continue
		}
		name := s.text(i - 2)
		if len(name) < 3 {
			continue
		}
		v := s.value(i)
		known := baseName.MatchString(name)
		if known && (v == "." || v == "./" || v == "/") {
			v = "" // the site itself
		} else if (v != "" || !known) && !absolute.MatchString(v) && !(strings.HasPrefix(v, "/") && len(v) > 1 && plausible(v)) {
			continue
		}
		if old, ok := s.consts[name]; ok && old != v {
			v = Ambiguous
		}
		s.consts[name] = v
	}
	for name, v := range s.consts {
		if !baseName.MatchString(name) {
			continue
		}
		if s.c.bases == nil {
			s.c.bases = map[string]string{}
		}
		if old, ok := s.c.bases[name]; ok && old != v {
			v = Ambiguous
		}
		s.c.bases[name] = v
	}
}

// operand reads one part of a sum such as a.b(c).d and returns the position
// after it, and its name.
func (s *scriptReader) operand(i int) (next int, name string, ok bool) {
	start := i
	for i < len(s.toks) {
		switch {
		case s.isIdent(i), s.toks[i].kind == number:
			i++
		case s.is(i, '('), s.is(i, '['):
			if i = s.close(i); i < 0 {
				return start, "", false
			}
			i++
		default:
			return start, "", false
		}
		switch {
		case s.is(i, '.'):
			i++
		case s.is(i, '('), s.is(i, '['):
		default:
			return i, nameOf(s.src[s.toks[start].start:s.toks[i-1].end]), true
		}
	}
	return start, "", false
}

// maxGroup is how many tokens a group in brackets may have. It keeps the work
// on nested code small.
const maxGroup = 400

// close returns the position of the bracket that closes the one at i.
func (s *scriptReader) close(i int) int {
	depth := 0
	for j := i; j < len(s.toks) && j < i+maxGroup; j++ {
		switch s.toks[j].kind {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return j
			}
		}
	}
	return -1
}

// maxAddress is how long an address in code can be.
const maxAddress = 2048

// expression reads a string and everything that is added to it, and records it
// when it is an address. It returns the position of its last token.
func (s *scriptReader) expression(i int) int {
	first, end := i, i+1
	start := first // of the whole sum
	value := s.value(i)
	if s.toks[i].kind == text || s.toks[i].kind == template {
		if s.graphQL(i, value) {
			return i
		}
	}
	prefix, unknown := "", false
	if s.is(i-1, '+') {
		unknown = true
		if j := i - 2; s.isIdent(j) {
			if prefix = s.text(j); s.is(j-1, '.') && s.text(j-2) == "this" {
				prefix = this + prefix
			}
			for start = j; s.is(start-1, '.') && s.isIdent(start-2); start -= 2 {
			}
		} else if s.is(j, ')') || s.is(j, ']') {
			prefix = ""
		} else {
			unknown = false // a sign, or a string that was not an address
		}
	}
	for s.is(end, '+') {
		j := end + 1
		if len(value) > maxAddress {
			value = value[:maxAddress+1] // too long already; only find the end
		}
		if s.isString(j) {
			value += s.value(j)
			end = j + 1
			continue
		}
		next, name, ok := s.operand(j)
		if !ok {
			break
		}
		if b, ok := s.lookup(name); ok && b.name == "" && b.value != "" {
			value += b.value
		} else {
			value += mark + name + mark
		}
		end = next
	}
	if value == "" || len(value) < 2 && !unknown || len(value) > maxAddress {
		return end - 1
	}
	ctx := s.context(start, end)
	if rest, ok := strings.CutPrefix(value, mark); ok && !unknown { // `${API_URL}/users`
		prefix, value, _ = strings.Cut(rest, mark)
		unknown = true
	}
	base := ""
	if unknown {
		if base, value = s.join(prefix, value); value == "" {
			return end - 1
		}
	}
	switch {
	case absolute.MatchString(value):
		if host := value[strings.Index(value, "//")+2:]; strings.HasPrefix(host, mark) || strings.Contains(host[:hostEnd(host)], mark) {
			return end - 1
		}
	case strings.HasPrefix(value, "//"):
		if !noScheme.MatchString(value) {
			return end - 1
		}
	case strings.HasPrefix(value, "/"):
		if !plausible(value) {
			return end - 1
		}
		if base != "" && !ctx.call && !strings.Contains(value[1:], "/") {
			s.set(start-1, base, value) // too little to report by itself
			return end - 1
		}
	default:
		if !ctx.call || !relative.MatchString(strings.ReplaceAll(value, mark, "")) {
			return end - 1
		}
		if !s.c.inline { // many pages can run this script
			value, base = "/"+strings.TrimPrefix(value, "./"), "page"
		}
	}
	value = colonGroup.ReplaceAllString(value, "$1")
	if strings.ContainsAny(value, " \"'<>\\^|\t\n") || strings.Contains(value, "*") {
		return end - 1
	}
	if base != "page" {
		s.set(start-1, base, value)
	}
	s.c.address(model.Route{Method: ctx.method, Params: ctx.params, Source: s.source, File: s.file, Line: s.lineAt(first)}, base, value)
	return end - 1
}

// set remembers the address that a field of a class gets.
func (s *scriptReader) set(at int, name, value string) {
	if field := s.field(at); field != "" && !strings.Contains(value, "?") {
		s.fields[field] = base{name, value}
	}
}

// join puts what is known about prefix in front of an address. It returns an
// empty value if the result is no address.
func (s *scriptReader) join(prefix, value string) (name, joined string) {
	b, ok := s.lookup(prefix)
	switch {
	case ok && strings.HasSuffix(b.value, "/") && value != "" && identByte(value[0]):
		return b.name, b.value + value // API = "/api/" and API + "users"
	case !strings.HasPrefix(value, "/") || len(value) < 2 && b.value == "":
		return "", "" // the end of some other word
	case ok:
		return b.name, strings.TrimSuffix(b.value, "/") + value
	}
	if name = placeholderName(prefix); name == "param" {
		name = "base"
	}
	return name, value
}

func hostEnd(s string) int {
	if i := strings.IndexAny(s, "/?"); i >= 0 {
		return i
	}
	return len(s)
}

var (
	relative = regexp.MustCompile(`^(\./)?[A-Za-z0-9_-]+(/[A-Za-z0-9_.{}:-]*)+(\?[^ ]*)?$|^[A-Za-z0-9_-]+\.(php|aspx?|jsp|do|action|json|cgi)(\?[^ ]*)?$`)
	// pathLike has the characters of paths in code. Marks stand for variable
	// parts.
	pathLike = regexp.MustCompile(`^/[A-Za-z0-9_@~.:\x00\[{-][A-Za-z0-9_@~./:%{}\[\]()?=&,+$!;\\\x00-]*$`)
	// colonGroup is the pattern of a variable part, as in /users/:id(\d+).
	colonGroup = regexp.MustCompile(`(/:[A-Za-z_][A-Za-z0-9_]*)\([^/]*\)`)
	letters    = regexp.MustCompile(`[A-Za-z]{2}`)
	dateLike   = regexp.MustCompile(`^/(MM|DD|YYYY|YY|dd|yyyy|mm|M|D)(/|$)`)
)

// plausible tells paths from other text that starts with a slash.
func plausible(v string) bool {
	path, _, _ := strings.Cut(v, "?")
	return pathLike.MatchString(v) && letters.MatchString(path) && !dateLike.MatchString(path)
}

// call describes how a script uses an address.
type call struct {
	method string
	params []string
	call   bool // it is an argument of a function that sends requests
}

var methods = map[string]string{"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "del": "DELETE", "head": "HEAD", "options": "OPTIONS",
	"getjson": "GET", "postform": "POST", "sendbeacon": "POST", "postjson": "POST"}

var senders = map[string]bool{"fetch": true, "axios": true, "ajax": true, "request": true, "$http": true, "websocket": true, "eventsource": true,
	"apifetch": true, "authfetch": true, "fetchjson": true, "ky": true, "got": true, "superagent": true, "useswr": true, "usefetch": true, "$fetch": true, "ofetch": true}

func httpMethod(s string) string {
	up := strings.ToUpper(s)
	switch up {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return up
	}
	return ""
}

// context looks at the code around the address in tokens first up to end.
func (s *scriptReader) context(first, end int) call {
	var out call
	switch {
	case s.is(first-1, '(') && s.isIdent(first-2):
		name := strings.ToLower(s.text(first - 2))
		if m := methods[name]; m != "" && (s.is(first-3, '.') || name == "sendbeacon") {
			out.method, out.call = m, true
		} else if senders[name] {
			out.call = true
		}
		if !out.call {
			break
		}
		if s.is(end, ',') {
			s.argument(end+1, &out)
			if s.is(end+1, '{') && (out.method == "POST" || out.method == "PUT" || out.method == "PATCH") && !senders[name] {
				out.params = append(out.params, s.keys(end+1)...) // axios.post(url, {…})
			}
		}
		if senders[name] && out.method == "" && name != "websocket" && name != "eventsource" && name != "request" {
			out.method = "GET" // what these do unless told otherwise
			if s.is(end, ',') && !s.is(end+1, '{') {
				out.method = "" // the options are elsewhere
			}
		}
	case s.is(first-1, ',') && s.isString(first-2) && s.is(first-3, '('):
		// xhr.open("POST", url) and request("POST", url)
		if m := httpMethod(s.text(first - 2)); m != "" {
			out.method, out.call = m, true
			if s.is(end, ',') {
				s.argument(end+1, &out)
			}
		}
	case s.is(first-1, ':') && (s.isIdent(first-2) || s.isString(first-2)):
		switch strings.ToLower(s.text(first - 2)) {
		case "url", "uri", "endpoint", "path":
			if open := s.open(first - 2); open >= 0 {
				had := out.call
				s.options(open, &out)
				out.call = had || out.method != ""
			}
		}
	}
	return out
}

// open returns the position of the brace around i, or -1.
func (s *scriptReader) open(i int) int {
	depth := 0
	for j := i; j >= 0 && j > i-maxGroup; j-- {
		switch s.toks[j].kind {
		case ')', ']', '}':
			depth++
		case '(', '[':
			if depth--; depth < 0 {
				return -1
			}
		case '{':
			if depth--; depth < 0 {
				return j
			}
		}
	}
	return -1
}

// argument reads the options of a call, if they are written there.
func (s *scriptReader) argument(i int, out *call) {
	if s.is(i, '{') {
		s.options(i, out)
	}
}

// options reads an object such as {method: "POST", body: JSON.stringify({…})}.
func (s *scriptReader) options(open int, out *call) {
	s.each(open, func(key string, value int) {
		switch strings.ToLower(key) {
		case "method", "type", "httpmethod":
			if s.isString(value) {
				if m := httpMethod(s.text(value)); m != "" {
					out.method = m
				}
			}
		case "body", "data", "json", "params", "query", "form", "payload", "variables":
			for j := value; j < value+6 && j < len(s.toks); j++ { // JSON.stringify({…})
				if s.is(j, '{') {
					out.params = append(out.params, s.keys(j)...)
					return
				}
				if s.is(j, ',') || s.is(j, '}') || s.is(j, ')') {
					return
				}
			}
		}
	})
}

// each calls fn for every key of the object that starts at open, with the
// position of its value, or 0 when the name is also the value.
func (s *scriptReader) each(open int, fn func(key string, value int)) {
	depth := 0
	for j := open; j < len(s.toks) && j < open+maxGroup; j++ {
		switch k := s.toks[j].kind; k {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return
			}
		case ident, text:
			if depth != 1 || !s.is(j-1, '{') && !s.is(j-1, ',') {
				continue
			}
			switch {
			case s.is(j+1, ':'):
				fn(s.text(j), j+2)
			case k == ident && (s.is(j+1, ',') || s.is(j+1, '}')):
				fn(s.text(j), 0)
			}
		}
	}
}

func (s *scriptReader) keys(open int) []string {
	var out []string
	s.each(open, func(key string, _ int) {
		if len(key) > 1 && paramName.MatchString(key) && !slices.Contains(out, key) {
			out = append(out, key)
		}
	})
	return out
}

var (
	operation = regexp.MustCompile(`(?m)^\s*(query|mutation|subscription)\s+([A-Za-z_]\w*)\s*(\([^)]*\))?[^{]{0,200}\{`)
	variable  = regexp.MustCompile(`\$([A-Za-z_]\w*)\s*:`)
	// compiled is how build tools store operations.
	compiled = regexp.MustCompile(`operation:"(query|mutation|subscription)",name:\{kind:"Name",value:"([A-Za-z_]\w*)"\}`)
)

// graphQL records the operations in a string and reports whether there are any.
func (s *scriptReader) graphQL(i int, value string) bool {
	if len(value) < 12 || !strings.Contains(value, "{") {
		return false
	}
	all := operation.FindAllStringSubmatch(value, 100)
	for _, m := range all {
		var params []string
		for _, v := range variable.FindAllStringSubmatch(m[3], maxParams) {
			params = append(params, v[1])
		}
		s.operation(m[1], m[2], params, s.lineAt(i))
	}
	return len(all) > 0
}

func (s *scriptReader) operation(kind, name string, params []string, line int) {
	s.c.add(model.Route{Method: strings.ToUpper(kind), Target: name, Params: params, Source: FromGraphQL, File: s.file, Line: line})
}

func (s *scriptReader) compiledGraphQL() {
	if !strings.Contains(s.src, `operation:"`) {
		return
	}
	line, at := 1, 0
	for _, m := range compiled.FindAllStringSubmatchIndex(s.src, maxRoutes) {
		line += strings.Count(s.src[at:m[0]], "\n")
		at = m[0]
		s.operation(s.src[m[2]:m[3]], s.src[m[4]:m[5]], nil, line)
	}
}

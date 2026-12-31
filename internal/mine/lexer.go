package mine

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// kind is the kind of a token. Punctuation keeps its own character.
type kind byte

const (
	ident    kind = 'a'
	number   kind = '0'
	text     kind = 's' // a string or template without its quotes
	regex    kind = 'r'
	template kind = 't' // a string with ${…} parts
)

// token is a piece of a script, given by its position so that large scripts
// stay cheap.
type token struct {
	kind       kind
	start, end int32
}

// lexer splits a script into tokens. It only has to be right where addresses
// are: after something that it cannot read, it goes on with the next line.
type lexer struct {
	src  string
	toks []token
	// parts are the ${…} parts of templates. They can hold code of their own and
	// are read last, so that a template stays next to what follows it.
	parts []part
}

type part struct{ start, end, depth int }

// maxNesting bounds templates inside templates.
const maxNesting = 8

func lex(src string) *lexer {
	l := &lexer{src: src, toks: make([]token, 0, len(src)/6)}
	l.scan(0, len(src), 0)
	for len(l.parts) > 0 {
		p := l.parts[0]
		l.parts = l.parts[1:]
		l.add(';', p.start, p.start)
		l.scan(p.start, p.end, p.depth)
	}
	return l
}

func (l *lexer) text(i int) string {
	if i < 0 || i >= len(l.toks) {
		return ""
	}
	return l.src[l.toks[i].start:l.toks[i].end]
}

// is reports whether token i is the given punctuation.
func (l *lexer) is(i int, c byte) bool { return i >= 0 && i < len(l.toks) && l.toks[i].kind == kind(c) }

func (l *lexer) isIdent(i int) bool { return i >= 0 && i < len(l.toks) && l.toks[i].kind == ident }

func (l *lexer) isString(i int) bool {
	return i >= 0 && i < len(l.toks) && (l.toks[i].kind == text || l.toks[i].kind == template)
}

func (l *lexer) add(k kind, start, end int) {
	l.toks = append(l.toks, token{k, int32(start), int32(end)})
}

// isName reports whether s is one name.
func isName(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r > 127 || !identByte(byte(r)) }) < 0
}

func identByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= utf8.RuneSelf
}

func (l *lexer) scan(i, end, depth int) {
	s := l.src
	for i < end {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < end && s[i+1] == '/':
			n := strings.IndexByte(s[i:end], '\n')
			if n < 0 {
				return
			}
			i += n + 1
		case c == '/' && i+1 < end && s[i+1] == '*':
			n := strings.Index(s[i+2:end], "*/")
			if n < 0 {
				return
			}
			i += n + 4
		case c == '/' && l.regexAllowed():
			if n := regexEnd(s[i:end]); n > 0 {
				l.add(regex, i, i+n)
				i += n
			} else {
				l.add('/', i, i+1)
				i++
			}
		case c == '"' || c == '\'':
			n := stringEnd(s[i:end])
			if n < 0 { // not a string after all, such as the apostrophe in a text of JSX
				i++
				continue
			}
			l.add(text, i+1, i+n)
			i += n + 1
		case c == '`':
			i = l.scanTemplate(i, end, depth)
		case c >= '0' && c <= '9':
			j := i + 1
			for j < end && (identByte(s[j]) || s[j] == '.') {
				j++
			}
			l.add(number, i, j)
			i = j
		case identByte(c):
			j := i + 1
			for j < end && identByte(s[j]) {
				j++
			}
			l.add(ident, i, j)
			i = j
		default:
			l.add(kind(c), i, i+1)
			i++
		}
	}
}

// scanTemplate adds a template and returns the position after it.
func (l *lexer) scanTemplate(start, end, depth int) int {
	s := l.src
	var parts []part
	k := text
	for i := start + 1; i < end; i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '`':
			l.add(k, start+1, i)
			if depth < maxNesting {
				l.parts = append(l.parts, parts...)
			}
			return i + 1
		case s[i] == '$' && i+1 < end && s[i+1] == '{':
			k = template
			n := expressionEnd(s[i+2:end], depth)
			if n < 0 {
				return start + 1
			}
			parts = append(parts, part{i + 2, i + 2 + n, depth + 1})
			i += 2 + n
		}
	}
	return start + 1 // not closed: go on after the quote
}

// expressionEnd returns the position of the } that ends a ${…} part.
func expressionEnd(s string, depth int) int {
	open := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			open++
		case '}':
			if open == 0 {
				return i
			}
			open--
		case '"', '\'':
			if n := stringEnd(s[i:]); n > 0 {
				i += n
			}
		case '`':
			if depth >= maxNesting {
				return -1
			}
			n := templateEnd(s[i:], depth+1)
			if n < 0 {
				return -1
			}
			i += n
		}
	}
	return -1
}

// templateEnd returns the position of the quote that closes a template.
func templateEnd(s string, depth int) int {
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '`':
			return i
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '{':
			n := expressionEnd(s[i+2:], depth)
			if n < 0 {
				return -1
			}
			i += 2 + n
		}
	}
	return -1
}

// stringEnd returns the position of the closing quote, or -1 if the line ends
// first.
func stringEnd(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case s[0]:
			return i
		case '\\':
			i++
		case '\n':
			return -1
		}
	}
	return -1
}

func regexEnd(s string) int {
	class := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\n':
			return -1
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if class {
				continue
			}
			for i++; i < len(s) && identByte(s[i]); i++ { // flags
			}
			return i
		}
	}
	return -1
}

// regexAllowed reports whether a slash here starts a regular expression and is
// not a division.
func (l *lexer) regexAllowed() bool {
	n := len(l.toks)
	if n == 0 {
		return true
	}
	switch t := l.toks[n-1]; t.kind {
	case number, text, template, regex, ')', ']':
		return false
	case ident:
		switch l.src[t.start:t.end] {
		case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do":
			return true
		}
		return false
	}
	return true
}

// mark surrounds the name of a value that only exists while the script runs.
const mark = "\x00"

// value decodes a string token. Every ${…} part becomes its name between
// marks.
func (l *lexer) value(i int) string {
	s := l.text(i)
	if l.toks[i].kind == text && strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	for j := 0; j < len(s); j++ {
		switch {
		case s[j] == '$' && l.toks[i].kind == template && j+1 < len(s) && s[j+1] == '{':
			n := expressionEnd(s[j+2:], 0)
			if n < 0 {
				return b.String()
			}
			b.WriteString(mark + nameOf(s[j+2:j+2+n]) + mark)
			j += 2 + n
		case s[j] == '\\' && j+1 < len(s):
			j++
			j += unescape(&b, s[j:])
		default:
			b.WriteByte(s[j])
		}
	}
	return b.String()
}

// unescape writes the character that an escape stands for and returns how many
// bytes after the first it takes.
func unescape(b *strings.Builder, s string) int {
	hex := func(from, to int) (rune, bool) {
		if to > len(s) {
			return 0, false
		}
		n, err := strconv.ParseUint(s[from:to], 16, 32)
		return rune(n), err == nil
	}
	switch s[0] {
	case 'n', 'r', 't', 'b', 'f', 'v', '0':
		b.WriteByte(' ')
		return 0
	case 'x':
		if r, ok := hex(1, 3); ok {
			b.WriteRune(r)
			return 2
		}
	case 'u':
		if strings.HasPrefix(s, "u{") {
			if end := strings.IndexByte(s, '}'); end > 0 {
				if r, ok := hex(2, end); ok {
					b.WriteRune(r)
					return end
				}
			}
		} else if r, ok := hex(1, 5); ok {
			b.WriteRune(r)
			return 4
		}
	}
	b.WriteByte(s[0])
	return 0
}

// wrappers are functions that only convert their argument.
var wrappers = map[string]bool{"encodeURIComponent": true, "encodeURI": true, "String": true, "escape": true, "Number": true, "parseInt": true, "toString": true, "concat": true, "trim": true}

// this marks the name of a field of the object that the code belongs to.
const this = "this."

// nameOf returns the best name for the value of an expression: the last name in
// it that is not a function which converts it.
func nameOf(expr string) string {
	if len(expr) > 300 {
		return ""
	}
	if field, ok := strings.CutPrefix(expr, this); ok && isName(field) {
		return expr
	}
	name, start := "", -1
	for i := 0; i <= len(expr); i++ {
		if i < len(expr) && identByte(expr[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if w := expr[start:i]; !wrappers[w] && (w[0] < '0' || w[0] > '9') {
				name = w
			}
			start = -1
		}
		if i < len(expr) && strings.IndexByte("?|&,=<>+", expr[i]) >= 0 && name != "" {
			break // a condition or a default
		}
		if i < len(expr) && (expr[i] == '"' || expr[i] == '\'' || expr[i] == '`') {
			break
		}
	}
	return name
}

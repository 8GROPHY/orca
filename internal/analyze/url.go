package analyze

import (
	"regexp"
	"slices"
	"strings"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

// GroupSet is a set of indexes into Groups.
type GroupSet uint16

// Has reports whether the set contains the group with index i.
func (s GroupSet) Has(i int) bool { return s&(1<<i) != 0 }

// IDs returns the group IDs in the order of Groups.
func (s GroupSet) IDs() []string {
	var out []string
	for i, g := range Groups {
		if s.Has(i) {
			out = append(out, g.ID)
		}
	}
	return out
}

// Static reports whether the endpoint is a static file.
func (s GroupSet) Static() bool { return s.Has(groupStatic) }

// GroupByID returns the set that holds one group.
func GroupByID(id string) (GroupSet, bool) {
	for i, g := range Groups {
		if g.ID == id {
			return 1 << i, true
		}
	}
	return 0, false
}

// Script reports whether the endpoint is a script.
func (s GroupSet) Script() bool { return s.Has(groupScript) }

// Hit is a rule that matched a URL.
type Hit struct {
	Rule *Rule
	// Target is what to look at: the URL, or the folder or host for rules that
	// report those. It can hold secrets; see Display.
	Target string
	// Key identifies the lead. URLs that differ only in numbers share one.
	Key      string
	Evidence string // the parameter names, for rules about parameters
}

// Path sorts an endpoint into groups and applies the rules about paths and
// hosts. The registered domain itself is ignored: on payments.example every
// URL would otherwise be about payments.
func Path(u urlx.URL, registeredDomain string) (GroupSet, []Hit) {
	text, offset := subject(u, registeredDomain)
	text = lower(text)
	ext := u.Extension()
	script, static := u.IsJavaScript(), staticExtensions[ext]

	possible := pathIndex.possible(text)
	var set GroupSet
	var hits []Hit
	for i, r := range pathRules {
		if !possible.has(i) || r.area && (script || static) {
			continue // the scripts and images of an admin page are not the page
		}
		loc := r.re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		if sensitiveRules[r.ID] {
			set |= 1 << groupSensitive
		}
		h := Hit{Rule: r, Target: u.Origin() + u.Path}
		if r.area {
			h.Target = u.Origin() + area(u.Path, loc[1]-offset)
		}
		h.Key = template(h.Target)
		hits = append(hits, h)
	}
	switch {
	case script:
		return set | 1<<groupScript, hits
	case static:
		return set | 1<<groupStatic, hits
	}
	for i, g := range Groups {
		if g.re != nil && possible.has(len(pathRules)+i) && g.re.MatchString(text) {
			set |= 1 << i
		}
	}
	for _, h := range hits {
		switch h.Rule.ID {
		case "debug", "operations-tool":
			set |= 1 << groupManagement
		case "api-docs":
			set |= 1 << groupAPI
		}
	}
	if set == 0 {
		set = 1 << groupOther
	}
	return set, hits
}

// subject is the URL up to its query, without the registered domain, and the
// position at which the path starts in it.
func subject(u urlx.URL, registeredDomain string) (string, int) {
	sub := strings.TrimSuffix(u.Host, registeredDomain)
	if !strings.Contains(u.Host, ".") {
		sub = u.Host + "."
	}
	if sub == "" {
		sub = "."
	}
	head := u.Scheme + "://" + sub
	return head + u.Path, len(head)
}

// area returns the path up to the end of the segment that a match ends in.
// The match may include the character that follows the matched word.
func area(path string, end int) string {
	if end <= 1 {
		return "/" // the host itself matched
	}
	end = min(end, len(path))
	if strings.IndexByte("/?._-", path[end-1]) >= 0 {
		end--
	}
	if i := strings.IndexByte(path[end:], '/'); i >= 0 {
		return path[:end+i]
	}
	return path
}

var idSegment = regexp.MustCompile(`^([0-9]+|[0-9a-fA-F]{16,}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)

// IsID reports whether a path segment is a number or a hexadecimal ID.
func IsID(segment string) bool { return idSegment.MatchString(segment) }

// template replaces path segments that are numbers or hexadecimal IDs.
func template(target string) string {
	head, rest, _ := strings.Cut(target, "://")
	segs := strings.Split(rest, "/")
	for i := 1; i < len(segs); i++ {
		if idSegment.MatchString(segs[i]) {
			segs[i] = "{id}"
		}
	}
	return head + "://" + strings.Join(segs, "/")
}

// Query applies the rules about parameters to a URL.
func Query(r model.URLRecord) []Hit {
	u := r.URL
	full, _ := subject(u, r.RegisteredDomain)
	if u.HasQuery {
		full += "?" + u.Query
	}
	low := lower(full)
	possible := queryIndex.possible(low)
	key := template(u.Origin() + u.Path)
	var hits []Hit
	for i, rule := range queryRules {
		if rule.ID == "secret-in-url" {
			if h, ok := secretInURL(rule, r); ok {
				h.Key = key + " " + h.Evidence
				hits = append(hits, h)
			}
			continue
		}
		if !possible.has(i) || !rule.re.MatchString(low) {
			continue
		}
		names := paramNames(rule, full, low)
		hits = append(hits, Hit{Rule: rule, Target: u.Normalized, Key: key + " " + names, Evidence: names})
	}
	return hits
}

// secretInURL also looks at the URLs as the tools reported them, because
// normalizing drops the user name, password and fragment.
func secretInURL(rule *Rule, r model.URLRecord) (Hit, bool) {
	at := slices.Index(queryRules, rule)
	check := func(raw string) (Hit, bool) {
		low := lower(raw)
		if !queryIndex.possible(low).has(at) {
			return Hit{}, false
		}
		names := paramNames(rule, raw, low)
		return Hit{Rule: rule, Target: raw, Evidence: names}, names != ""
	}
	hit, ok := check(r.URL.Normalized)
	last := r.URL.Normalized
	for _, p := range r.Provenance {
		if ok {
			break
		}
		if p.Original != last { // most tools report the same text
			hit, ok = check(p.Original)
			last = p.Original
		}
	}
	return hit, ok
}

// ContentHit describes a pattern found in the content of a page.
func ContentHit(u urlx.URL, m model.ContentMatch) (Hit, bool) {
	r := Find(m.Rule)
	if r == nil {
		return Hit{}, false // stored by another version of ORCA
	}
	h := Hit{Rule: r, Target: u.Normalized, Key: u.Host + " " + m.Evidence, Evidence: m.Evidence}
	if r.everyPage {
		h.Key = template(u.Origin() + u.Path) // every line of a stack trace matches
	}
	return h, true
}

// ServerError describes a page that answered with status 500.
func ServerError(u urlx.URL) Hit {
	target := u.Origin() + u.Path
	return Hit{Rule: Find("server-error"), Target: target, Key: template(target)}
}

const maxNames = 5

// paramNames lists the parameters that a rule matches.
func paramNames(rule *Rule, text, low string) string {
	var out []string
	for _, loc := range rule.re.FindAllStringIndex(low, maxNames) {
		name := "user name and password"
		if m := text[loc[0]:loc[1]]; !strings.HasPrefix(m, "//") {
			head, _, ok := strings.Cut(m, "=")
			if !ok {
				continue // the number is in the path
			}
			name = head[strings.LastIndexAny(head, "?&#")+1:]
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return strings.Join(out, ", ")
}

// lower maps ASCII letters only, so positions stay the same.
func lower(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			if b == nil {
				b = []byte(s)
			}
			b[i] = c + 'a' - 'A'
		}
	}
	if b == nil {
		return s
	}
	return string(b)
}

// Display returns a URL without passwords, sensitive parameter values,
// personal data in parameters and anything that has the format of a
// credential, wherever it is in the URL.
func Display(raw string) string {
	return Hide(hidePersonal(urlx.Redact(raw)))
}

// hidePersonal replaces the values that the rule about personal data finds.
func hidePersonal(raw string) string {
	if !strings.Contains(raw, "=") {
		return raw
	}
	var out strings.Builder
	at := 0
	for _, loc := range personalParam.re.FindAllStringIndex(lower(raw), -1) {
		if loc[0] < at {
			continue // in a value that is already hidden
		}
		value := loc[0] + strings.IndexByte(raw[loc[0]:], '=') + 1
		end := len(raw)
		if i := strings.IndexAny(raw[value:], "&#"); i >= 0 {
			end = value + i
		}
		out.WriteString(raw[at:value] + urlx.Redacted)
		at = end
	}
	return out.String() + raw[at:]
}

// Hide replaces credentials that have a known format in any text.
func Hide(s string) string {
	for possible, i := credentialIndex.possible(s), 0; possible != 0 && i < len(credentialRules); i++ {
		if possible.has(i) {
			s = credentialRules[i].re.ReplaceAllLiteralString(s, urlx.Redacted)
		}
	}
	return s
}

// hasCredential reports whether text has a credential of a known format.
func hasCredential(s string) bool {
	possible := credentialIndex.possible(s)
	for i, r := range credentialRules {
		if possible.has(i) && r.re.MatchString(s) {
			return true
		}
	}
	return false
}

// credentialRules recognize credentials by their format alone. These rules are
// looked up in init because the checks of other rules use them.
var (
	credentialRules []*Rule
	credentialIndex *textIndex // of their hints
	personalParam   *Rule
	supabaseKey     *Rule
)

func init() {
	for _, id := range []string{"cloud-credential", "code-credential", "payment-credential", "message-credential", "ai-credential", "chat-webhook", "google-key", "jwt", "password-hash"} {
		credentialRules = append(credentialRules, Find(id))
	}
	var hints [][]string
	for _, r := range credentialRules {
		hints = append(hints, r.hints)
	}
	credentialIndex = indexNeeds(hints)
	personalParam, supabaseKey = Find("personal-param"), Find("supabase-service-key")
}

// NotFound reports whether a page is gone according to every status code that
// ORCA saw.
func NotFound(statuses []int) bool {
	for _, s := range statuses {
		if s != 404 && s != 410 {
			return false
		}
	}
	return len(statuses) > 0
}

// PriorityFor lowers a rule's priority when the page does not exist, unless
// the match is worth a look either way.
func (r *Rule) PriorityFor(gone bool) Priority {
	if gone && !r.always && r.Where != InContent {
		return Low
	}
	return r.Priority
}

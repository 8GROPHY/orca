// Package analyze sorts endpoints into groups and applies the patterns of the
// security report to URLs and to the content of responses.
//
// A match is a lead for manual review. It never says that something is
// vulnerable.
package analyze

import (
	"regexp"
	"slices"
	"strings"
)

// Priority says how soon a lead deserves a look. It is not a severity.
type Priority int

// Priorities, lowest first.
const (
	None Priority = iota
	Low
	Medium
	High
)

func (p Priority) String() string { return [...]string{"none", "low", "medium", "high"}[p] }

// MarshalText implements encoding.TextMarshaler.
func (p Priority) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// Where names the text that a pattern is applied to.
type Where string

// Texts that patterns are applied to.
const (
	InPath    Where = "path"    // the URL up to its query
	InQuery   Where = "query"   // the URL's parameters
	InContent Where = "content" // the body of a response
	InStatus  Where = "status"  // no pattern: the status code of a response
)

// Rule is one pattern of the report. Patterns use only syntax that Go and
// "grep -E" read the same way, so a researcher can repeat every match.
type Rule struct {
	ID       string
	Title    string
	Priority Priority
	Where    Where
	Pattern  string // empty for InStatus
	Why      string // why the match is worth a look
	Check    string // what to do about it
	Kind     string // the kind of internal detail that a match is, if any

	// area reports a matching folder or host once, however many endpoints it
	// has.
	area bool
	// always keeps the priority when the server says that the page is gone.
	always bool
	// caseSensitive applies to content; URLs are always matched in any case.
	caseSensitive bool
	// everyPage reports a match in content once per page. Other matches, such as
	// a key in the header of every page, are reported once per host.
	everyPage bool
	// secret hides most of the matched text.
	secret bool
	// hints are texts of which a match contains at least one. The pattern is
	// only applied around them, because patterns are slow and content is large.
	hints []string
	// before and after are how far a match can reach from a hint; 0 means the
	// default.
	before, after int
	// ownDomain replaces the hints with the registered domain of the page.
	ownDomain bool
	// value is the capture group that holds the interesting part.
	value int
	// verify drops matches that are clearly not real.
	verify func(found) bool

	re *regexp.Regexp
}

// found is a match in content with its surroundings.
type found struct {
	value         string
	before, after []byte // the content on both sides of the value
	host          string // of the page
}

// Grep returns a command that finds the same matches in a file.
func (r *Rule) Grep() string {
	flags, pattern, file := "-Ei", r.Pattern, "urls.txt"
	switch r.Where {
	case InPath:
		pattern = "^[^?]*(" + pattern + ")"
	case InContent:
		flags, file = "-REno", "saved-pages/"
		if !r.caseSensitive {
			flags = "-REnoi"
		}
	case InStatus:
		return ""
	}
	return "grep " + flags + " -e '" + strings.ReplaceAll(pattern, "'", `'\''`) + "' " + file
}

const (
	checkSecret = "Find out who issued it and whether it is still valid. Read the program's rules before you use a credential, even to test it."
	checkParam  = "Change the value and compare the answers."
	checkInside = "Keep it for later. On its own it is rarely worth a report. ORCA only records it and never contacts it."

	// Words in the names of hosts and folders that are not meant for visitors.
	testWords     = `(dev|develop|development|stage|staging|stg|test|testing|qa|uat|preprod|sandbox|internal|intranet|legacy)`
	internalWords = `(_?internal|intranet|private|staff|employees?|backstage|restricted)`
)

// Rules are all patterns, by priority and then in the order of the report.
var Rules = compile([]Rule{
	// URLs.
	{ID: "secret-in-url", Title: "Credential in a URL", Priority: High, Where: InQuery, always: true,
		Pattern: `[?&#]([a-z0-9_.-]*(access|auth|id|refresh|reset|session)_?token|token|jwt|api_?key|[a-z0-9_-]*secret|password|passwd|pwd|session_?id|phpsessid|jsessionid|x-amz-(signature|security-token))=[^&#{$<]|//[^/?#@]*:[^/?#@]*@`,
		Why:     "URLs end up in browser histories, logs and web archives, so a credential in one is easily disclosed.",
		Check:   checkSecret},
	{ID: "secret-file", Title: "File that usually holds credentials", Priority: High, Where: InPath,
		Pattern: `/(\.env[a-z0-9._-]*|\.htpasswd|\.npmrc|\.pypirc|\.netrc|\.pgpass|\.git-credentials|\.aws/credentials|\.docker/config\.json|id_(rsa|dsa|ecdsa|ed25519)|wp-config\.php[a-z0-9._~-]+|[^/?]+\.(pem|key|p12|pfx|jks|keystore|ppk|kdbx))([?]|$)`,
		Why:     "Files with these names normally hold passwords, API keys or private keys.",
		Check:   "Open it and see whether the server returns the file or an ordinary page."},
	{ID: "repository", Title: "Version control folder", Priority: High, Where: InPath, area: true,
		Pattern: `/\.(git|svn|hg|bzr)([/?]|$)`,
		Why:     "A readable repository folder can disclose the source code and its history.",
		Check:   "See whether files such as HEAD or config are readable."},
	{ID: "backup", Title: "Backup or database dump", Priority: High, Where: InPath,
		Pattern: `[^/?](\.(bak|backup|old|orig|save|swp|sql|sqlite3?|mdb|dump)(\.(gz|bz2|xz|zip))?|~)([?]|$)|/[a-z0-9._-]*(backup|dump|database)[a-z0-9._-]*\.(zip|tar|tgz|gz|bz2|xz|rar|7z)([?]|$)`,
		Why:     "Copies and dumps are often left behind by accident and served as plain text.",
		Check:   "See whether it can be downloaded without a login, and look at the first lines only."},
	{ID: "debug", Title: "Debug or monitoring page", Priority: High, Where: InPath, area: true,
		Pattern: `/(actuator|heapdump|threaddump|phpinfo(\.php)?|server-(status|info)|_profiler|__debug__|elmah\.axd|trace\.axd|debug/pprof|jolokia|h2-console|metrics)([/?]|$)`,
		Why:     "These pages show settings, internal addresses or memory contents and are meant for operators.",
		Check:   "Open it without a login and note what it discloses."},
	{ID: "config-file", Title: "Configuration file", Priority: Medium, Where: InPath,
		Pattern: `/(web\.config|\.htaccess|\.ds_store|docker-compose[a-z0-9._-]*\.ya?ml|dockerfile|\.gitlab-ci\.yml|[a-z0-9_-]*(config|settings|secrets?|credentials|database|parameters)(\.[a-z0-9_-]+)?\.(ya?ml|json|ini|properties|toml|inc|cfg|conf|txt))([?]|$)`,
		Why:     "Some of these are public on purpose. Others hold internal addresses or credentials.",
		Check:   "Read it and look for keys, hostnames and environment names."},
	{ID: "log-file", Title: "Log file", Priority: Medium, Where: InPath,
		Pattern: `/([^/?]+\.log(\.[0-9]+)?|(error|access|debug)_?log)([?]|$)`,
		Why:     "Logs can hold session tokens, personal data and error details.",
		Check:   "See whether it can be read without a login."},
	{ID: "source-map", Title: "Source map", Priority: Medium, Where: InPath,
		Pattern: `\.(js|mjs|css)\.map([?]|$)`,
		Why:     "A source map contains the original source code of the page's scripts.",
		Check:   "Read the original sources for more endpoints, comments and keys."},
	{ID: "admin", Title: "Administration interface", Priority: Medium, Where: InPath, area: true,
		Pattern: `[/._-]((wp-?|web|sys|super|site)?admin(istrator|istration|panel|area)?|(php|pg|php-?my)-?admin|adminer|cpanel|back-?office|super-?user)([/?._-]|$)`,
		Why:     "Administrative functions should only answer to administrators.",
		Check:   "See what answers without a login and, if the program allows test accounts, with an ordinary one."},
	{ID: "operations-tool", Title: "Operations tool", Priority: Medium, Where: InPath, area: true,
		Pattern: `[/.](jenkins|grafana|kibana|sonarqube|portainer|rabbitmq|airflow|argocd|nagios|zabbix|solr)([/?.:-]|$)`,
		Why:     "Build and monitoring tools are normally internal, and old versions have known issues.",
		Check:   "Note the version and whether it asks for a login."},
	{ID: "api-docs", Title: "API documentation or console", Priority: Medium, Where: InPath, area: true,
		Pattern: `/(swagger[a-z0-9._-]*|openapi[a-z0-9._-]*|api-docs?|redoc|graphiql|[^/?]+\.(wsdl|wadl|asmx))([/?]|$)`,
		Why:     "It lists operations that a crawler cannot find, including ones the site itself never uses.",
		Check:   "Compare the documented operations with the endpoints in this report."},
	{ID: "graphql", Title: "GraphQL endpoint", Priority: Medium, Where: InPath, area: true,
		Pattern: `/(graphql|gql)([/?.-]|$)`,
		Why:     "One endpoint gives access to many operations, each of which needs its own permission check.",
		Check:   "See whether it describes its own schema and which operations answer without a login."},
	{ID: "upload", Title: "File upload or import", Priority: Medium, Where: InPath, area: true,
		Pattern: `[/._-]((file|image|avatar|document)?upload(er|file|image)?|import|file-?manager)([/?._-]|$)`,
		Why:     "Uploads need checks on the type, size, name and owner of a file.",
		Check:   "Find the form that uses it, and see which file types and sizes it accepts."},
	{ID: "redirect-param", Title: "Redirect target in a parameter", Priority: Medium, Where: InQuery,
		Pattern: `[?&]((redirect|return|success|cancel|callback|continue|logout|target)_?(ur[il]|to)|redirect|return|next|goto|dest|destination|continue|callback)=`,
		Why:     "If the server does not restrict the target, a link to this site can lead anywhere.",
		Check:   "Use another address that you control as the value and see where the answer points."},
	{ID: "resource-param", Title: "File or address in a parameter", Priority: Medium, Where: InQuery,
		Pattern: `[?&]((file|image|img|download|feed|remote)_?(ur[il]|name|path)|ur[il]|file|path|folder|dir|document|template|include|load|fetch|proxy|src)=|[?&][a-z0-9_.-]+=https?(:|%3a)(/|%2f)`,
		Why:     "The server may read a file or contact an address that the visitor chooses.",
		Check:   "See whether the value decides what the server opens. Stay inside the program's rules."},
	{ID: "command-param", Title: "Command or query in a parameter", Priority: Medium, Where: InQuery,
		Pattern: `[?&](cmd|command|exec|execute|eval|sql|expression)=`,
		Why:     "The name suggests that the value is run or evaluated.",
		Check:   "Find out what the value does before you change it."},
	{ID: "internal-area", Title: "Internal area", Priority: Medium, Where: InPath, area: true, Kind: "internal-paths",
		Pattern: `/` + internalWords + `([/?._-]|$)`,
		Why:     "The name says that these pages are not meant for everyone.",
		Check:   "See what answers without a login."},
	{ID: "server-error", Title: "Server error during the crawl", Priority: Medium, Where: InStatus,
		Why:   "The server answered an ordinary request with status 500, so it did not expect the input.",
		Check: "Repeat the request and read the error page for technical details."},
	{ID: "switch-param", Title: "Debug or role switch in a parameter", Priority: Low, Where: InQuery,
		Pattern: `[?&](debug|test|trace|verbose|admin|is_?admin|role|preview)=`,
		Why:     "Such switches sometimes change what the server shows or allows.",
		Check:   checkParam},
	{ID: "object-id", Title: "Object number", Priority: Low, Where: InQuery,
		Pattern: `[?&]([a-z0-9]+_?)?id=[0-9]+(&|$)|^[^?]*/(users?|accounts?|customers?|orders?|invoices?|members?|profiles?|tickets?|messages?|documents?)/[0-9]+([/?]|$)`,
		Why:     "Numbered objects need a check that the visitor may see that object.",
		Check:   "With two test accounts, see whether one can open the other's object."},
	{ID: "test-host", Title: "Test or internal host", Priority: Low, Where: InPath, area: true, always: true, Kind: "test-hosts",
		Pattern: `^[a-z]+://([a-z0-9-]+[.-])*` + testWords + `[0-9]*[.-]`,
		Why:     "Hosts like this often have weaker protection, older versions or test accounts.",
		Check:   "Compare it with the production host. Make sure that the program covers it."},

	// Content.
	{ID: "private-key", Title: "Private key in a response", Priority: High, Where: InContent, caseSensitive: true,
		Pattern: `-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----`, hints: []string{"PRIVATE KEY"}, verify: keyFollows,
		Why:   "Whoever has the key can use the identity it belongs to.",
		Check: checkSecret},
	{ID: "service-token", Title: "Service credential in a response", Priority: High, Where: InContent, caseSensitive: true, secret: true, value: 1,
		Pattern: `\b((AKIA|ASIA)[A-Z2-7]{16}|gh[oprsu]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{82}|glpat-[0-9A-Za-z_-]{20}|xox[abeoprs]-[0-9A-Za-z-]{10,}|(sk|rk)_live_[0-9A-Za-z]{10,}|SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}|npm_[0-9A-Za-z]{36}|shpat_[0-9a-fA-F]{32}|sk-(proj|ant)-[0-9A-Za-z_-]{40,})`,
		hints:   []string{"AKIA", "ASIA", "gh", "glpat-", "xox", "k_live_", "SG.", "npm_", "shpat_", "sk-"}, verify: notExample,
		Why:   "It has the format of an AWS, GitHub, GitLab, Slack, Stripe, SendGrid, npm, Shopify, OpenAI or Anthropic credential.",
		Check: checkSecret},
	{ID: "chat-webhook", Title: "Webhook address in a response", Priority: High, Where: InContent, caseSensitive: true, secret: true,
		Pattern: `https://hooks\.slack\.com/(services|workflows|triggers)/[0-9A-Za-z+/]{40,}|https://(ptb\.|canary\.)?discord(app)?\.com/api/webhooks/[0-9]+/[0-9A-Za-z_-]{60,}`,
		hints:   []string{"hooks.slack.com", "/api/webhooks/"},
		Why:     "Anyone who knows the address can post messages to the channel.",
		Check:   "Report it without posting to the channel."},
	{ID: "connection-string", Title: "Address with a password in a response", Priority: High, Where: InContent, secret: true,
		Pattern: `\b(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|rediss?|amqps?|ftps?|sftp|smtps?|ldaps?|https?)://[^][:space:]:/?#@"'<>]*:[^][:space:]/?#@"'<>]+@[a-z0-9.-]+`,
		hints:   []string{"@"}, verify: realPassword,
		Why:   "It holds the user name and password of a server.",
		Check: checkSecret},
	{ID: "env-secret", Title: "Environment settings in a response", Priority: High, Where: InContent, secret: true, value: 3,
		Pattern: `(^|[^a-z0-9_])(db_password|database_password|mysql_root_password|app_key|secret_key|secret_key_base|aws_secret_access_key|mail_password|redis_password|jwt_secret)=["']?([^][:space:]"'<>&;]{8,})`,
		hints:   []string{"_password=", "app_key=", "secret_key=", "secret_key_base=", "_access_key=", "jwt_secret="}, verify: notPlaceholder,
		Why:   "It looks like a line of an .env file, which belongs on the server only.",
		Check: checkSecret},
	{ID: "assigned-secret", Title: "Possible secret in code", Priority: Medium, Where: InContent, secret: true, value: 2,
		Pattern: `(api_?key|api-key|client_?secret|secret_?key|access_?key|access_?token|auth_?token|private_?key|passwd|password|secret)["']?[[:blank:]]*[:=][[:blank:]]*["']([0-9a-z_./+=-]{12,})["']`,
		hints:   []string{"api_key", "apikey", "api-key", "secret", "secret_key", "secretkey", "access_key", "accesskey", "access_token", "accesstoken", "auth_token", "authtoken", "private_key", "privatekey", "passw"},
		before:  1, verify: looksRandom,
		Why:   "A long random value is assigned to a name such as password or apiKey.",
		Check: "Read the code around it. Many such values are public by design. " + checkSecret},
	{ID: "google-key", Title: "Google API key in a response", Priority: Medium, Where: InContent, caseSensitive: true, secret: true,
		Pattern: `\bAIza[0-9A-Za-z_-]{35}`, hints: []string{"AIza"},
		Why:   "Keys for maps and Firebase are public by design. They are a problem only when they are not restricted.",
		Check: "Find out which service it is for. Read the program's rules before you test its restrictions."},
	{ID: "jwt", Title: "Signed token (JWT) in a response", Priority: Medium, Where: InContent, caseSensitive: true, secret: true,
		Pattern: `\beyJ[0-9A-Za-z_-]{14,}\.eyJ[0-9A-Za-z_-]{14,}\.[0-9A-Za-z_-]{10,}`, hints: []string{"eyJ"}, before: 1, after: 8 << 10,
		Why:   "It may be a session of a user or service. Its first two parts can be decoded without a key.",
		Check: "Decode it and look at the user, the permissions and the expiry date."},
	{ID: "error-details", Title: "Technical error message", Priority: Medium, Where: InContent, caseSensitive: true, everyPage: true,
		Pattern: `Traceback \(most recent call last\)|SQLSTATE\[[0-9A-Z]+\]|ORA-[0-9]{5}:|You have an error in your SQL syntax|PG::[A-Za-z]+Error|<b>(Fatal error|Warning|Parse error)</b>:|Whitelabel Error Page|Microsoft OLE DB Provider|Werkzeug Debugger|DJANGO_SETTINGS_MODULE|at [A-Za-z0-9_.$]+\([A-Za-z0-9_]+\.java:[0-9]+\)`,
		hints:   []string{"Traceback", "SQLSTATE", "ORA-", "SQL syntax", "PG::", "</b>:", "Whitelabel", "OLE DB", "Werkzeug", "DJANGO_", ".java:"},
		Why:     "The message discloses software, file paths or database details.",
		Check:   "Read the whole message, and find out which input causes it."},
	{ID: "directory-listing", Title: "Directory listing", Priority: Medium, Where: InContent, everyPage: true,
		Pattern: `<title>(index of /|directory listing for /)`, hints: []string{"<title>index of /", "<title>directory listing for /"},
		Why:   "The server lists the files of a folder, including ones that no page links to.",
		Check: "Look through the list for backups, logs and configuration files."},
	{ID: "internal-path", Title: "Internal path in a response", Priority: Medium, Where: InContent, value: 1, Kind: "internal-paths",
		Pattern: "[\"'`]((https?://[^/\"'`[:space:]]+)?/([a-z0-9_.{}$:~-]+/)*" + internalWords + "([/_.-][^\"'`[:space:]<>?#]*)?)[\"'`?#]",
		hints:   []string{"/internal", "/_internal", "/intranet", "/private", "/staff", "/employee", "/backstage", "/restricted"}, verify: ownPath,
		Why:   "A page or script names a path that is not meant for everyone. The crawlers may not have opened it.",
		Check: "See whether the path is in scope and what it answers without a login."},
	{ID: "internal-host", Title: "Internal host in a response", Priority: Low, Where: InContent, value: 2, Kind: "internal-hosts",
		Pattern: `(^|[^0-9a-z_.$-])(([a-z][a-z0-9+-]*://)?([a-z0-9-]+\.)+(internal|intranet|corp|lan|localdomain|local|private|home\.arpa)\b(:[0-9]{2,5}\b)?(/[0-9a-z_./~%-]*)?|https?://localhost:[0-9]{2,5}(/[0-9a-z_./~%-]*)?)`,
		hints:   []string{".internal", ".intranet", ".corp", ".lan", ".local", ".private", ".home.arpa", "//localhost:"}, verify: internalHost,
		Why:   "The name only works inside the network. It shows which systems exist there.",
		Check: checkInside},
	{ID: "internal-ip", Title: "Private address in a response", Priority: Low, Where: InContent, value: 2, Kind: "private-addresses",
		Pattern: `(^|[^0-9a-z_.-])(([a-z][a-z0-9+-]*://)?((10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}|169\.254\.169\.254)\b(:[0-9]{2,5}\b)?(/[0-9a-z_./~%-]*)?)`,
		hints:   []string{"10.", "192.168.", "172.", "169.254."}, verify: privateAddress,
		Why:   "It shows how the internal network is built.",
		Check: checkInside},
	{ID: "named-test-host", Title: "Test or internal host in a response", Priority: Low, Where: InContent, value: 2, Kind: "test-hosts",
		Pattern:   `(^|[^0-9a-z_.%-])(([a-z0-9-]+\.)*([a-z0-9]+-)*` + testWords + `[0-9]*(-[a-z0-9]+)*\.([a-z0-9-]+\.)*[a-z][a-z0-9-]+)\b`,
		ownDomain: true, verify: otherHost,
		Why:   "Hosts like this often have weaker protection, older versions or test accounts.",
		Check: "Make sure that the program covers it, and add it to the next scan."},
	{ID: "server-path", Title: "File path of the server in a response", Priority: Low, Where: InContent, caseSensitive: true, value: 2, Kind: "server-paths",
		Pattern: `(^|["'=(:>,[:space:]]|file://)((/var/(www|lib|log|opt|task)|/srv|/opt|/etc|/usr/(local|share|src)|/home/[a-z_][a-z0-9_-]*|/Users/[A-Za-z][A-Za-z0-9._-]*)/[A-Za-z0-9_./@+-]*[A-Za-z0-9_]|[C-Z]:\\{1,2}[A-Za-z0-9_.-]+\\{1,2}[^"'<>|:*?,;)[:space:]]+)`,
		hints:   []string{"/var/", "/srv/", "/opt/", "/etc/", "/usr/", "/home/", "/Users/", ":\\"}, verify: realPath,
		Why:   "It shows how the server or a developer's computer is set up, and sometimes a user name.",
		Check: "Keep it for later. It helps when you find a way to read files."},
	{ID: "cloud-resource", Title: "Cloud account or resource in a response", Priority: Low, Where: InContent, Kind: "cloud-resources",
		Pattern: `\barn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:[a-z0-9_./:+=,@-]+|\b[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com`,
		hints:   []string{"arn:aws", ".iam.gserviceaccount.com"}, verify: realAccount,
		Why:   "It names the cloud account, the region and the services in use.",
		Check: checkInside},
	{ID: "cloud-storage", Title: "Cloud storage address in a response", Priority: Low, Where: InContent, Kind: "cloud-resources",
		Pattern: `[a-z0-9.-]+\.s3[a-z0-9.-]*\.amazonaws\.com|\bs3[a-z0-9.-]*\.amazonaws\.com/[a-z0-9._-]+|storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9]+\.blob\.core\.windows\.net|[a-z0-9-]+\.firebaseio\.com`,
		hints:   []string{"amazonaws.com", "storage.googleapis.com", "blob.core.windows.net", "firebaseio.com"},
		Why:     "Storage that anyone can list or write to is a common mistake.",
		Check:   "Make sure that the program covers the storage before you look at it."},
})

func compile(rules []Rule) []*Rule {
	out := make([]*Rule, len(rules))
	for i := range rules {
		r := &rules[i]
		if r.Pattern != "" {
			flags := "" // URLs are lowercased first, which is faster than (?i)
			if r.Where == InContent {
				flags = "(?m)"
				if !r.caseSensitive {
					flags = "(?mi)"
				}
			}
			r.re = regexp.MustCompile(flags + r.Pattern)
		}
		out[i] = r
	}
	slices.SortStableFunc(out, func(a, b *Rule) int { return int(b.Priority - a.Priority) })
	return out
}

// Find returns the rule with an ID, or nil.
func Find(id string) *Rule {
	for _, r := range Rules {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func rulesFor(where Where) []*Rule {
	var out []*Rule
	for _, r := range Rules {
		if r.Where == where {
			out = append(out, r)
		}
	}
	return out
}

var pathRules, queryRules, contentRules = rulesFor(InPath), rulesFor(InQuery), rulesFor(InContent)

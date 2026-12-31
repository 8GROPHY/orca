package analyze

import "regexp"

// Group is a kind of endpoint. An endpoint can belong to several groups.
type Group struct {
	ID      string
	Title   string
	Detail  string
	Pattern string // like Rule.Pattern, applied to the path; empty for derived groups

	re    *regexp.Regexp
	needs []string // see textIndex
}

// Grep returns a command that finds the group in a list of URLs.
func (g *Group) Grep() string {
	if g.Pattern == "" {
		return ""
	}
	return (&Rule{Where: InPath, Pattern: g.Pattern}).Grep()
}

// Indexes of the derived groups in Groups.
const (
	groupManagement = 2
	groupAPI        = 3
	groupSensitive  = 7
	groupScript     = 8
	groupStatic     = 9
	groupOther      = 10
)

// Groups are all groups in the order of the report.
var Groups = compileGroups([]Group{
	{ID: "authentication", Title: "Authentication", Detail: "Login, registration, password reset, single sign-on and sessions",
		Pattern: `[/._-]([a-z]*login|login[a-z0-9]*|log-(in|out)|[a-z]*logout|sign-?(in|up|out|on)|[a-z]*password[a-z]*|forgot|oauth2?|oidc|saml2?|openid[a-z-]*|auth|authenticate|authentication|authori[sz]e|sso|mfa|2fa|otp|totp|webauthn|register|registration|sessions?|tokens?|verify|callback)([/?._-]|$)`},
	{ID: "admin", Title: "Admin", Detail: "Administration interfaces",
		Pattern: Find("admin").Pattern},
	{ID: "management", Title: "Management", Detail: "Dashboards, settings, roles, consoles and monitoring",
		Pattern: `[/._-](dashboards?|manage|manager|management|settings|preferences|config|configuration|console|control-?panel|panel|portal|monitor|monitoring|roles?|permissions?|audit|tenants?|workspaces?|actuator|metrics|jenkins|grafana|kibana|sonarqube|portainer|rabbitmq|airflow|argocd|nagios|zabbix)([/?._-]|$)`},
	{ID: "api", Title: "API", Detail: "REST, GraphQL, RPC and WebSocket endpoints, and API documentation",
		Pattern: `[/._-]apis?[0-9]*([/?._-]|$)|/(rest|graphql|gql|rpc|jsonrpc|soap|ws|websocket|socket\.io|odata|ajax|wp-json|webhooks?|v[0-9]+(\.[0-9]+)?)([/?.]|$)|/(swagger|openapi|redoc|graphiql)|\.(asmx|svc|wsdl|wadl)([/?]|$)|wss?://`},
	{ID: "accounts", Title: "User accounts", Detail: "Users, profiles, customers and members",
		Pattern: `[/._-](users?|accounts?|profiles?|customers?|members?|employees?|contacts?|avatars?)([/?._-]|$)|/me([/?]|$)`},
	{ID: "payments", Title: "Payments and orders", Detail: "Checkout, billing, invoices, orders and subscriptions",
		Pattern: `[/._-](payments?|pay|checkout|billing|invoices?|cart|basket|orders?|subscriptions?|refunds?|wallets?|transactions?|payouts?|coupons?|vouchers?|paypal|stripe)([/?._-]|$)`},
	{ID: "files", Title: "Files and transfers", Detail: "Uploads, downloads, exports, imports and documents",
		Pattern: `[/._-](uploads?|uploader|downloads?|exports?|imports?|attachments?|files?|documents?|file-?manager)([/?._-]|$)|\.(pdf|docx?|xlsx?|pptx?|csv|zip|gz|tar|tgz|rar|7z)([?]|$)`},
	{ID: "sensitive", Title: "Sensitive files", Detail: "Configuration, credentials, backups, logs, repositories and source maps"},
	{ID: "javascript", Title: "JavaScript", Detail: "Scripts, which often name more endpoints"},
	{ID: "static", Title: "Static files", Detail: "Images, styles, fonts and media"},
	{ID: "other", Title: "Other", Detail: "Everything that no pattern recognizes"},
})

func compileGroups(groups []Group) []*Group {
	out := make([]*Group, len(groups))
	for i := range groups {
		if groups[i].Pattern != "" {
			groups[i].re, groups[i].needs = regexp.MustCompile(groups[i].Pattern), needs(groups[i].Pattern)
		}
		out[i] = &groups[i]
	}
	return out
}

// sensitiveRules put an endpoint into the group of sensitive files.
var sensitiveRules = map[string]bool{"secret-file": true, "repository": true, "backup": true, "config-file": true, "log-file": true, "source-map": true, "personal-file": true, "developer-file": true}

var staticExtensions = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "svg": true, "ico": true, "bmp": true, "avif": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true, "css": true, "mp3": true, "mp4": true, "webm": true, "avi": true, "mov": true,
}

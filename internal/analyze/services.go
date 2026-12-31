package analyze

import (
	"cmp"
	"regexp"
	"strings"
)

// service is a service whose credentials have a format of their own. The
// report names it, so that a researcher knows where to look the key up.
type service struct {
	name    string
	pattern string
	hints   []string

	re *regexp.Regexp
}

// credential completes a rule about the credentials of services.
func credential(r Rule, services ...service) Rule {
	var names, patterns []string
	for i := range services {
		s := &services[i]
		s.re = regexp.MustCompile(`^(` + s.pattern + `)`)
		names, patterns = append(names, s.name), append(patterns, s.pattern)
		r.hints = append(r.hints, s.hints...)
	}
	last := len(names) - 1
	r.Priority, r.Where, r.caseSensitive, r.secret, r.value, r.verify = High, InContent, true, true, 1, notExample
	r.Pattern = `\b(` + strings.Join(patterns, "|") + `)`
	r.Why = "It has the format of a credential for " + strings.Join(names[:last], ", ") + " or " + names[last] + ". The report names the service."
	r.Check = cmp.Or(r.Check, checkSecret)
	r.services = services
	return r
}

var (
	cloudCredential = credential(Rule{ID: "cloud-credential", Title: "Cloud credential in a response"},
		service{name: "AWS", pattern: `(AKIA|ASIA)[A-Z2-7]{16}|ABSK[0-9A-Za-z+/]{109,269}`, hints: []string{"AKIA", "ASIA", "ABSK"}},
		service{name: "Azure", pattern: `(AccountKey=[0-9A-Za-z+/]{86}|SharedAccessKey=[0-9A-Za-z+/]{43})=|[0-9A-Za-z_~.-]{3}[0-9]Q~[0-9A-Za-z_~.-]{31,34}`, hints: []string{"AccountKey=", "SharedAccessKey=", "Q~"}},
		service{name: "Google Cloud", pattern: `GOCSPX-[0-9A-Za-z_-]{28}|ya29\.[0-9A-Za-z_-]{30,}`, hints: []string{"GOCSPX-", "ya29."}},
		service{name: "Alibaba Cloud", pattern: `LTAI[0-9A-Za-z]{20}`, hints: []string{"LTAI"}},
		service{name: "DigitalOcean", pattern: `do[opr]_v1_[0-9a-f]{64}`, hints: []string{"_v1_"}},
		service{name: "Cloudflare", pattern: `cfk_[0-9A-Za-z]{40}[0-9a-f]{8}|v1\.0-[0-9a-f]{24}-[0-9a-f]{146}`, hints: []string{"cfk_", "v1.0-"}},
		service{name: "Heroku", pattern: `HRKU-AA[0-9A-Za-z_-]{58}`, hints: []string{"HRKU-"}},
		service{name: "Databricks", pattern: `dapi[0-9a-f]{32}`, hints: []string{"dapi"}},
		service{name: "Supabase", pattern: `sbp_[0-9a-z]{40}|sb_secret_[0-9A-Za-z_-]{20,}`, hints: []string{"sbp_", "sb_secret_"}},
		service{name: "PlanetScale", pattern: `pscale_(tkn|pw|oauth)_[0-9A-Za-z_.=-]{32,64}`, hints: []string{"pscale_"}},
		service{name: "Netlify", pattern: `nfp_[0-9A-Za-z_]{36}`, hints: []string{"nfp_"}},
		service{name: "Fly.io", pattern: `fo1_[0-9A-Za-z_-]{43}|fm2_[0-9A-Za-z+/]{100,}`, hints: []string{"fo1_", "fm2_"}},
		service{name: "Tailscale", pattern: `tskey-[a-z]+-[0-9A-Za-z_]+-[0-9A-Za-z_]+`, hints: []string{"tskey-"}},
	)
	codeCredential = credential(Rule{ID: "code-credential", Title: "Development tool credential in a response"},
		service{name: "GitHub", pattern: `gh[oprsu]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{82}`, hints: []string{"gho_", "ghp_", "ghr_", "ghs_", "ghu_", "github_pat_"}},
		service{name: "GitLab", pattern: `gl(pat|dt|rt|ptt|cbt|oas|soat|agent)-[0-9A-Za-z_-]{20,}`, hints: []string{"glpat-", "gldt-", "glrt-", "glptt-", "glcbt-", "gloas-", "glsoat-", "glagent-"}},
		service{name: "Atlassian", pattern: `AT(A|C)TT3xFfG[0-9A-Za-z+/=_-]{50,}|ATBB[0-9A-Za-z]{32}`, hints: []string{"TT3xFfG", "ATBB"}},
		service{name: "npm", pattern: `npm_[0-9A-Za-z]{36}`, hints: []string{"npm_"}},
		service{name: "PyPI", pattern: `pypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{50,}`, hints: []string{"pypi-AgE"}},
		service{name: "RubyGems", pattern: `rubygems_[0-9a-f]{48}`, hints: []string{"rubygems_"}},
		service{name: "Docker Hub", pattern: `dckr_[op]at_[0-9A-Za-z_-]{27,}`, hints: []string{"dckr_"}},
		service{name: "Artifactory", pattern: `AKCp[0-9A-Za-z]{69}`, hints: []string{"AKCp"}},
		service{name: "Terraform", pattern: `[0-9A-Za-z]{14}\.atlasv1\.[0-9A-Za-z_=-]{60,}`, hints: []string{".atlasv1."}},
		service{name: "HashiCorp Vault", pattern: `hv[bs]\.[0-9A-Za-z_-]{90,}`, hints: []string{"hvs.", "hvb."}},
		service{name: "Pulumi", pattern: `pul-[0-9a-f]{40}`, hints: []string{"pul-"}},
		service{name: "Doppler", pattern: `dp\.(ct|pt|sa|st)\.([0-9a-z_-]+\.)?[0-9A-Za-z]{40,44}`, hints: []string{"dp.ct.", "dp.pt.", "dp.sa.", "dp.st."}},
		service{name: "1Password", pattern: `ops_eyJ[0-9A-Za-z+/]{250,}`, hints: []string{"ops_eyJ"}},
		service{name: "CircleCI", pattern: `CCIPAT_[0-9A-Za-z]{22}_[0-9a-f]{40}`, hints: []string{"CCIPAT_"}},
		service{name: "SonarQube", pattern: `sq[apu]_[0-9a-f]{40}`, hints: []string{"sqa_", "sqp_", "squ_"}},
		service{name: "Postman", pattern: `PMAK-[0-9a-f]{24}-[0-9a-f]{34}`, hints: []string{"PMAK-"}},
		service{name: "Sentry", pattern: `sntryu_[0-9a-f]{64}|sntrys_eyJ[0-9A-Za-z+/=]{60,}_[0-9A-Za-z+/]{43}`, hints: []string{"sntryu_", "sntrys_"}},
		service{name: "Grafana", pattern: `glsa_[0-9A-Za-z]{32}_[0-9A-Fa-f]{8}|glc_eyJ[0-9A-Za-z+/=]{60,}`, hints: []string{"glsa_", "glc_"}},
		service{name: "Dynatrace", pattern: `dt0c01\.[0-9A-Z]{24}\.[0-9A-Z]{64}`, hints: []string{"dt0c01."}},
		service{name: "Figma", pattern: `fig[dp]_[0-9A-Za-z_=-]{40,}`, hints: []string{"figd_", "figp_"}},
		service{name: "Linear", pattern: `lin_api_[0-9A-Za-z]{40}`, hints: []string{"lin_api_"}},
		service{name: "Notion", pattern: `ntn_[0-9]{11}[0-9A-Za-z]{35}`, hints: []string{"ntn_"}},
	)
	paymentCredential = credential(Rule{ID: "payment-credential", Title: "Payment or shop credential in a response"},
		service{name: "Stripe", pattern: `(sk|rk)_live_[0-9A-Za-z]{10,}|whsec_[0-9A-Za-z]{32,}`, hints: []string{"k_live_", "whsec_"}},
		service{name: "Braintree", pattern: `access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}`, hints: []string{"access_token$production$"}},
		service{name: "Square", pattern: `sq0(atp|csp)-[0-9A-Za-z_-]{22,}`, hints: []string{"sq0atp-", "sq0csp-"}},
		service{name: "Flutterwave", pattern: `FLWSECK-[0-9a-z]{32}-X`, hints: []string{"FLWSECK-"}},
		service{name: "Plaid", pattern: `access-production-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`, hints: []string{"access-production-"}},
		service{name: "Shopify", pattern: `shp(at|ca|pa|ss)_[0-9A-Fa-f]{32}`, hints: []string{"shpat_", "shpca_", "shppa_", "shpss_"}},
		service{name: "EasyPost", pattern: `EZAK[0-9A-Za-z]{54}`, hints: []string{"EZAK"}},
		service{name: "Shippo", pattern: `shippo_live_[0-9A-Fa-f]{40}`, hints: []string{"shippo_live_"}},
	)
	messageCredential = credential(Rule{ID: "message-credential", Title: "Messaging or mail credential in a response"},
		service{name: "Slack", pattern: `xox[abeoprs]-[0-9A-Za-z-]{10,}|xapp-[0-9]-[0-9A-Z]+-[0-9]+-[0-9a-z]+`, hints: []string{"xox", "xapp-"}},
		service{name: "Telegram", pattern: `[0-9]{8,10}:AA[0-9A-Za-z_-]{33}`, hints: []string{":AA"}},
		service{name: "SendGrid", pattern: `SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}`, hints: []string{"SG."}},
		service{name: "Mailgun", pattern: `key-[0-9a-f]{32}`, hints: []string{"key-"}},
		service{name: "Mailchimp", pattern: `[0-9a-f]{32}-us[0-9]{1,2}`, hints: []string{"-us"}},
		service{name: "Brevo", pattern: `xkeysib-[0-9a-f]{64}-[0-9A-Za-z]{16}`, hints: []string{"xkeysib-"}},
		service{name: "HubSpot", pattern: `pat-(eu|na)[0-9]-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`, hints: []string{"pat-na", "pat-eu"}},
		service{name: "Facebook", pattern: `EAA[A-Z][0-9A-Za-z]{100,}`, hints: []string{"EAA"}},
	)
	aiCredential = credential(Rule{ID: "ai-credential", Title: "AI service credential in a response"},
		service{name: "OpenAI", pattern: `sk-(proj|svcacct|admin)-[0-9A-Za-z_-]{40,}|sk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20}`, hints: []string{"sk-proj-", "sk-svcacct-", "sk-admin-", "T3BlbkFJ"}},
		service{name: "Anthropic", pattern: `sk-ant-[a-z]+[0-9]{2}-[0-9A-Za-z_-]{80,}`, hints: []string{"sk-ant-"}},
		service{name: "Hugging Face", pattern: `hf_[A-Za-z]{34}`, hints: []string{"hf_"}},
		service{name: "OpenRouter", pattern: `sk-or-v1-[0-9a-f]{64}`, hints: []string{"sk-or-v1-"}},
		service{name: "Groq", pattern: `gsk_[0-9A-Za-z]{52}`, hints: []string{"gsk_"}},
		service{name: "Replicate", pattern: `r8_[0-9A-Za-z_-]{37}`, hints: []string{"r8_"}},
		service{name: "xAI", pattern: `xai-[0-9A-Za-z_]{80}`, hints: []string{"xai-"}},
		service{name: "Perplexity", pattern: `pplx-[0-9A-Za-z]{48}`, hints: []string{"pplx-"}},
		service{name: "LangSmith", pattern: `lsv2_(pt|sk)_[0-9a-f]{32}_[0-9a-f]{10}`, hints: []string{"lsv2_"}},
	)
)

// serviceEvidence names the service that a credential belongs to and shortens it.
func (r *Rule) serviceEvidence(value string) string {
	name := ""
	for _, s := range r.services {
		if s.re.MatchString(value) {
			name = s.name + " "
			break
		}
	}
	// The name in front of an Azure key would be all that is left of it.
	if key, ok := strings.CutPrefix(value, "AccountKey="); ok {
		value = key
	} else if key, ok := strings.CutPrefix(value, "SharedAccessKey="); ok {
		value = key
	}
	return name + Mask(value)
}

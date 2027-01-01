package source

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

func init() {
	register(
		Source{Name: "wayback", Title: "Wayback Machine", Category: Archives, Site: "https://web.archive.org",
			Finds: "URLs since 1996", Every: 4 * time.Second, Tool: "urlfinder", run: wayback},
		Source{Name: "commoncrawl", Title: "Common Crawl", Category: Archives, Site: "https://index.commoncrawl.org",
			Finds: "URLs of the last five years", Note: "one index per year", Every: 2 * time.Second, Tool: "urlfinder", run: commonCrawl},
		Source{Name: "urlscan", Title: "urlscan.io", Category: Archives, Site: "https://urlscan.io/user/signup",
			Keys: []Key{{Env: "URLSCAN_API_KEY", Optional: true}}, Finds: "URLs, hosts and addresses of public scans",
			Note: "without a key, few requests per minute", Every: time.Second, run: urlscan},
		Source{Name: "cloudflare", Title: "Cloudflare Radar URL Scanner", Category: Archives, Site: "https://dash.cloudflare.com/profile/api-tokens",
			Keys:  []Key{{Env: "CLOUDFLARE_API_TOKEN", What: "API token with the permission URL Scanner"}, {Env: "CLOUDFLARE_ACCOUNT_ID", What: "account ID"}},
			Finds: "URLs and addresses of public scans", Note: "the latest 100 scans", Every: time.Second, run: cloudflare},
		Source{Name: "scanmalware", Title: "ScanMalware", Category: Archives, Site: "https://scanmalware.com",
			Finds: "URLs of public scans, hosts", Every: time.Second, run: scanMalware},
		Source{Name: "bevigil", Title: "BeVigil", Category: Archives, Site: "https://bevigil.com/osint-api",
			Keys: []Key{{Env: "BEVIGIL_API_KEY"}}, Finds: "URLs and hosts inside mobile apps", Every: time.Second, run: bevigil},
	)
}

// errPages ends a source that has more than ORCA reads, to spare the quota.
type errPages int

func (n errPages) Error() string { return fmt.Sprintf("only the first %d pages were read", int(n)) }

// pages calls fn with 0, 1, 2 and so on until there is no more.
func pages(most int, fn func(n int) (more bool, err error)) error {
	for n := range most {
		if more, err := fn(n); err != nil || !more {
			return err
		}
	}
	return errPages(most)
}

// inTurn asks several questions. It stops at the first one that fails, but not
// at one with more answers than ORCA reads.
func inTurn(questions ...func() error) error {
	var capped error
	for _, ask := range questions {
		err := ask()
		var n errPages
		if err != nil && !errors.As(err, &n) {
			return err
		}
		capped = cmp.Or(capped, err)
	}
	return capped
}

// optional drops the refusal of an extra question, such as one that only paid
// plans may ask.
func optional(err error) error {
	var e *Error
	if errors.As(err, &e) && (e.Kind == BadKey || e.Kind == Quota || e.Kind == Refused || e.Kind == NotFound) {
		return nil
	}
	return err
}

func query(pairs ...string) string {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			v.Set(pairs[i], pairs[i+1])
		}
	}
	return v.Encode()
}

func isApex(domain string) bool { return urlx.RegisteredDomain(domain) == domain }

func wayback(ctx context.Context, q *Query) error {
	match := "host"
	if q.Subdomains {
		match = "domain"
	}
	address := "https://web.archive.org/cdx/search/cdx?" + query("url", q.Domain, "matchType", match, "fl", "original", "collapse", "urlkey", "output", "txt")
	return q.lines(ctx, request{url: address}, func(line []byte) error { q.URL(string(line)); return nil })
}

const crawlYears = 5

func commonCrawl(ctx context.Context, q *Query) error {
	var indexes []struct {
		ID  string
		API string `json:"cdx-api"`
	}
	if err := q.get(ctx, "https://index.commoncrawl.org/collinfo.json", nil, &indexes); err != nil {
		return err
	}
	what := q.Domain + "/*"
	if q.Subdomains {
		what = "*." + q.Domain
	}
	// The newest index comes first. One per year shows most of what was there.
	years := map[string]bool{}
	var failed error
	for _, index := range indexes {
		part := strings.Split(index.ID, "-") // CC-MAIN-2026-51
		if len(part) < 3 || years[part[2]] || !strings.HasPrefix(index.API, "https://index.commoncrawl.org/") {
			continue
		}
		if years[part[2]] = true; len(years) > crawlYears {
			break
		}
		err := q.lines(ctx, request{url: index.API + "?" + query("url", what, "output", "json", "fl", "url")}, func(line []byte) error {
			var r struct{ URL, Message string }
			if err := json.Unmarshal(line, &r); err != nil {
				return &Error{Kind: Unreadable, Text: unexpected(line)}
			}
			q.URL(r.URL)
			return nil
		})
		var e *Error
		if errors.As(err, &e) && e.Kind == NotFound { // nothing in this index
			continue
		}
		if err != nil {
			failed = err
			if ctx.Err() != nil || errors.As(err, &e) && e.Kind == RateLimited {
				break
			}
		}
	}
	return failed
}

func urlscan(ctx context.Context, q *Query) error {
	after := ""
	return pages(50, func(int) (bool, error) {
		var r struct {
			Results []struct {
				Task struct{ URL, Domain string }
				Page struct{ URL, Domain, IP string }
				Sort []any
			}
			More bool `json:"has_more"`
		}
		address := "https://urlscan.io/api/v1/search/?" + query("q", "domain:"+q.Domain, "size", "100", "search_after", after)
		if err := q.get(ctx, address, map[string]string{"api-key": q.key(0)}, &r); err != nil {
			return false, err
		}
		for _, x := range r.Results {
			q.URL(x.Task.URL)
			q.URL(x.Page.URL)
			q.Host(x.Task.Domain)
			q.Service(model.Asset{Host: x.Page.Domain, Address: x.Page.IP})
		}
		if !r.More || len(r.Results) == 0 {
			return false, nil
		}
		var parts []string
		for _, s := range r.Results[len(r.Results)-1].Sort {
			if f, ok := s.(float64); ok {
				s = fmt.Sprintf("%.0f", f)
			}
			parts = append(parts, fmt.Sprint(s))
		}
		after = strings.Join(parts, ",")
		return after != "", nil
	})
}

func cloudflare(ctx context.Context, q *Query) error {
	what := "page.domain:" + q.Domain
	if q.Subdomains {
		what += " OR page.domain:*." + q.Domain
	}
	var r struct {
		Results []struct {
			Task struct{ URL string }
			Page struct{ URL, Domain, IP string }
		}
	}
	address := "https://api.cloudflare.com/client/v4/accounts/" + url.PathEscape(q.key(1)) + "/urlscanner/v2/search?" + query("q", what, "size", "100")
	if err := q.get(ctx, address, map[string]string{"Authorization": q.bearer()}, &r); err != nil {
		return err
	}
	for _, x := range r.Results {
		q.URL(x.Task.URL)
		q.URL(x.Page.URL)
		q.Service(model.Asset{Host: x.Page.Domain, Address: x.Page.IP})
	}
	return nil
}

func scanMalware(ctx context.Context, q *Query) error {
	const base = "https://scanmalware.com/api/v1/"
	names := func(address string) func() error {
		return func() error {
			var r struct{ Subdomains []string }
			err := optional(q.get(ctx, address, nil, &r))
			for _, h := range r.Subdomains {
				q.Host(h)
			}
			return err
		}
	}
	scans := func(what string) func() error {
		return func() error {
			return pages(20, func(n int) (bool, error) {
				var r struct {
					Results []struct {
						URL   string
						Final string `json:"final_url"`
					}
				}
				address := base + "search/smql?" + query("q", "domain:"+what, "limit", "100", "page", fmt.Sprint(n+1))
				if err := optional(q.get(ctx, address, nil, &r)); err != nil {
					return false, err
				}
				for _, x := range r.Results {
					q.URL(x.URL)
					q.URL(x.Final)
				}
				return len(r.Results) == 100, nil
			})
		}
	}
	questions := []func() error{scans(q.Domain), names(base + "ct/dns/" + url.PathEscape(q.Domain) + "?subdomain_limit=5000"),
		names(base + "hosts/" + url.PathEscape(q.Domain) + "?subdomains_only=true")}
	if q.Subdomains {
		questions = append(questions, scans("*."+q.Domain))
	}
	return inTurn(questions...)
}

func bevigil(ctx context.Context, q *Query) error {
	base, header := "https://osint.bevigil.com/api/"+url.PathEscape(q.Domain), map[string]string{"X-Access-Token": q.key(0)}
	var r struct{ URLs, Subdomains []string }
	if err := q.get(ctx, base+"/urls/", header, &r); err != nil {
		return err
	}
	for _, u := range r.URLs {
		q.URL(u)
	}
	err := q.get(ctx, base+"/subdomains/", header, &r)
	for _, h := range r.Subdomains {
		q.Host(h)
	}
	return err
}

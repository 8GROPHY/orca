package source

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func init() {
	register(
		Source{Name: "crtsh", Title: "crt.sh", Category: Certs, Site: "https://crt.sh", Finds: "hosts", Note: "often slow or overloaded", Every: 5 * time.Second, run: crtSh},
		Source{Name: "certspotter", Title: "Cert Spotter", Category: Certs, Site: "https://sslmate.com/account/api_credentials",
			Keys: []Key{{Env: "CERTSPOTTER_API_KEY", Optional: true}}, Finds: "hosts", Note: "without a key, few requests per hour", Every: time.Second, run: certSpotter},
		Source{Name: "shodanct", Title: "Shodan CTL", Category: Certs, Site: "https://ctl.shodan.io", Finds: "hosts", Every: time.Second, run: shodanCT},
		Source{Name: "crtname", Title: "crt.name", Category: Certs, Site: "https://crt.name",
			Keys: []Key{{Env: "CRTNAME_API_KEY", Optional: true}}, Finds: "hosts", Every: time.Second, run: crtName},
		Source{Name: "merklemap", Title: "MerkleMap", Category: Certs, Site: "https://www.merklemap.com",
			Keys: []Key{{Env: "MERKLEMAP_API_KEY"}}, Finds: "hosts", Every: time.Second, run: merkleMap},
		Source{Name: "censys", Title: "Censys", Category: Certs, Site: "https://platform.censys.io",
			Keys:  []Key{{Env: "CENSYS_API_TOKEN", What: "personal access token"}, {Env: "CENSYS_ORGANIZATION_ID", What: "organization ID", Optional: true}},
			Finds: "hosts", Note: "uses credits; up to 10 pages of 100 certificates", Every: time.Second, run: censys},
	)
}

func crtSh(ctx context.Context, q *Query) error {
	type cert struct {
		Names string `json:"name_value"`
		Name  string `json:"common_name"`
	}
	return items(ctx, q, request{url: "https://crt.sh/?" + query("q", "%."+q.Domain, "output", "json")}, func(c cert) {
		q.Host(c.Name)
		for h := range strings.SplitSeq(c.Names, "\n") {
			q.Host(h)
		}
	})
}

func certSpotter(ctx context.Context, q *Query) error {
	after := ""
	return pages(200, func(int) (bool, error) {
		var r []struct {
			ID    string
			Names []string `json:"dns_names"`
		}
		address := "https://api.certspotter.com/v1/issuances?" + query("domain", q.Domain, "include_subdomains", "true", "expand", "dns_names", "after", after)
		if err := q.get(ctx, address, map[string]string{"Authorization": q.bearer()}, &r); err != nil {
			return false, err
		}
		for _, c := range r {
			after = c.ID
			for _, h := range c.Names {
				q.Host(h)
			}
		}
		return len(r) > 0 && after != "", nil
	})
}

func shodanCT(ctx context.Context, q *Query) error {
	return items(ctx, q, request{url: "https://ctl.shodan.io/api/v1/domain/" + url.PathEscape(q.Domain) + "/hostnames"}, q.Host)
}

func crtName(ctx context.Context, q *Query) error {
	return q.names(ctx, request{url: "https://crt.name/v1/search?" + query("apex", q.Domain), header: map[string]string{"Authorization": q.bearer()}})
}

// names reads an answer with one hostname per line.
func (q *Query) names(ctx context.Context, r request) error {
	return q.lines(ctx, r, func(line []byte) error { q.Host(string(line)); return nil })
}

func merkleMap(ctx context.Context, q *Query) error {
	read := 0
	return pages(50, func(n int) (bool, error) {
		var r struct {
			Count   int
			Results []struct {
				Host string `json:"hostname"`
				Name string `json:"subject_common_name"`
			}
		}
		address := "https://api.merklemap.com/v1/search?" + query("query", "*."+q.Domain, "page", fmt.Sprint(n))
		if err := q.get(ctx, address, map[string]string{"Authorization": q.bearer()}, &r); err != nil {
			return false, err
		}
		for _, x := range r.Results {
			q.Host(x.Host)
			q.Host(x.Name)
		}
		read += len(r.Results)
		return len(r.Results) > 0 && read < r.Count, nil
	})
}

func censys(ctx context.Context, q *Query) error {
	token := ""
	return pages(10, func(int) (bool, error) {
		var r struct {
			Result struct {
				Hits []struct {
					Cert struct {
						Resource struct{ Names []string }
					} `json:"certificate_v1"`
				}
				Next string `json:"next_page_token"`
			}
		}
		body := map[string]any{"query": "cert.names: " + q.Domain, "fields": []string{"cert.names"}, "page_size": 100}
		if token != "" {
			body["page_token"] = token
		}
		err := q.json(ctx, request{url: "https://api.platform.censys.io/v3/global/search/query", body: body,
			header: map[string]string{"Authorization": q.bearer(), "X-Organization-ID": q.key(1)}}, &r)
		if err != nil {
			return false, err
		}
		for _, hit := range r.Result.Hits {
			for _, h := range hit.Cert.Resource.Names {
				q.Host(h)
			}
		}
		token = r.Result.Next
		return token != "" && len(r.Result.Hits) > 0, nil
	})
}

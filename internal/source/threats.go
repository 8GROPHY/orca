package source

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/8GROPHY/orca/internal/model"
)

func init() {
	register(
		Source{Name: "virustotal", Title: "VirusTotal", Category: Threats, Site: "https://www.virustotal.com/gui/my-apikey",
			Keys: []Key{{Env: "VIRUSTOTAL_API_KEY"}}, Finds: "URLs, hosts and addresses", Note: "free: 4 requests per minute, 500 per day",
			Every: 15 * time.Second, run: virusTotal},
		Source{Name: "otx", Title: "AlienVault OTX", Category: Threats, Site: "https://otx.alienvault.com/settings",
			Keys: []Key{{Env: "OTX_API_KEY"}}, Finds: "URLs, hosts and addresses", Every: time.Second, run: otx},
		Source{Name: "urlhaus", Title: "URLhaus (abuse.ch)", Category: Threats, Site: "https://auth.abuse.ch",
			Keys: []Key{{Env: "ABUSECH_AUTH_KEY", What: "Auth-Key"}}, Finds: "URLs that served malware", Every: time.Second, run: urlhaus},
		Source{Name: "hudsonrock", Title: "Hudson Rock Cavalier", Category: Threats, Site: "https://www.hudsonrock.com/free-tools",
			Finds: "login URLs seen by infostealers", Note: "some are masked and only give the host", Every: 250 * time.Millisecond, run: hudsonRock},
		Source{Name: "intelx", Title: "Intelligence X", Category: Threats, Site: "https://intelx.io/account?tab=developer",
			Keys: []Key{{Env: "INTELX_API_KEY"}}, Finds: "URLs and hosts in leaks and pastes", Every: time.Second, run: intelX},
		Source{Name: "threatbook", Title: "ThreatBook", Category: Threats, Site: "https://x.threatbook.com",
			Keys: []Key{{Env: "THREATBOOK_API_KEY"}}, Finds: "hosts", Every: time.Second, run: threatBook},
	)
}

func virusTotal(ctx context.Context, q *Query) error {
	// The public API shows URLs only in the report of version 2.
	var old struct {
		Code       number `json:"response_code"`
		Subdomains []string
		Detected   []struct{ URL string } `json:"detected_urls"`
		Undetected [][]any                `json:"undetected_urls"`
		IPs        []struct {
			Address string `json:"ip_address"`
		} `json:"resolutions"`
	}
	err := q.json(ctx, request{url: "https://www.virustotal.com/vtapi/v2/domain/report?" + query("apikey", q.key(0), "domain", q.Domain), busy: 204}, &old)
	if err != nil {
		return err
	}
	for _, u := range old.Detected {
		q.URL(u.URL)
	}
	for _, u := range old.Undetected {
		if len(u) > 0 {
			if s, ok := u[0].(string); ok {
				q.URL(s)
			}
		}
	}
	for _, h := range old.Subdomains {
		q.Host(h)
	}
	for i, x := range old.IPs {
		if i == 20 { // the latest ones come first
			break
		}
		q.Service(model.Asset{Host: q.Domain, Address: x.Address})
	}
	if len(old.Subdomains) < 100 { // the report has no more than that
		return nil
	}
	cursor := ""
	return pages(10, func(int) (bool, error) {
		var r struct {
			Data []struct{ ID string }
			Meta struct{ Cursor string }
		}
		address := "https://www.virustotal.com/api/v3/domains/" + url.PathEscape(q.Domain) + "/subdomains?" + query("limit", "40", "cursor", cursor)
		if err := q.get(ctx, address, map[string]string{"x-apikey": q.key(0)}, &r); err != nil {
			return false, err
		}
		for _, d := range r.Data {
			q.Host(d.ID)
		}
		cursor = r.Meta.Cursor
		return cursor != "" && len(r.Data) > 0, nil
	})
}

func otx(ctx context.Context, q *Query) error {
	kind := "hostname"
	if isApex(q.Domain) {
		kind = "domain"
	}
	base, header := "https://otx.alienvault.com/api/v1/indicators/"+kind+"/"+url.PathEscape(q.Domain), map[string]string{"X-OTX-API-KEY": q.key(0)}
	var dns struct {
		Records []struct{ Hostname, Address string } `json:"passive_dns"`
	}
	if err := q.get(ctx, base+"/passive_dns", header, &dns); err != nil {
		return err
	}
	for _, r := range dns.Records {
		q.Service(model.Asset{Host: r.Hostname, Address: r.Address})
	}
	return pages(100, func(n int) (bool, error) {
		var r struct {
			List []struct{ URL, Hostname string } `json:"url_list"`
			More bool                             `json:"has_next"`
		}
		if err := q.get(ctx, fmt.Sprintf("%s/url_list?limit=500&page=%d", base, n+1), header, &r); err != nil {
			return false, err
		}
		for _, u := range r.List {
			q.URL(u.URL)
			q.Host(u.Hostname)
		}
		return r.More && len(r.List) > 0, nil
	})
}

func urlhaus(ctx context.Context, q *Query) error {
	var r struct {
		Status string `json:"query_status"`
		URLs   []struct{ URL string }
	}
	err := q.json(ctx, request{url: "https://urlhaus-api.abuse.ch/v1/host/", header: map[string]string{"Auth-Key": q.key(0)}, body: url.Values{"host": {q.Domain}}}, &r)
	if err != nil {
		return err
	}
	for _, u := range r.URLs {
		q.URL(u.URL)
	}
	if r.Status != "ok" && r.Status != "no_results" {
		return problem(r.Status)
	}
	return nil
}

func hudsonRock(ctx context.Context, q *Query) error {
	type found []struct{ URL string }
	var r struct {
		Data struct {
			Employees found `json:"employees_urls"`
			Clients   found `json:"clients_urls"`
		}
	}
	if err := q.get(ctx, "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?"+query("domain", q.Domain), nil, &r); err != nil {
		return err
	}
	for _, u := range append(r.Data.Employees, r.Data.Clients...) {
		q.URL(u.URL)
	}
	return nil
}

func intelX(ctx context.Context, q *Query) error {
	// Free keys work on a server of their own.
	var refused *Error
	err := intelXAt(ctx, q, "https://2.intelx.io")
	if errors.As(err, &refused) && (refused.Kind == BadKey || refused.Kind == Quota) {
		err = intelXAt(ctx, q, "https://free.intelx.io")
	}
	return err
}

func intelXAt(ctx context.Context, q *Query, base string) error {
	header := map[string]string{"X-Key": q.key(0)}
	for _, target := range []int{3, 1} { // URLs, then domains
		var search struct {
			ID     string
			Status int
		}
		err := q.json(ctx, request{url: base + "/phonebook/search", header: header, body: map[string]any{
			"term": q.Domain, "maxresults": 10000, "media": 0, "target": target, "timeout": 20}}, &search)
		if err != nil {
			return err
		}
		if search.ID == "" {
			return refuse(Refused, fmt.Sprintf("the search was not started (status %d)", search.Status))
		}
		err = pages(60, func(int) (bool, error) {
			var r struct {
				Status    int
				Selectors []struct {
					Value string `json:"selectorvalue"`
				}
			}
			if err := q.get(ctx, base+"/phonebook/search/result?"+query("id", search.ID, "limit", "10000"), header, &r); err != nil {
				return false, err
			}
			for _, s := range r.Selectors {
				if target == 3 {
					q.URL(s.Value)
				} else {
					q.Host(s.Value)
				}
			}
			return r.Status == 0 || r.Status == 3, nil // more, or not ready yet
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func threatBook(ctx context.Context, q *Query) error {
	var r struct {
		Code number `json:"response_code"`
		Msg  string `json:"verbose_msg"`
		Data struct {
			Subdomains struct{ Data []string } `json:"sub_domains"`
		}
	}
	if err := q.get(ctx, "https://api.threatbook.cn/v3/domain/sub_domains?"+query("apikey", q.key(0), "resource", q.Domain), nil, &r); err != nil {
		return err
	}
	for _, h := range r.Data.Subdomains.Data {
		q.Host(h)
	}
	if r.Code != 0 {
		return problem(r.Msg)
	}
	return nil
}

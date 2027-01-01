package source

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/model"
)

func init() {
	register(
		Source{Name: "shodan", Title: "Shodan", Category: Scanners, Site: "https://account.shodan.io",
			Keys: []Key{{Env: "SHODAN_API_KEY"}}, Finds: "hosts, addresses, ports and services",
			Note: "needs a membership; uses up to 15 query credits per domain", Every: time.Second, run: shodan},
		Source{Name: "fofa", Title: "FOFA", Category: Scanners, Site: "https://en.fofa.info/userInfo",
			Keys:  []Key{{Env: "FOFA_API_KEY"}, {Env: "FOFA_EMAIL", What: "e-mail address of an older account", Optional: true}},
			Finds: "hosts, addresses, ports and services", Note: "up to 5000 results", Every: time.Second, run: fofa},
		Source{Name: "zoomeye", Title: "ZoomEye", Category: Scanners, Site: "https://www.zoomeye.ai/profile",
			Keys: []Key{{Env: "ZOOMEYE_API_KEY"}}, Finds: "hosts, addresses and ports", Note: "up to 1000 results", Every: time.Second, run: zoomEye},
		Source{Name: "netlas", Title: "Netlas", Category: Scanners, Site: "https://app.netlas.io/profile/",
			Keys: []Key{{Env: "NETLAS_API_KEY"}}, Finds: "URLs, hosts, addresses and ports", Note: "up to 20 requests per domain; the free plan has 50 per day",
			Every: 1100 * time.Millisecond, run: netlas},
		Source{Name: "criminalip", Title: "Criminal IP", Category: Scanners, Site: "https://www.criminalip.io/mypage/information",
			Keys: []Key{{Env: "CRIMINALIP_API_KEY"}}, Finds: "hosts, addresses and ports", Note: "up to 100 results", Every: time.Second, run: criminalIP},
		Source{Name: "hunterhow", Title: "Hunter.how", Category: Scanners, Site: "https://hunter.how/search-api",
			Keys: []Key{{Env: "HUNTERHOW_API_KEY"}}, Finds: "hosts, addresses and ports of the last year", Note: "up to 1000 results", Every: 2 * time.Second, run: hunterHow},
		Source{Name: "qianxin", Title: "Hunter (Qianxin)", Category: Scanners, Site: "https://hunter.qianxin.com",
			Keys: []Key{{Env: "QIANXIN_API_KEY"}}, Finds: "URLs, hosts, addresses and ports of the last year", Note: "up to 500 results", Every: 2 * time.Second, run: qianxin},
		Source{Name: "quake", Title: "360 Quake", Category: Scanners, Site: "https://quake.360.net/quake/#/personal",
			Keys: []Key{{Env: "QUAKE_API_KEY"}}, Finds: "hosts", Note: "up to 5000 results", Every: 2 * time.Second, run: quake},
		Source{Name: "onyphe", Title: "ONYPHE", Category: Scanners, Site: "https://search.onyphe.io",
			Keys: []Key{{Env: "ONYPHE_API_KEY"}}, Finds: "hosts and addresses", Every: time.Second, run: onyphe},
		Source{Name: "leakix", Title: "LeakIX", Category: Scanners, Site: "https://leakix.net/settings/api",
			Keys: []Key{{Env: "LEAKIX_API_KEY"}}, Finds: "hosts, addresses, ports and services", Every: 1100 * time.Millisecond, run: leakIX},
		Source{Name: "fullhunt", Title: "FullHunt", Category: Scanners, Site: "https://fullhunt.io/user/settings/",
			Keys: []Key{{Env: "FULLHUNT_API_KEY"}}, Finds: "hosts, addresses and ports", Every: time.Second, run: fullHunt},
		Source{Name: "odin", Title: "Odin (Cyble)", Category: Scanners, Site: "https://search.odin.io",
			Keys: []Key{{Env: "ODIN_API_KEY"}}, Finds: "hosts", Every: time.Second, run: odin},
		Source{Name: "driftnet", Title: "Driftnet", Category: Scanners, Site: "https://driftnet.io",
			Keys: []Key{{Env: "DRIFTNET_API_KEY"}}, Finds: "hosts", Every: time.Second, run: driftnet},
		Source{Name: "daydaymap", Title: "DayDayMap", Category: Scanners, Site: "https://www.daydaymap.com",
			Keys: []Key{{Env: "DAYDAYMAP_API_KEY"}}, Finds: "hosts, addresses and ports", Note: "up to 1000 results", Every: 2 * time.Second, run: dayDayMap},
		Source{Name: "builtwith", Title: "BuiltWith", Category: Scanners, Site: "https://api.builtwith.com",
			Keys: []Key{{Env: "BUILTWITH_API_KEY"}}, Finds: "hosts", Note: "paid", Every: time.Second, run: builtWith},
	)
}

// webScheme guesses from the port how to reach a web server. It is empty when
// the port says nothing.
func webScheme(port int) string {
	switch port {
	case 80, 8080, 8000, 8008, 8888:
		return "http"
	case 443, 8443, 9443, 4443:
		return "https"
	}
	return ""
}

func shodan(ctx context.Context, q *Query) error {
	names := func() error {
		return pages(10, func(n int) (bool, error) {
			var r struct {
				Subdomains []string
				Data       []struct{ Subdomain, Type, Value string }
				More       bool
			}
			if err := q.get(ctx, "https://api.shodan.io/dns/domain/"+url.PathEscape(q.Domain)+"?"+query("key", q.key(0), "page", fmt.Sprint(n+1)), nil, &r); err != nil {
				return false, err
			}
			for _, l := range r.Subdomains {
				q.Label(l)
			}
			for _, d := range r.Data {
				if d.Type == "A" || d.Type == "AAAA" {
					q.Service(model.Asset{Host: join(d.Subdomain, q.Domain), Address: d.Value})
				} else {
					q.Host(d.Value) // CNAME, MX and others can name further hosts
				}
			}
			return r.More, nil
		})
	}
	services := func() error {
		return pages(5, func(n int) (bool, error) {
			var r struct {
				Total   int
				Matches []struct {
					Address   string `json:"ip_str"`
					Port      int
					Hostnames []string
					Product   string
					Version   string
					HTTP      *struct{} `json:"http"`
					TLS       *struct{} `json:"ssl"`
				}
			}
			address := "https://api.shodan.io/shodan/host/search?" + query("key", q.key(0), "query", "hostname:"+q.Domain, "page", fmt.Sprint(n+1))
			if err := q.get(ctx, address, nil, &r); err != nil {
				return false, err
			}
			for _, m := range r.Matches {
				scheme := ""
				if m.HTTP != nil {
					if scheme = "http"; m.TLS != nil {
						scheme = "https"
					}
				}
				for _, h := range m.Hostnames {
					q.Web(scheme, model.Asset{Host: h, Address: m.Address, Port: m.Port, Detail: strings.TrimSpace(m.Product + " " + m.Version)})
				}
			}
			return len(r.Matches) > 0 && (n+1)*100 < r.Total, nil
		})
	}
	return inTurn(names, func() error { return optional(services()) })
}

func join(label, domain string) string {
	if label == "" || label == "@" {
		return domain
	}
	return label + "." + domain
}

func fofa(ctx context.Context, q *Query) error {
	what := `domain="` + q.Domain + `"`
	if !isApex(q.Domain) {
		what = `host="` + q.Domain + `"`
	}
	const size = 500
	return pages(10, func(n int) (bool, error) {
		var r struct {
			Error   bool
			Message string `json:"errmsg"`
			Size    int
			Results [][]string
		}
		address := "https://fofa.info/api/v1/search/all?" + query("email", q.key(1), "key", q.key(0), "qbase64", base64.StdEncoding.EncodeToString([]byte(what)),
			"fields", "host,ip,port,protocol", "page", fmt.Sprint(n+1), "size", fmt.Sprint(size))
		if err := q.get(ctx, address, nil, &r); err != nil {
			return false, err
		}
		if r.Error {
			return false, problem(r.Message)
		}
		for _, x := range r.Results {
			if len(x) < 4 {
				continue
			}
			port, _ := strconv.Atoi(x[2])
			q.Web(x[3], model.Asset{Host: x[0], Address: x[1], Port: port, Detail: x[3]})
		}
		return len(r.Results) == size && (n+1)*size < r.Size, nil
	})
}

func zoomEye(ctx context.Context, q *Query) error {
	const size = 100
	what := base64.StdEncoding.EncodeToString([]byte(`domain="` + q.Domain + `"`))
	return pages(10, func(n int) (bool, error) {
		var r struct {
			Code    number
			Message string
			Total   int
			Data    []struct {
				IP, Hostname, Domain string
				Port                 number
				URL                  string
			}
		}
		err := q.json(ctx, request{url: "https://api.zoomeye.ai/v2/search", header: map[string]string{"API-KEY": q.key(0)},
			body: map[string]any{"qbase64": what, "page": n + 1, "pagesize": size, "sub_type": "web", "fields": "ip,port,domain,url"}}, &r)
		if err != nil {
			return false, err
		}
		for _, x := range r.Data {
			for _, h := range []string{x.Domain, x.Hostname} {
				q.Service(model.Asset{Host: h, Address: x.IP, Port: int(x.Port)})
			}
			q.URL(x.URL)
		}
		if r.Code != 60000 && len(r.Data) == 0 && r.Message != "" {
			return false, problem(r.Message)
		}
		return len(r.Data) == size && (n+1)*size < r.Total, nil
	})
}

func netlas(ctx context.Context, q *Query) error {
	const size = 20
	type item struct {
		Data struct {
			Domain, URI, Host, IP, Protocol string
			Port                            number
			A                               list[string]
		}
	}
	ask := func(path, what string, fn func(item)) error {
		return pages(10, func(n int) (bool, error) {
			var r struct{ Items []item }
			address := "https://app.netlas.io/api/" + path + "/?" + query("q", what, "start", fmt.Sprint(n*size))
			if err := q.get(ctx, address, map[string]string{"Authorization": q.bearer()}, &r); err != nil {
				return false, err
			}
			for _, x := range r.Items {
				fn(x)
			}
			return len(r.Items) == size, nil
		})
	}
	return inTurn(func() error {
		return ask("domains", "domain:"+q.Domain+" OR domain:*."+q.Domain, func(x item) {
			q.Host(x.Data.Domain)
			for _, ip := range x.Data.A {
				q.Service(model.Asset{Host: x.Data.Domain, Address: ip})
			}
		})
	}, func() error {
		return optional(ask("responses", "host:"+q.Domain+" OR host:*."+q.Domain, func(x item) {
			q.Service(model.Asset{Host: x.Data.Host, Address: x.Data.IP, Port: int(x.Data.Port), Detail: x.Data.Protocol})
			if strings.HasPrefix(x.Data.Protocol, "http") {
				q.URL(x.Data.URI)
			}
		}))
	})
}

func criminalIP(ctx context.Context, q *Query) error {
	const size = 10
	return pages(10, func(n int) (bool, error) {
		var r struct {
			Status  number
			Message string
			Data    struct {
				Count  int
				Result []struct {
					Address  string `json:"ip_address"`
					Port     number `json:"open_port_no"`
					Hostname string
				}
			}
		}
		address := "https://api.criminalip.io/v1/banner/search?" + query("query", "hostname: "+q.Domain, "offset", fmt.Sprint(n*size))
		if err := q.get(ctx, address, map[string]string{"x-api-key": q.key(0)}, &r); err != nil {
			return false, err
		}
		if r.Status != 200 {
			return false, problem(r.Message)
		}
		for _, x := range r.Data.Result {
			q.Web(webScheme(int(x.Port)), model.Asset{Host: x.Hostname, Address: x.Address, Port: int(x.Port)})
		}
		return len(r.Data.Result) == size && (n+1)*size < r.Data.Count, nil
	})
}

// lastYear returns the period that the sources with a period are asked for.
func lastYear() (from, to string) {
	now := time.Now().UTC()
	return now.AddDate(0, 0, -364).Format(time.DateOnly), now.Format(time.DateOnly)
}

func hunterHow(ctx context.Context, q *Query) error {
	const size = 100
	from, to := lastYear()
	what := base64.URLEncoding.EncodeToString([]byte(`domain.suffix=="` + q.Domain + `"`))
	return pages(10, func(n int) (bool, error) {
		var r struct {
			Code    number
			Message string
			Data    struct {
				Total int
				List  []struct {
					Domain, IP string
					Port       number
				}
			}
		}
		address := "https://api.hunter.how/search?" + query("api-key", q.key(0), "query", what, "start_time", from, "end_time", to,
			"page", fmt.Sprint(n+1), "page_size", fmt.Sprint(size))
		if err := q.get(ctx, address, nil, &r); err != nil {
			return false, err
		}
		if r.Code != 200 {
			return false, problem(r.Message)
		}
		for _, x := range r.Data.List {
			q.Web(webScheme(int(x.Port)), model.Asset{Host: x.Domain, Address: x.IP, Port: int(x.Port)})
		}
		return len(r.Data.List) == size && (n+1)*size < r.Data.Total, nil
	})
}

func qianxin(ctx context.Context, q *Query) error {
	const size = 100
	from, to := lastYear()
	what := base64.URLEncoding.EncodeToString([]byte(`domain.suffix="` + q.Domain + `"`))
	return pages(5, func(n int) (bool, error) {
		var r struct {
			Code    number
			Message string
			Msg     string
			Data    struct {
				Total int
				Arr   []struct {
					URL, IP, Domain, Protocol string
					Port                      number
				}
			}
		}
		address := "https://hunter.qianxin.com/openApi/search?" + query("api-key", q.key(0), "search", what, "page", fmt.Sprint(n+1), "page_size", fmt.Sprint(size),
			"is_web", "3", "start_time", from, "end_time", to)
		if err := q.get(ctx, address, nil, &r); err != nil {
			return false, err
		}
		for _, x := range r.Data.Arr {
			q.Service(model.Asset{Host: x.Domain, Address: x.IP, Port: int(x.Port), Detail: x.Protocol})
			if strings.HasPrefix(x.Protocol, "http") {
				q.URL(x.URL)
			}
		}
		if r.Code != 200 && len(r.Data.Arr) == 0 {
			return false, problem(r.Message + r.Msg)
		}
		return len(r.Data.Arr) == size && (n+1)*size < r.Data.Total, nil
	})
}

func quake(ctx context.Context, q *Query) error {
	const size = 500
	return pages(10, func(n int) (bool, error) {
		var r struct {
			Code    json.RawMessage // a number when it worked, else a text
			Message string
			Data    json.RawMessage
			Meta    struct{ Pagination struct{ Total int } }
		}
		err := q.json(ctx, request{url: "https://quake.360.net/api/v3/search/quake_service", header: map[string]string{"X-QuakeToken": q.key(0)},
			body: map[string]any{"query": "domain: " + q.Domain, "include": []string{"service.http.host"}, "latest": true, "size": size, "start": n * size}}, &r)
		if err != nil {
			return false, err
		}
		if string(r.Code) != "0" {
			return false, problem(r.Message)
		}
		var data []struct {
			Service struct{ HTTP struct{ Host string } }
		}
		if err := json.Unmarshal(r.Data, &data); err != nil {
			return false, &Error{Kind: Unreadable}
		}
		for _, x := range data {
			q.Host(x.Service.HTTP.Host) // it can also be a sentence about the plan, which is no host
		}
		return len(data) == size && (n+1)*size < r.Meta.Pagination.Total, nil
	})
}

func onyphe(ctx context.Context, q *Query) error {
	return pages(10, func(n int) (bool, error) {
		var r struct {
			Error   number
			Text    string `json:"text"`
			Pages   number `json:"max_page"`
			Results []struct {
				IP                                     string
				Subdomains, Hostname, Forward, Reverse list[string]
			}
		}
		address := "https://www.onyphe.io/api/v2/search/?" + query("q", "category:resolver domain:"+q.Domain, "page", fmt.Sprint(n+1), "size", "1000")
		if err := q.get(ctx, address, map[string]string{"Authorization": "bearer " + q.key(0)}, &r); err != nil {
			return false, err
		}
		if r.Error != 0 {
			return false, problem(r.Text)
		}
		for _, x := range r.Results {
			for _, h := range x.Subdomains {
				q.Host(h)
			}
			for _, names := range []list[string]{x.Hostname, x.Forward, x.Reverse} {
				for _, h := range names {
					q.Service(model.Asset{Host: h, Address: x.IP})
				}
			}
		}
		return len(r.Results) > 0 && n+1 < int(r.Pages), nil
	})
}

func leakIX(ctx context.Context, q *Query) error {
	header := map[string]string{"api-key": q.key(0), "Accept": "application/json"}
	var names []struct{ Subdomain string }
	if err := q.get(ctx, "https://leakix.net/api/subdomains/"+url.PathEscape(q.Domain), header, &names); err != nil {
		return err
	}
	for _, x := range names {
		q.Host(x.Subdomain)
	}
	type event struct {
		Host, IP, Protocol, Summary string
		Port                        number
		HTTP                        struct{ URL string }
	}
	var r struct{ Services, Leaks []event }
	err := optional(q.get(ctx, "https://leakix.net/domain/"+url.PathEscape(q.Domain), header, &r))
	for i, x := range append(r.Services, r.Leaks...) {
		detail := x.Protocol
		if i >= len(r.Services) {
			detail = "LeakIX reports a leak"
		}
		q.Web(x.Protocol, model.Asset{Host: x.Host, Address: x.IP, Port: int(x.Port), Detail: detail})
	}
	return err
}

func fullHunt(ctx context.Context, q *Query) error {
	base, header := "https://fullhunt.io/api/v1/domain/"+url.PathEscape(q.Domain), map[string]string{"X-API-KEY": q.key(0)}
	var names struct{ Hosts []string }
	if err := q.get(ctx, base+"/subdomains", header, &names); err != nil {
		return err
	}
	for _, h := range names.Hosts {
		q.Host(h)
	}
	var r struct {
		Hosts []struct {
			Host    string
			Address string       `json:"ip_address"`
			Ports   list[number] `json:"network_ports"`
		}
	}
	err := optional(q.get(ctx, base+"/details", header, &r))
	for _, x := range r.Hosts {
		q.Service(model.Asset{Host: x.Host, Address: x.Address})
		for _, p := range x.Ports {
			q.Web(webScheme(int(p)), model.Asset{Host: x.Host, Address: x.Address, Port: int(p)})
		}
	}
	return err
}

func odin(ctx context.Context, q *Query) error {
	const size = 1000
	var start json.RawMessage
	read := 0
	return pages(50, func(int) (bool, error) {
		var r struct {
			Data       []string
			Pagination struct {
				Last  json.RawMessage
				Total int
			}
		}
		body := map[string]any{"domain": q.Domain, "limit": size}
		if start != nil {
			body["start"] = start
		}
		err := q.json(ctx, request{url: "https://api.odin.io/v1/domain/subdomain/search", header: map[string]string{"X-API-Key": q.key(0)}, body: body}, &r)
		if err != nil {
			return false, err
		}
		for _, h := range r.Data {
			q.Host(h)
		}
		read += len(r.Data)
		start = r.Pagination.Last
		return len(r.Data) > 0 && len(start) > 0 && string(start) != "null" && read < r.Pagination.Total, nil
	})
}

func driftnet(ctx context.Context, q *Query) error {
	for _, e := range []struct{ path, field, context string }{
		{"ct/log", "field=host:", "cert-dns-name"}, {"scan/protocols", "field=host:", "cert-dns-name"},
		{"scan/domains", "field=host:", "cert-dns-name"}, {"domain/rdns", "host=", "dns-ptr"},
	} {
		var r struct {
			Summary struct{ Values map[string]number }
		}
		address := "https://api.driftnet.io/v1/" + e.path + "?" + e.field + url.QueryEscape(q.Domain) + "&summarize=host&summary_context=" + e.context + "&summary_limit=10000"
		err := q.get(ctx, address, map[string]string{"Authorization": q.bearer(), "Accept": "application/json"}, &r)
		var none *Error
		if err != nil && !(errors.As(err, &none) && none.Kind == NotFound) {
			return err
		}
		for h := range r.Summary.Values {
			q.Host(h)
		}
	}
	return nil
}

func dayDayMap(ctx context.Context, q *Query) error {
	const size = 100
	what := base64.StdEncoding.EncodeToString([]byte(`domain="` + q.Domain + `"`))
	return pages(10, func(n int) (bool, error) {
		var r struct {
			Code number
			Msg  string
			Data struct {
				Total int
				List  []struct {
					IP, Domain, Service string
					Port                number
				}
			}
		}
		err := q.json(ctx, request{url: "https://www.daydaymap.com/api/v1/raymap/search/all", header: map[string]string{"api-key": q.key(0)},
			body: map[string]any{"page": n + 1, "page_size": size, "keyword": what}}, &r)
		if err != nil {
			return false, err
		}
		if r.Code != 200 {
			return false, problem(r.Msg)
		}
		for _, x := range r.Data.List {
			q.Web(x.Service, model.Asset{Host: x.Domain, Address: x.IP, Port: int(x.Port), Detail: x.Service})
		}
		return len(r.Data.List) == size && (n+1)*size < r.Data.Total, nil
	})
}

func builtWith(ctx context.Context, q *Query) error {
	var r struct {
		Results []struct {
			Result struct {
				Paths []struct{ Domain, SubDomain string }
			}
		}
		Errors []struct{ Message string }
	}
	address := "https://api.builtwith.com/v21/api.json?" + query("KEY", q.key(0), "HIDETEXT", "yes", "HIDEDL", "yes", "NOLIVE", "yes", "NOMETA", "yes",
		"NOPII", "yes", "NOATTR", "yes", "LOOKUP", q.Domain)
	if err := q.get(ctx, address, nil, &r); err != nil {
		return err
	}
	for _, x := range r.Results {
		for _, p := range x.Result.Paths {
			q.Host(join(p.SubDomain, p.Domain))
		}
	}
	if len(r.Errors) > 0 {
		return problem(r.Errors[0].Message)
	}
	return nil
}

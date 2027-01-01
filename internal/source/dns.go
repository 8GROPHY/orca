package source

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

func init() {
	register(
		Source{Name: "securitytrails", Title: "SecurityTrails", Category: DNS, Site: "https://securitytrails.com/app/account/credentials",
			Keys: []Key{{Env: "SECURITYTRAILS_API_KEY"}}, Finds: "hosts", Note: "one request per domain; 2000 hosts on the free plan", Every: time.Second, run: securityTrails},
		Source{Name: "dnsdumpster", Title: "DNSDumpster", Category: DNS, Site: "https://dnsdumpster.com/my-account/",
			Keys: []Key{{Env: "DNSDUMPSTER_API_KEY"}}, Finds: "hosts and addresses", Note: "50 hosts on the free plan", Every: 2 * time.Second, run: dnsDumpster},
		Source{Name: "hackertarget", Title: "HackerTarget", Category: DNS, Site: "https://hackertarget.com/ip-tools/",
			Keys: []Key{{Env: "HACKERTARGET_API_KEY", Optional: true}}, Finds: "hosts and addresses", Note: "without a key, 50 requests per day", Every: time.Second, run: hackerTarget},
		Source{Name: "chaos", Title: "ProjectDiscovery Chaos", Category: DNS, Site: "https://cloud.projectdiscovery.io",
			Keys: []Key{{Env: "CHAOS_API_KEY"}}, Finds: "hosts of bug bounty programs", Every: time.Second, run: chaos},
		Source{Name: "dnsdb", Title: "Farsight DNSDB", Category: DNS, Site: "https://www.domaintools.com/products/farsight-dnsdb/",
			Keys: []Key{{Env: "DNSDB_API_KEY"}}, Finds: "hosts and addresses", Every: time.Second, run: dnsDB},
		Source{Name: "robtex", Title: "Robtex", Category: DNS, Site: "https://www.robtex.com/dashboard/",
			Keys: []Key{{Env: "ROBTEX_API_KEY"}}, Finds: "hosts that share an address with the domain", Every: time.Second, run: robtex},
		Source{Name: "thc", Title: "THC ip.thc.org", Category: DNS, Site: "https://ip.thc.org", Finds: "hosts", Every: 2 * time.Second, run: thc},
		Source{Name: "anubis", Title: "AnubisDB", Category: DNS, Site: "https://anubisdb.com", Finds: "hosts", Every: time.Second, run: anubis},
		Source{Name: "subdomaincenter", Title: "Subdomain Center", Category: DNS, Site: "https://www.subdomain.center",
			Keys: []Key{{Env: "SUBDOMAINCENTER_API_KEY", Optional: true}}, Finds: "hosts", Note: "without a key, few requests per minute", Every: 2 * time.Second, run: subdomainCenter},
		Source{Name: "submd", Title: "sub.md", Category: DNS, Site: "https://sub.md",
			Keys: []Key{{Env: "SUBMD_API_KEY", Optional: true}}, Finds: "hosts", Every: time.Second, run: subMD},
		Source{Name: "reconeer", Title: "Reconeer", Category: DNS, Site: "https://www.reconeer.com",
			Keys: []Key{{Env: "RECONEER_API_KEY", Optional: true}}, Finds: "hosts", Every: time.Second, run: reconeer},
		Source{Name: "myssl", Title: "MySSL", Category: DNS, Site: "https://myssl.com", Finds: "hosts", Every: time.Second, run: mySSL},
		Source{Name: "reconcloud", Title: "recon.cloud", Category: DNS, Site: "https://recon.cloud", Finds: "hosts of cloud services", Every: 2 * time.Second, run: reconCloud},
		Source{Name: "whoisxmlapi", Title: "WhoisXML API", Category: DNS, Site: "https://user.whoisxmlapi.com/products",
			Keys: []Key{{Env: "WHOISXMLAPI_API_KEY"}}, Finds: "hosts", Every: time.Second, run: whoisXML},
		Source{Name: "c99", Title: "C99.nl", Category: DNS, Site: "https://api.c99.nl",
			Keys: []Key{{Env: "C99_API_KEY"}}, Finds: "hosts and addresses", Note: "paid", Every: time.Second, run: c99},
		Source{Name: "digitalyama", Title: "DigitalYama", Category: DNS, Site: "https://digitalyama.com",
			Keys: []Key{{Env: "DIGITALYAMA_API_KEY"}}, Finds: "hosts", Every: time.Second, run: digitalYama},
		Source{Name: "rsecloud", Title: "RSECloud", Category: DNS, Site: "https://rsecloud.com",
			Keys: []Key{{Env: "RSECLOUD_API_KEY"}}, Finds: "hosts", Every: time.Second, run: rseCloud},
		Source{Name: "pugrecon", Title: "PugRecon", Category: DNS, Site: "https://pugrecon.com",
			Keys: []Key{{Env: "PUGRECON_API_KEY"}}, Finds: "hosts", Every: time.Second, run: pugRecon},
		Source{Name: "profundis", Title: "Profundis", Category: DNS, Site: "https://profundis.io",
			Keys: []Key{{Env: "PROFUNDIS_API_KEY"}}, Finds: "hosts", Every: time.Second, run: profundis},
		Source{Name: "dnsrepo", Title: "DNSRepo (dnsarchive.net)", Category: DNS, Site: "https://dnsarchive.net",
			Keys: []Key{{Env: "DNSREPO_API_TOKEN", What: "access token"}, {Env: "DNSREPO_API_KEY"}}, Finds: "hosts", Every: time.Second, run: dnsRepo},
		Source{Name: "domainsproject", Title: "Domains Project", Category: DNS, Site: "https://domainsproject.org",
			Keys: []Key{{Env: "DOMAINSPROJECT_USERNAME", What: "user name"}, {Env: "DOMAINSPROJECT_PASSWORD", What: "password"}}, Finds: "hosts", Every: time.Second, run: domainsProject},
		Source{Name: "bufferover", Title: "BufferOver.run TLS", Category: DNS, Site: "https://tls.bufferover.run",
			Keys: []Key{{Env: "BUFFEROVER_API_KEY"}}, Finds: "hosts", Every: time.Second, run: bufferOver},
		Source{Name: "windvane", Title: "Windvane", Category: DNS, Site: "https://windvane.lichoin.com",
			Keys: []Key{{Env: "WINDVANE_API_KEY"}}, Finds: "hosts", Every: time.Second, run: windvane},
		Source{Name: "trickest", Title: "Trickest Inventory", Category: DNS, Site: "https://trickest.io",
			Keys: []Key{{Env: "TRICKEST_API_KEY"}}, Finds: "hosts of bug bounty programs", Every: 500 * time.Millisecond, run: trickest},
		Source{Name: "redhuntlabs", Title: "RedHunt Labs Recon API", Category: DNS, Site: "https://devportal.redhuntlabs.com",
			Keys:  []Key{{Env: "REDHUNTLABS_API_KEY"}, {Env: "REDHUNTLABS_API_URL", What: "address of the endpoint for subdomains in your plan"}},
			Finds: "hosts", Every: time.Second, run: redHuntLabs},
	)
}

func securityTrails(ctx context.Context, q *Query) error {
	var r struct{ Subdomains []string }
	address := "https://api.securitytrails.com/v1/domain/" + url.PathEscape(q.Domain) + "/subdomains?children_only=false&include_inactive=true"
	if err := q.get(ctx, address, map[string]string{"APIKEY": q.key(0)}, &r); err != nil {
		return err
	}
	for _, l := range r.Subdomains {
		q.Label(l)
	}
	return nil
}

func dnsDumpster(ctx context.Context, q *Query) error {
	type records []struct {
		Host string
		IPs  []struct{ IP string }
	}
	var r struct{ A, CNAME, MX, NS records }
	if err := q.get(ctx, "https://api.dnsdumpster.com/domain/"+url.PathEscape(q.Domain), map[string]string{"X-API-Key": q.key(0)}, &r); err != nil {
		return err
	}
	for _, x := range slices.Concat(r.A, r.CNAME, r.MX, r.NS) {
		q.Host(x.Host)
		for _, ip := range x.IPs {
			q.Service(model.Asset{Host: x.Host, Address: ip.IP})
		}
	}
	return nil
}

func hackerTarget(ctx context.Context, q *Query) error {
	address := "https://api.hackertarget.com/hostsearch/?" + query("q", q.Domain, "apikey", q.key(0))
	return q.lines(ctx, request{url: address}, func(line []byte) error {
		host, ip, ok := strings.Cut(string(line), ",")
		if !ok { // errors come as a sentence
			if strings.Contains(strings.ToLower(host), "no records") || strings.Contains(strings.ToLower(host), "no dns") {
				return nil
			}
			return problem(strings.ReplaceAll(host, "API count", "the quota is used up, API count"))
		}
		q.Service(model.Asset{Host: host, Address: ip})
		return nil
	})
}

func chaos(ctx context.Context, q *Query) error {
	var r struct{ Subdomains []string }
	if err := q.get(ctx, "https://dns.projectdiscovery.io/dns/"+url.PathEscape(q.Domain)+"/subdomains", map[string]string{"Authorization": q.key(0)}, &r); err != nil {
		return err
	}
	for _, l := range r.Subdomains {
		q.Label(l)
	}
	return nil
}

func dnsDB(ctx context.Context, q *Query) error {
	offset := 0
	return pages(10, func(int) (bool, error) {
		more, failure := false, ""
		address := fmt.Sprintf("https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/%s?limit=0&offset=%d", url.PathEscape("*."+q.Domain), offset)
		r := request{url: address, header: map[string]string{"X-API-KEY": q.key(0), "Accept": "application/x-ndjson"}}
		err := q.lines(ctx, r, func(line []byte) error {
			var x struct {
				Cond, Msg string
				Obj       *struct {
					Name string       `json:"rrname"`
					Type string       `json:"rrtype"`
					Data list[string] `json:"rdata"`
				}
			}
			if err := json.Unmarshal(line, &x); err != nil {
				return &Error{Kind: Unreadable, Text: unexpected(line)}
			}
			if x.Obj != nil {
				offset++
				q.Host(x.Obj.Name)
				if x.Obj.Type == "A" || x.Obj.Type == "AAAA" {
					for _, ip := range x.Obj.Data {
						q.Service(model.Asset{Host: x.Obj.Name, Address: ip})
					}
				}
			}
			switch x.Cond {
			case "limited":
				more = true
			case "failed":
				failure = x.Msg
			}
			return nil
		})
		if err == nil && failure != "" {
			err = refuse(Unreachable, failure)
		}
		return more, err
	})
}

func robtex(ctx context.Context, q *Query) error {
	type record struct{ RRName, RRData, RRType string }
	ask := func(path string, fn func(record)) error {
		return q.lines(ctx, request{url: "https://proapi.robtex.com/pdns/" + path + "?" + query("key", q.key(0))}, func(line []byte) error {
			var r record
			if err := json.Unmarshal(line, &r); err != nil {
				return &Error{Kind: Unreadable, Text: unexpected(line)}
			}
			fn(r)
			return nil
		})
	}
	var addresses []string
	err := ask("forward/"+url.PathEscape(q.Domain), func(r record) {
		q.Host(r.RRName)
		if r.RRType != "A" && r.RRType != "AAAA" {
			q.Host(r.RRData)
			return
		}
		q.Service(model.Asset{Host: r.RRName, Address: r.RRData})
		if urlx.IsIP(r.RRData) && !slices.Contains(addresses, r.RRData) {
			addresses = append(addresses, r.RRData)
		}
	})
	for i, ip := range addresses {
		if err != nil || i == 50 {
			break
		}
		err = ask("reverse/"+url.PathEscape(ip), func(r record) { q.Service(model.Asset{Host: r.RRData, Address: ip}) })
	}
	return err
}

func thc(ctx context.Context, q *Query) error {
	state := ""
	return pages(100, func(int) (bool, error) {
		var r struct {
			Domains []struct{ Domain string }
			Next    string `json:"next_page_state"`
		}
		err := q.json(ctx, request{url: "https://ip.thc.org/api/v1/lookup/subdomains", body: map[string]any{"domain": q.Domain, "page_state": state, "limit": 1000}}, &r)
		if err != nil {
			return false, err
		}
		for _, d := range r.Domains {
			q.Host(d.Domain)
		}
		state = r.Next
		return state != "" && len(r.Domains) > 0, nil
	})
}

func anubis(ctx context.Context, q *Query) error {
	return items(ctx, q, request{url: "https://anubisdb.com/anubis/subdomains/" + url.PathEscape(q.Domain)}, q.Host)
}

func subdomainCenter(ctx context.Context, q *Query) error {
	const size = 10000
	return pages(50, func(n int) (bool, error) {
		address := "https://api.subdomain.center/?" + query("domain", q.Domain, "engine", "cuttlefish")
		if q.key(0) != "" { // only then it has pages
			address += fmt.Sprintf("&limit=%d&offset=%d", size, n*size)
		}
		got := 0
		err := items(ctx, q, request{url: address, header: map[string]string{"X-API-Key": q.key(0)}}, func(h string) { got++; q.Host(h) })
		return q.key(0) != "" && got >= size, err
	})
}

func subMD(ctx context.Context, q *Query) error {
	return q.names(ctx, request{url: "https://api.sub.md/v1/search?" + query("apex", q.Domain), header: map[string]string{"Authorization": q.bearer()}})
}

func reconeer(ctx context.Context, q *Query) error {
	var r struct{ Subdomains []struct{ Subdomain string } }
	if err := q.get(ctx, "https://www.reconeer.com/api/domain/"+url.PathEscape(q.Domain), map[string]string{"X-API-KEY": q.key(0)}, &r); err != nil {
		return err
	}
	for _, x := range r.Subdomains {
		q.Host(x.Subdomain)
	}
	return nil
}

func mySSL(ctx context.Context, q *Query) error {
	var r struct{ Data []struct{ Domain string } }
	if err := q.get(ctx, "https://myssl.com/api/v1/discover_sub_domain?"+query("domain", q.Domain), nil, &r); err != nil {
		return err
	}
	for _, x := range r.Data {
		q.Host(x.Domain)
	}
	return nil
}

func reconCloud(ctx context.Context, q *Query) error {
	var r struct {
		Assets []struct {
			Domain   string
			Provider string `json:"cloud_provider"`
		} `json:"cloud_assets_list"`
	}
	if err := q.get(ctx, "https://recon.cloud/api/search?"+query("domain", q.Domain), nil, &r); err != nil {
		return err
	}
	for _, x := range r.Assets {
		q.Host(x.Domain)
	}
	return nil
}

func whoisXML(ctx context.Context, q *Query) error {
	var r struct {
		Result struct{ Records []struct{ Domain string } }
	}
	if err := q.get(ctx, "https://subdomains.whoisxmlapi.com/api/v1?"+query("apiKey", q.key(0), "domainName", q.Domain), nil, &r); err != nil {
		return err
	}
	for _, x := range r.Result.Records {
		q.Host(x.Domain)
	}
	return nil
}

func c99(ctx context.Context, q *Query) error {
	var r struct {
		Subdomains []struct{ Subdomain, IP string }
		Error      string
	}
	if err := q.get(ctx, "https://api.c99.nl/subdomainfinder?"+query("key", q.key(0), "domain", q.Domain)+"&json", nil, &r); err != nil {
		return err
	}
	for _, x := range r.Subdomains {
		q.Service(model.Asset{Host: x.Subdomain, Address: x.IP})
	}
	if r.Error != "" && len(r.Subdomains) == 0 {
		return problem(r.Error)
	}
	return nil
}

func digitalYama(ctx context.Context, q *Query) error {
	var r struct{ Subdomains []string }
	if err := q.get(ctx, "https://api.digitalyama.com/subdomain_finder?"+query("domain", q.Domain), map[string]string{"x-api-key": q.key(0)}, &r); err != nil {
		return err
	}
	for _, h := range r.Subdomains {
		q.Host(h)
	}
	return nil
}

func rseCloud(ctx context.Context, q *Query) error {
	ask := func(kind string) func() error {
		return func() error {
			return pages(100, func(n int) (bool, error) {
				var r struct {
					Data  []string
					Pages int `json:"total_pages"`
				}
				address := fmt.Sprintf("https://api.rsecloud.com/api/v2/subdomains/%s/%s?page=%d", kind, url.PathEscape(q.Domain), n+1)
				if err := q.get(ctx, address, map[string]string{"X-API-Key": q.key(0)}, &r); err != nil {
					return false, err
				}
				for _, h := range r.Data {
					q.Host(h)
				}
				return n+1 < r.Pages, nil
			})
		}
	}
	return inTurn(ask("active"), ask("passive"))
}

func pugRecon(ctx context.Context, q *Query) error {
	var r struct{ Results []struct{ Name string } }
	err := q.json(ctx, request{url: "https://pugrecon.com/api/v1/domains", header: map[string]string{"Authorization": q.bearer()},
		body: map[string]any{"domain_name": q.Domain}}, &r)
	for _, x := range r.Results {
		q.Host(x.Name)
	}
	return err
}

func profundis(ctx context.Context, q *Query) error {
	r := request{url: "https://api.profundis.io/api/v2/common/data/subdomains", body: map[string]any{"domain": q.Domain},
		header: map[string]string{"X-API-KEY": q.key(0), "Accept": "text/event-stream"}}
	return q.lines(ctx, r, func(line []byte) error {
		q.Host(string(bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))))
		return nil
	})
}

func dnsRepo(ctx context.Context, q *Query) error {
	r := request{url: "https://dnsarchive.net/api/?" + query("apikey", q.key(1), "search", q.Domain), header: map[string]string{"X-API-Access": q.key(0)}}
	return items(ctx, q, r, func(x struct{ Domain string }) { q.Host(x.Domain) })
}

func domainsProject(ctx context.Context, q *Query) error {
	var r struct {
		Domains []string
		Error   string
	}
	login := base64.StdEncoding.EncodeToString([]byte(q.key(0) + ":" + q.key(1)))
	err := q.get(ctx, "https://api.domainsproject.org/api/tld/search?"+query("domain", q.Domain), map[string]string{"Authorization": "Basic " + login}, &r)
	if err != nil {
		return err
	}
	for _, h := range r.Domains {
		q.Host(h)
	}
	if r.Error != "" {
		return problem(r.Error)
	}
	return nil
}

func bufferOver(ctx context.Context, q *Query) error {
	var r struct {
		Meta    struct{ Errors []string }
		Results []string
		FDNS    []string `json:"FDNS_A"`
		RDNS    []string
	}
	if err := q.get(ctx, "https://tls.bufferover.run/dns?"+query("q", "."+q.Domain), map[string]string{"x-api-key": q.key(0)}, &r); err != nil {
		return err
	}
	for _, s := range slices.Concat(r.Results, r.FDNS, r.RDNS) { // such as address,hash,,host
		q.Text(s)
	}
	if len(r.Meta.Errors) > 0 {
		return problem(r.Meta.Errors[0])
	}
	return nil
}

func windvane(ctx context.Context, q *Query) error {
	return pages(50, func(n int) (bool, error) {
		var r struct {
			Code number
			Msg  string
			Data struct {
				List []struct{ Domain string }
				Page struct {
					Pages number `json:"total_page"`
				} `json:"page_response"`
			}
		}
		err := q.json(ctx, request{url: "https://windvane.lichoin.com/trpc.backendhub.public.WindvaneService/ListSubDomain", header: map[string]string{"X-Api-Key": q.key(0)},
			body: map[string]any{"domain": q.Domain, "page_request": map[string]int{"page": n + 1, "count": 1000}}}, &r)
		if err != nil {
			return false, err
		}
		for _, x := range r.Data.List {
			q.Host(x.Domain)
		}
		if r.Code != 0 && len(r.Data.List) == 0 {
			return false, problem(r.Msg)
		}
		return n+1 < int(r.Data.Page.Pages), nil
	})
}

func trickest(ctx context.Context, q *Query) error {
	const size = 50
	return pages(200, func(n int) (bool, error) {
		var r struct{ Results []struct{ Hostname string } }
		address := "https://api.trickest.io/solutions/v1/public/solution/a7cba1f1-df07-4a5c-876a-953f178996be/view?" + query(
			"q", `hostname ~ ".`+q.Domain+`"`, "dataset_id", "a0a49ca9-03bb-45e0-aa9a-ad59082ebdfc", "limit", fmt.Sprint(size), "offset", fmt.Sprint(n*size),
			"select", "hostname", "orderby", "hostname")
		if err := q.get(ctx, address, map[string]string{"Authorization": "Token " + q.key(0)}, &r); err != nil {
			return false, err
		}
		for _, x := range r.Results {
			q.Host(x.Hostname)
		}
		return len(r.Results) == size, nil
	})
}

func redHuntLabs(ctx context.Context, q *Query) error {
	base, err := url.Parse(q.key(1))
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return refuse(Refused, "REDHUNTLABS_API_URL has to start with https://")
	}
	const size = 1000
	return pages(50, func(n int) (bool, error) {
		var r struct {
			Subdomains []string
			Metadata   struct {
				Count number `json:"result_count"`
			}
		}
		base.RawQuery = query("domain", q.Domain, "page", fmt.Sprint(n+1), "page_size", fmt.Sprint(size))
		if err := q.get(ctx, base.String(), map[string]string{"X-BLOBR-KEY": q.key(0)}, &r); err != nil {
			return false, err
		}
		for _, h := range r.Subdomains {
			q.Host(h)
		}
		return (n+1)*size < int(r.Metadata.Count) && len(r.Subdomains) > 0, nil
	})
}

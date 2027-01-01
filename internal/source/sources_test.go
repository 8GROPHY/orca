package source

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// step is a request that a source has to send and the answer it gets.
type step struct {
	want   string // method and address
	header string // one that has to be there, such as "X-Key: key-1"
	body   string
	status int // 0 means 200
	reply  string
	answer http.Header
}

// script plays steps in any order, each once.
type script struct {
	t     *testing.T
	mu    sync.Mutex
	steps []step
}

func (s *script) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body := ""
	if r.Body != nil {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		body = string(data)
	}
	got := r.Method + " " + r.URL.String()
	for i, st := range s.steps {
		name, value, _ := strings.Cut(st.header, ": ")
		if st.want != got || st.body != body || st.header != "" && r.Header.Get(name) != value {
			continue
		}
		s.steps = slices.Delete(s.steps, i, i+1)
		if st.status == 0 {
			st.status = 200
		}
		if st.answer == nil {
			st.answer = http.Header{}
		}
		return &http.Response{StatusCode: st.status, Header: st.answer, Body: io.NopCloser(strings.NewReader(st.reply)), Request: r}, nil
	}
	s.t.Errorf("unexpected request %s\n%v\n%s", got, r.Header, body)
	return nil, io.EOF
}

// keysFor gives every key of the sources a value: key-1, key-2 and so on.
func keysFor(names ...string) *Keys {
	k := &Keys{values: map[string]string{}, origin: map[string]string{}}
	for _, n := range names {
		for i, key := range registry[n].Keys {
			k.values[key.Env] = fmt.Sprintf("key-%d", i+1)
		}
	}
	return k
}

// runner returns a Runner that talks to rt and does not wait.
func runner(t *testing.T, rt http.RoundTripper, cfg Config) *Runner {
	t.Helper()
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.client.http.Transport = rt
	r.client.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	for _, s := range r.states {
		s.limiter.SetLimit(1e9)
	}
	return r
}

// render describes a finding in one line.
func render(f Finding) string {
	if f.Asset == nil {
		return "url " + f.URL
	}
	if f.Asset.Address == "" && f.Asset.Port == 0 {
		return "host " + f.Asset.Host
	}
	return strings.TrimRight(fmt.Sprintf("service %s %s %d %s", f.Asset.Host, f.Asset.Address, f.Asset.Port, f.Asset.Detail), " ")
}

// fixture is one source with what it is told. The answers follow the
// documentation of the service; they were not recorded.
type fixture struct {
	steps []step
	find  []string
	hosts bool // ask for the host alone
	state string
}

func js(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

var from, to = lastYear()

var fixtures = map[string]fixture{
	"wayback": {steps: []step{{want: "GET https://web.archive.org/cdx/search/cdx?collapse=urlkey&fl=original&matchType=domain&output=txt&url=example.com",
		reply: "http://www.example.com:80/a?x=1\nhttp://www.example.com/a?x=1\nhttps://api.example.com/v1\nhttps://example.com.evil.test/\n"}},
		find: []string{"host www.example.com", "url http://www.example.com:80/a?x=1", "host api.example.com", "url https://api.example.com/v1"}},
	"commoncrawl": {steps: []step{
		{want: "GET https://index.commoncrawl.org/collinfo.json", reply: `[{"id":"CC-MAIN-2026-51","cdx-api":"https://index.commoncrawl.org/CC-MAIN-2026-51-index"},
			{"id":"CC-MAIN-2026-47","cdx-api":"https://index.commoncrawl.org/CC-MAIN-2026-47-index"},{"id":"CC-MAIN-2025-51","cdx-api":"https://index.commoncrawl.org/CC-MAIN-2025-51-index"}]`},
		{want: "GET https://index.commoncrawl.org/CC-MAIN-2026-51-index?fl=url&output=json&url=%2A.example.com", reply: `{"url": "https://example.com/new"}` + "\n"},
		{want: "GET https://index.commoncrawl.org/CC-MAIN-2025-51-index?fl=url&output=json&url=%2A.example.com", status: 404, reply: `{"message": "No Captures found for: *.example.com"}`},
	}, find: []string{"host example.com", "url https://example.com/new"}},
	"urlscan": {steps: []step{
		{want: "GET https://urlscan.io/api/v1/search/?q=domain%3Aexample.com&size=100", header: "Api-Key: key-1",
			reply: `{"results":[{"task":{"url":"https://example.com/login","domain":"example.com"},"page":{"url":"https://app.example.com/","domain":"app.example.com","ip":"192.0.2.7"},"sort":[1735689600000,"abc"]}],"total":2,"has_more":true}`},
		{want: "GET https://urlscan.io/api/v1/search/?q=domain%3Aexample.com&search_after=1735689600000%2Cabc&size=100", reply: `{"results":[],"has_more":false}`},
	}, find: []string{"host example.com", "url https://example.com/login", "host app.example.com", "url https://app.example.com/", "service app.example.com 192.0.2.7 0"}},
	"cloudflare": {steps: []step{{want: "GET https://api.cloudflare.com/client/v4/accounts/key-2/urlscanner/v2/search?q=page.domain%3Aexample.com+OR+page.domain%3A%2A.example.com&size=100",
		header: "Authorization: Bearer key-1", reply: `{"results":[{"task":{"url":"http://example.com"},"page":{"url":"https://example.com/home","domain":"example.com","ip":"192.0.2.1"}}]}`}},
		find: []string{"host example.com", "url http://example.com", "url https://example.com/home", "service example.com 192.0.2.1 0"}},
	"scanmalware": {steps: []step{
		{want: "GET https://scanmalware.com/api/v1/search/smql?limit=100&page=1&q=domain%3Aexample.com", reply: `{"results":[{"url":"http://example.com/x","final_url":"https://example.com/x"}]}`},
		{want: "GET https://scanmalware.com/api/v1/search/smql?limit=100&page=1&q=domain%3A%2A.example.com", reply: `{"results":[{"url":"https://cdn.example.com/a.js"}]}`},
		{want: "GET https://scanmalware.com/api/v1/ct/dns/example.com?subdomain_limit=5000", reply: `{"subdomains":["*.example.com","ct.example.com"]}`},
		{want: "GET https://scanmalware.com/api/v1/hosts/example.com?subdomains_only=true", status: 404},
	}, find: []string{"host example.com", "url http://example.com/x", "url https://example.com/x", "host cdn.example.com", "url https://cdn.example.com/a.js", "host ct.example.com"}},
	"bevigil": {steps: []step{
		{want: "GET https://osint.bevigil.com/api/example.com/urls/", header: "X-Access-Token: key-1", reply: `{"domain":"example.com","urls":["https://api.example.com/mobile/v2"]}`},
		{want: "GET https://osint.bevigil.com/api/example.com/subdomains/", header: "X-Access-Token: key-1", reply: `{"domain":"example.com","subdomains":["m.example.com"]}`},
	}, find: []string{"host api.example.com", "url https://api.example.com/mobile/v2", "host m.example.com"}},

	"virustotal": {steps: []step{
		{want: "GET https://www.virustotal.com/vtapi/v2/domain/report?apikey=key-1&domain=example.com", status: 204}, // too fast
		{want: "GET https://www.virustotal.com/vtapi/v2/domain/report?apikey=key-1&domain=example.com",
			reply: js(map[string]any{"response_code": 1, "subdomains": numbered(100), "detected_urls": []any{map[string]any{"url": "http://example.com/bad", "positives": 3}},
				"undetected_urls": []any{[]any{"https://example.com/ok?id=1", "hash", 0, 70, "2026-01-01"}}, "resolutions": []any{map[string]any{"ip_address": "192.0.2.1"}}})},
		{want: "GET https://www.virustotal.com/api/v3/domains/example.com/subdomains?limit=40", header: "X-Apikey: key-1", reply: `{"data":[{"id":"v3.example.com"}],"meta":{"cursor":"c2"}}`},
		{want: "GET https://www.virustotal.com/api/v3/domains/example.com/subdomains?cursor=c2&limit=40", reply: `{"data":[{"id":"last.example.com"}],"meta":{}}`},
	}, find: append([]string{"host example.com", "url http://example.com/bad", "url https://example.com/ok?id=1", "service example.com 192.0.2.1 0", "host v3.example.com", "host last.example.com"}, hostLines(100)...)},
	"otx": {steps: []step{
		{want: "GET https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns", header: "X-Otx-Api-Key: key-1", reply: `{"passive_dns":[{"hostname":"old.example.com","address":"192.0.2.9"},{"hostname":"c.example.com","address":"x.cdn.test"}]}`},
		{want: "GET https://otx.alienvault.com/api/v1/indicators/domain/example.com/url_list?limit=500&page=1", reply: `{"url_list":[{"url":"https://example.com/p1","hostname":"example.com"}],"has_next":true}`},
		{want: "GET https://otx.alienvault.com/api/v1/indicators/domain/example.com/url_list?limit=500&page=2", reply: `{"url_list":[{"url":"https://example.com/p2"}],"has_next":false}`},
	}, find: []string{"host old.example.com", "service old.example.com 192.0.2.9 0", "host c.example.com", "host example.com", "url https://example.com/p1", "url https://example.com/p2"}},
	"urlhaus": {steps: []step{{want: "POST https://urlhaus-api.abuse.ch/v1/host/", header: "Auth-Key: key-1", body: "host=example.com", reply: `{"query_status":"ok","urls":[{"url":"http://example.com/mal.exe"}]}`}},
		find: []string{"host example.com", "url http://example.com/mal.exe"}},
	"hudsonrock": {steps: []step{{want: "GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain=example.com",
		reply: `{"data":{"employees_urls":[{"occurrence":4,"type":"employee","url":"https://vpn.example.com/remote/login"}],"clients_urls":[{"url":"https://shop.example.com/acc•••"}]}}`}},
		find: []string{"host vpn.example.com", "url https://vpn.example.com/remote/login", "host shop.example.com"}},
	"intelx": {steps: []step{
		{want: "POST https://2.intelx.io/phonebook/search", header: "X-Key: key-1", body: intelxBody(3), status: 401},
		{want: "POST https://free.intelx.io/phonebook/search", header: "X-Key: key-1", body: intelxBody(3), reply: `{"id":"s1","status":0}`},
		{want: "GET https://free.intelx.io/phonebook/search/result?id=s1&limit=10000", header: "X-Key: key-1", reply: `{"selectors":null,"status":3}`},
		{want: "GET https://free.intelx.io/phonebook/search/result?id=s1&limit=10000", reply: `{"selectors":[{"selectorvalue":"https://example.com/reset?token=1"}],"status":1}`},
		{want: "POST https://free.intelx.io/phonebook/search", body: intelxBody(1), reply: `{"id":"s2","status":0}`},
		{want: "GET https://free.intelx.io/phonebook/search/result?id=s2&limit=10000", reply: `{"selectors":[{"selectorvalue":"dev.example.com"}],"status":1}`},
	}, find: []string{"host example.com", "url https://example.com/reset?token=1", "host dev.example.com"}},
	"threatbook": {steps: []step{{want: "GET https://api.threatbook.cn/v3/domain/sub_domains?apikey=key-1&resource=example.com", reply: `{"response_code":0,"data":{"sub_domains":{"total":"1","data":["tb.example.com"]}},"verbose_msg":"OK"}`}},
		find: []string{"host tb.example.com"}},

	"github": {steps: []step{{want: "GET https://api.github.com/search/code?page=1&per_page=100&q=%22example.com%22", header: "Authorization: Bearer key-1",
		reply: js(map[string]any{"items": []any{map[string]any{"html_url": "https://github.com/a/b/blob/main/config.js",
			"text_matches": []any{map[string]any{"fragment": `const API = "https://api.example.com/v2/users"; // or example.com.` + "\n" + `next=https%3A%2F%2Flogin.example.com%2Fx, notexample.com, example.com.evil.test`}}}}})}},
		find: []string{"host api.example.com", "url https://api.example.com/v2/users", "host example.com", "host login.example.com"}},
	"gitlab": {steps: []step{{want: "GET https://gitlab.com/api/v4/search?page=1&per_page=100&scope=blobs&search=%22example.com%22", header: "Private-Token: key-1",
		reply: `[{"data":"host: git.example.com\n","project_id":1,"path":"a.yml","ref":"main"}]`}}, find: []string{"host git.example.com"}},
	"brave": {steps: []step{
		{want: "GET https://api.search.brave.com/res/v1/web/search?count=20&offset=0&q=site%3Aexample.com", header: "X-Subscription-Token: key-1", reply: `{"query":{"more_results_available":true},"web":{"results":[{"url":"https://example.com/a"}]}}`},
		{want: "GET https://api.search.brave.com/res/v1/web/search?count=20&offset=1&q=site%3Aexample.com", reply: `{"query":{"more_results_available":false},"web":{"results":[{"url":"https://example.com/b"}]}}`},
	}, find: []string{"host example.com", "url https://example.com/a", "url https://example.com/b"}},
	"serpapi": {steps: []step{
		{want: "GET https://serpapi.com/search.json?api_key=key-1&engine=google&filter=0&q=site%3Aexample.com&start=0", reply: `{"organic_results":[{"link":"https://example.com/a"}],"serpapi_pagination":{"next":"https://serpapi.com/search.json?start=10"}}`},
		{want: "GET https://serpapi.com/search.json?api_key=key-1&engine=google&filter=0&q=site%3Aexample.com&start=10", reply: `{"error":"Google hasn't returned any results for this query."}`},
	}, find: []string{"host example.com", "url https://example.com/a"}},
	"serper": {steps: []step{{want: "POST https://google.serper.dev/search", header: "X-Api-Key: key-1", body: `{"num":100,"page":1,"q":"site:example.com"}`,
		reply: `{"organic":[{"link":"https://example.com/a","sitelinks":[{"link":"https://example.com/b"}]}]}`}}, find: []string{"host example.com", "url https://example.com/a", "url https://example.com/b"}},

	"crtsh": {steps: []step{{want: "GET https://crt.sh/?output=json&q=%25.example.com", reply: `[{"common_name":"example.com","name_value":"*.example.com\nwww.example.com\nadmin@example.com"}]`}},
		find: []string{"host example.com", "host www.example.com"}},
	"certspotter": {steps: []step{
		{want: "GET https://api.certspotter.com/v1/issuances?domain=example.com&expand=dns_names&include_subdomains=true", header: "Authorization: Bearer key-1", reply: `[{"id":"77","dns_names":["cs.example.com"]}]`},
		{want: "GET https://api.certspotter.com/v1/issuances?after=77&domain=example.com&expand=dns_names&include_subdomains=true", reply: `[]`},
	}, find: []string{"host cs.example.com"}},
	"shodanct": {steps: []step{{want: "GET https://ctl.shodan.io/api/v1/domain/example.com/hostnames", reply: `["ctl.example.com"]`}}, find: []string{"host ctl.example.com"}},
	"crtname":  {steps: []step{{want: "GET https://crt.name/v1/search?apex=example.com", header: "Authorization: Bearer key-1", reply: "a.example.com\nb.example.com\n"}}, find: []string{"host a.example.com", "host b.example.com"}},
	"merklemap": {steps: []step{
		{want: "GET https://api.merklemap.com/v1/search?page=0&query=%2A.example.com", header: "Authorization: Bearer key-1", reply: `{"count":2,"results":[{"hostname":"m1.example.com","subject_common_name":"example.com"}]}`},
		{want: "GET https://api.merklemap.com/v1/search?page=1&query=%2A.example.com", reply: `{"count":2,"results":[{"hostname":"m2.example.com"}]}`},
	}, find: []string{"host m1.example.com", "host example.com", "host m2.example.com"}},
	"censys": {steps: []step{
		{want: "POST https://api.platform.censys.io/v3/global/search/query", header: "X-Organization-Id: key-2", body: `{"fields":["cert.names"],"page_size":100,"query":"cert.names: example.com"}`,
			reply: `{"result":{"hits":[{"certificate_v1":{"resource":{"names":["ce.example.com"]}}}],"next_page_token":"t2"}}`},
		{want: "POST https://api.platform.censys.io/v3/global/search/query", header: "Authorization: Bearer key-1", body: `{"fields":["cert.names"],"page_size":100,"page_token":"t2","query":"cert.names: example.com"}`, reply: `{"result":{"hits":[]}}`},
	}, find: []string{"host ce.example.com"}},

	"securitytrails": {steps: []step{{want: "GET https://api.securitytrails.com/v1/domain/example.com/subdomains?children_only=false&include_inactive=true", header: "Apikey: key-1", reply: `{"subdomains":["www","a.b"]}`}},
		find: []string{"host www.example.com", "host a.b.example.com"}},
	"dnsdumpster": {steps: []step{{want: "GET https://api.dnsdumpster.com/domain/example.com", header: "X-Api-Key: key-1",
		reply: `{"a":[{"host":"dd.example.com","ips":[{"ip":"192.0.2.3","asn":"1"}]}],"cname":[],"mx":[{"host":"10 mail.other.test","ips":[]}],"ns":[{"host":"ns1.example.com","ips":[]}],"total_a_recs":1}`}},
		find: []string{"host dd.example.com", "service dd.example.com 192.0.2.3 0", "host ns1.example.com"}},
	"hackertarget": {steps: []step{{want: "GET https://api.hackertarget.com/hostsearch/?apikey=key-1&q=example.com", reply: "ht.example.com,192.0.2.4\n"}},
		find: []string{"host ht.example.com", "service ht.example.com 192.0.2.4 0"}},
	"chaos": {steps: []step{{want: "GET https://dns.projectdiscovery.io/dns/example.com/subdomains", header: "Authorization: key-1", reply: `{"domain":"example.com","subdomains":["ch","*.wild"],"count":2}`}},
		find: []string{"host ch.example.com", "host wild.example.com"}},
	"dnsdb": {steps: []step{
		{want: "GET https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/%2A.example.com?limit=0&offset=0", header: "X-Api-Key: key-1",
			reply: `{"cond":"begin"}` + "\n" + `{"obj":{"rrname":"db.example.com.","rrtype":"A","rdata":["192.0.2.5"]}}` + "\n" + `{"cond":"limited","msg":"Result limit reached"}`},
		{want: "GET https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/%2A.example.com?limit=0&offset=1", reply: `{"cond":"begin"}` + "\n" + `{"obj":{"rrname":"alias.example.com.","rrtype":"CNAME","rdata":"db.example.com."}}` + "\n" + `{"cond":"succeeded"}`},
	}, find: []string{"host db.example.com", "service db.example.com 192.0.2.5 0", "host alias.example.com"}},
	"robtex": {steps: []step{
		{want: "GET https://proapi.robtex.com/pdns/forward/example.com?key=key-1", reply: `{"rrname":"example.com","rrdata":"192.0.2.6","rrtype":"A"}` + "\n" + `{"rrname":"example.com","rrdata":"ns.example.com","rrtype":"NS"}`},
		{want: "GET https://proapi.robtex.com/pdns/reverse/192.0.2.6?key=key-1", reply: `{"rrname":"192.0.2.6","rrdata":"same.example.com","rrtype":"A"}` + "\n" + `{"rrname":"192.0.2.6","rrdata":"stranger.test","rrtype":"A"}`},
	}, find: []string{"host example.com", "service example.com 192.0.2.6 0", "host ns.example.com", "host same.example.com", "service same.example.com 192.0.2.6 0"}},
	"thc": {steps: []step{
		{want: "POST https://ip.thc.org/api/v1/lookup/subdomains", body: `{"domain":"example.com","limit":1000,"page_state":""}`, reply: `{"domains":[{"domain":"t1.example.com"}],"next_page_state":"p2"}`},
		{want: "POST https://ip.thc.org/api/v1/lookup/subdomains", body: `{"domain":"example.com","limit":1000,"page_state":"p2"}`, reply: `{"domains":[{"domain":"t2.example.com"}],"next_page_state":""}`},
	}, find: []string{"host t1.example.com", "host t2.example.com"}},
	"anubis":          {steps: []step{{want: "GET https://anubisdb.com/anubis/subdomains/example.com", reply: `["an.example.com"]`}}, find: []string{"host an.example.com"}},
	"subdomaincenter": {steps: []step{{want: "GET https://api.subdomain.center/?domain=example.com&engine=cuttlefish&limit=10000&offset=0", header: "X-Api-Key: key-1", reply: `["sc.example.com"]`}}, find: []string{"host sc.example.com"}},
	"submd":           {steps: []step{{want: "GET https://api.sub.md/v1/search?apex=example.com", header: "Authorization: Bearer key-1", reply: "sm.example.com\n"}}, find: []string{"host sm.example.com"}},
	"reconeer":        {steps: []step{{want: "GET https://www.reconeer.com/api/domain/example.com", header: "X-Api-Key: key-1", reply: `{"subdomains":[{"subdomain":"re.example.com"}]}`}}, find: []string{"host re.example.com"}},
	"myssl":           {steps: []step{{want: "GET https://myssl.com/api/v1/discover_sub_domain?domain=example.com", reply: `{"code":0,"data":[{"domain":"my.example.com","ip":"192.0.2.1"}]}`}}, find: []string{"host my.example.com"}},
	"whoisxmlapi": {steps: []step{{want: "GET https://subdomains.whoisxmlapi.com/api/v1?apiKey=key-1&domainName=example.com", reply: `{"search":"example.com","result":{"count":1,"records":[{"domain":"wx.example.com","firstSeen":1,"lastSeen":2}]}}`}},
		find: []string{"host wx.example.com"}},
	"c99": {steps: []step{{want: "GET https://api.c99.nl/subdomainfinder?domain=example.com&key=key-1&json", reply: `{"success":true,"subdomains":[{"subdomain":"c9.example.com","ip":"192.0.2.8","cloudflare":false}]}`}},
		find: []string{"host c9.example.com", "service c9.example.com 192.0.2.8 0"}},
	"digitalyama": {steps: []step{{want: "GET https://api.digitalyama.com/subdomain_finder?domain=example.com", header: "X-Api-Key: key-1", reply: `{"count":1,"subdomains":["dy.example.com"]}`}}, find: []string{"host dy.example.com"}},
	"rsecloud": {steps: []step{
		{want: "GET https://api.rsecloud.com/api/v2/subdomains/active/example.com?page=1", header: "X-Api-Key: key-1", reply: `{"data":["r1.example.com"],"total_pages":2}`},
		{want: "GET https://api.rsecloud.com/api/v2/subdomains/active/example.com?page=2", reply: `{"data":["r2.example.com"],"total_pages":2}`},
		{want: "GET https://api.rsecloud.com/api/v2/subdomains/passive/example.com?page=1", reply: `{"data":["r3.example.com"],"total_pages":1}`},
	}, find: []string{"host r1.example.com", "host r2.example.com", "host r3.example.com"}},
	"pugrecon": {steps: []step{{want: "POST https://pugrecon.com/api/v1/domains", header: "Authorization: Bearer key-1", body: `{"domain_name":"example.com"}`, reply: `{"results":[{"name":"pu.example.com"}]}`}}, find: []string{"host pu.example.com"}},
	"profundis": {steps: []step{{want: "POST https://api.profundis.io/api/v2/common/data/subdomains", header: "X-Api-Key: key-1", body: `{"domain":"example.com"}`, reply: "pr.example.com\ndata: p2.example.com\n\n"}},
		find: []string{"host pr.example.com", "host p2.example.com"}},
	"dnsrepo": {steps: []step{{want: "GET https://dnsarchive.net/api/?apikey=key-2&search=example.com", header: "X-Api-Access: key-1", reply: `[{"domain":"dr.example.com."}]`}}, find: []string{"host dr.example.com"}},
	"domainsproject": {steps: []step{{want: "GET https://api.domainsproject.org/api/tld/search?domain=example.com", header: "Authorization: Basic a2V5LTE6a2V5LTI=", reply: `{"domains":["dp.example.com",".example.com"],"error":""}`}},
		find: []string{"host dp.example.com", "host example.com"}},
	"bufferover": {steps: []step{{want: "GET https://tls.bufferover.run/dns?q=.example.com", header: "X-Api-Key: key-1", reply: `{"Meta":{"Errors":[]},"Results":["192.0.2.1,ab12,,bo.example.com"],"FDNS_A":null,"RDNS":null}`}},
		find: []string{"host bo.example.com"}},
	"windvane": {steps: []step{
		{want: "POST https://windvane.lichoin.com/trpc.backendhub.public.WindvaneService/ListSubDomain", header: "X-Api-Key: key-1", body: `{"domain":"example.com","page_request":{"count":1000,"page":1}}`,
			reply: `{"code":0,"msg":"","data":{"list":[{"domain":"w1.example.com"}],"page_response":{"total":"2","count":"1","total_page":"2"}}}`},
		{want: "POST https://windvane.lichoin.com/trpc.backendhub.public.WindvaneService/ListSubDomain", body: `{"domain":"example.com","page_request":{"count":1000,"page":2}}`,
			reply: `{"code":0,"data":{"list":[{"domain":"w2.example.com"}],"page_response":{"total_page":"2"}}}`},
	}, find: []string{"host w1.example.com", "host w2.example.com"}},
	"trickest": {steps: []step{{want: "GET https://api.trickest.io/solutions/v1/public/solution/a7cba1f1-df07-4a5c-876a-953f178996be/view?dataset_id=a0a49ca9-03bb-45e0-aa9a-ad59082ebdfc&limit=50&offset=0&orderby=hostname&q=hostname+~+%22.example.com%22&select=hostname",
		header: "Authorization: Token key-1", reply: `{"results":[{"hostname":"tr.example.com"}]}`}}, find: []string{"host tr.example.com"}},
	"redhuntlabs": {steps: []step{{want: "GET https://rhl.test/v1?domain=example.com&page=1&page_size=1000", header: "X-Blobr-Key: key-1", reply: `{"subdomains":["rh.example.com"],"metadata":{"result_count":1,"page_size":1000,"page_number":1}}`}},
		find: []string{"host rh.example.com"}},

	"shodan": {steps: []step{
		{want: "GET https://api.shodan.io/dns/domain/example.com?key=key-1&page=1", reply: `{"domain":"example.com","subdomains":["www"],"data":[{"subdomain":"","type":"A","value":"192.0.2.1"},{"subdomain":"x","type":"CNAME","value":"y.example.com"}],"more":false}`},
		{want: "GET https://api.shodan.io/shodan/host/search?key=key-1&page=1&query=hostname%3Aexample.com", reply: `{"total":1,"matches":[{"ip_str":"192.0.2.2","port":8443,"hostnames":["sh.example.com","other.test"],"product":"nginx","version":"1.20","http":{"status":200},"ssl":{}}]}`},
	}, find: []string{"host www.example.com", "host example.com", "service example.com 192.0.2.1 0", "host y.example.com", "host sh.example.com", "service sh.example.com 192.0.2.2 8443 nginx 1.20", "url https://sh.example.com:8443/"}},
	"fofa": {steps: []step{{want: "GET https://fofa.info/api/v1/search/all?email=key-2&fields=host%2Cip%2Cport%2Cprotocol&key=key-1&page=1&qbase64=ZG9tYWluPSJleGFtcGxlLmNvbSI%3D&size=500",
		reply: `{"error":false,"size":2,"results":[["https://fo.example.com","192.0.2.1","443","https"],["ftp.example.com:21","192.0.2.1","21","ftp"]]}`}},
		find: []string{"host fo.example.com", "service fo.example.com 192.0.2.1 443 https", "url https://fo.example.com:443/", "host ftp.example.com", "service ftp.example.com 192.0.2.1 21 ftp"}},
	"zoomeye": {steps: []step{{want: "POST https://api.zoomeye.ai/v2/search", header: "Api-Key: key-1", body: `{"fields":"ip,port,domain,url","page":1,"pagesize":100,"qbase64":"ZG9tYWluPSJleGFtcGxlLmNvbSI=","sub_type":"web"}`,
		reply: `{"code":60000,"message":"success","total":1,"data":[{"ip":"192.0.2.1","port":8080,"domain":"zo.example.com","url":"http://zo.example.com:8080"}]}`}},
		find: []string{"host zo.example.com", "service zo.example.com 192.0.2.1 8080", "url http://zo.example.com:8080"}},
	"netlas": {steps: []step{
		{want: "GET https://app.netlas.io/api/domains/?q=domain%3Aexample.com+OR+domain%3A%2A.example.com&start=0", header: "Authorization: Bearer key-1", reply: `{"items":[{"data":{"domain":"ne.example.com","a":["192.0.2.1"]}}]}`},
		{want: "GET https://app.netlas.io/api/responses/?q=host%3Aexample.com+OR+host%3A%2A.example.com&start=0", reply: `{"items":[{"data":{"uri":"https://ne.example.com:443/login","host":"ne.example.com","ip":"192.0.2.1","port":443,"protocol":"https"}}]}`},
	}, find: []string{"host ne.example.com", "service ne.example.com 192.0.2.1 0", "service ne.example.com 192.0.2.1 443 https", "url https://ne.example.com:443/login"}},
	"criminalip": {steps: []step{{want: "GET https://api.criminalip.io/v1/banner/search?offset=0&query=hostname%3A+example.com", header: "X-Api-Key: key-1", reply: `{"status":200,"data":{"count":1,"result":[{"ip_address":"192.0.2.1","open_port_no":443,"hostname":"ci.example.com"}]}}`}},
		find: []string{"host ci.example.com", "service ci.example.com 192.0.2.1 443", "url https://ci.example.com:443/"}},
	"hunterhow": {steps: []step{{want: "GET https://api.hunter.how/search?api-key=key-1&end_time=" + to + "&page=1&page_size=100&query=ZG9tYWluLnN1ZmZpeD09ImV4YW1wbGUuY29tIg%3D%3D&start_time=" + from,
		reply: `{"code":200,"message":"success","data":{"total":1,"list":[{"domain":"hh.example.com","ip":"192.0.2.1","port":22}]}}`}}, find: []string{"host hh.example.com", "service hh.example.com 192.0.2.1 22"}},
	"qianxin": {steps: []step{{want: "GET https://hunter.qianxin.com/openApi/search?api-key=key-1&end_time=" + to + "&is_web=3&page=1&page_size=100&search=ZG9tYWluLnN1ZmZpeD0iZXhhbXBsZS5jb20i&start_time=" + from,
		reply: `{"code":200,"message":"success","data":{"total":1,"arr":[{"url":"http://qx.example.com","ip":"192.0.2.1","port":80,"domain":"qx.example.com","protocol":"http"}]}}`}},
		find: []string{"host qx.example.com", "service qx.example.com 192.0.2.1 80 http", "url http://qx.example.com"}},
	"quake": {steps: []step{{want: "POST https://quake.360.net/api/v3/search/quake_service", header: "X-Quaketoken: key-1", body: `{"include":["service.http.host"],"latest":true,"query":"domain: example.com","size":500,"start":0}`,
		reply: `{"code":0,"message":"Successful.","data":[{"service":{"http":{"host":"qu.example.com"}}},{"service":{"http":{"host":"暂无权限"}}}],"meta":{"pagination":{"total":2}}}`}}, find: []string{"host qu.example.com"}},
	"onyphe": {steps: []step{{want: "GET https://www.onyphe.io/api/v2/search/?page=1&q=category%3Aresolver+domain%3Aexample.com&size=1000", header: "Authorization: bearer key-1",
		reply: `{"error":0,"max_page":"1","results":[{"ip":"192.0.2.1","subdomains":["on.example.com"],"hostname":["h.example.com"],"forward":"f.example.com"}]}`}},
		find: []string{"host on.example.com", "host h.example.com", "service h.example.com 192.0.2.1 0", "host f.example.com", "service f.example.com 192.0.2.1 0"}},
	"leakix": {steps: []step{
		{want: "GET https://leakix.net/api/subdomains/example.com", header: "Api-Key: key-1", reply: `[{"subdomain":"lx.example.com","distinct_ips":1,"last_seen":"2026-12-01T00:00:00Z"}]`},
		{want: "GET https://leakix.net/domain/example.com", header: "Accept: application/json", reply: `{"Services":[{"host":"lx.example.com","ip":"192.0.2.1","port":"8443","protocol":"https"}],"Leaks":null}`},
	}, find: []string{"host lx.example.com", "service lx.example.com 192.0.2.1 8443 https", "url https://lx.example.com:8443/"}},
	"fullhunt": {steps: []step{
		{want: "GET https://fullhunt.io/api/v1/domain/example.com/subdomains", header: "X-Api-Key: key-1", reply: `{"domain":"example.com","hosts":["fh.example.com"],"message":"","status":200}`},
		{want: "GET https://fullhunt.io/api/v1/domain/example.com/details", reply: `{"hosts":[{"host":"fh.example.com","ip_address":"192.0.2.1","network_ports":[80,22]}]}`},
	}, find: []string{"host fh.example.com", "service fh.example.com 192.0.2.1 0", "service fh.example.com 192.0.2.1 80", "url http://fh.example.com:80/", "service fh.example.com 192.0.2.1 22"}},
	"odin": {steps: []step{
		{want: "POST https://api.odin.io/v1/domain/subdomain/search", header: "X-Api-Key: key-1", body: `{"domain":"example.com","limit":1000}`, reply: `{"data":["o1.example.com"],"pagination":{"last":[1.5,2],"total":2}}`},
		{want: "POST https://api.odin.io/v1/domain/subdomain/search", body: `{"domain":"example.com","limit":1000,"start":[1.5,2]}`, reply: `{"data":["o2.example.com"],"pagination":{"last":[3],"total":2}}`},
	}, find: []string{"host o1.example.com", "host o2.example.com"}},
	"driftnet": {steps: []step{
		{want: "GET https://api.driftnet.io/v1/ct/log?field=host:example.com&summarize=host&summary_context=cert-dns-name&summary_limit=10000", header: "Authorization: Bearer key-1", reply: `{"summary":{"other":0,"values":{"dn.example.com":3}}}`},
		{want: "GET https://api.driftnet.io/v1/scan/protocols?field=host:example.com&summarize=host&summary_context=cert-dns-name&summary_limit=10000", status: 204},
		{want: "GET https://api.driftnet.io/v1/scan/domains?field=host:example.com&summarize=host&summary_context=cert-dns-name&summary_limit=10000", status: 404},
		{want: "GET https://api.driftnet.io/v1/domain/rdns?host=example.com&summarize=host&summary_context=dns-ptr&summary_limit=10000", reply: `{"summary":{"values":{"ptr.example.com":1}}}`},
	}, find: []string{"host dn.example.com", "host ptr.example.com"}},
	"daydaymap": {steps: []step{{want: "POST https://www.daydaymap.com/api/v1/raymap/search/all", header: "Api-Key: key-1", body: `{"keyword":"ZG9tYWluPSJleGFtcGxlLmNvbSI=","page":1,"page_size":100}`,
		reply: `{"code":200,"msg":"success","data":{"total":1,"list":[{"ip":"192.0.2.1","port":443,"domain":"da.example.com","service":"https"}]}}`}},
		find: []string{"host da.example.com", "service da.example.com 192.0.2.1 443 https", "url https://da.example.com:443/"}},
	"builtwith": {steps: []step{{want: "GET https://api.builtwith.com/v21/api.json?HIDEDL=yes&HIDETEXT=yes&KEY=key-1&LOOKUP=example.com&NOATTR=yes&NOLIVE=yes&NOMETA=yes&NOPII=yes",
		reply: `{"Results":[{"Result":{"Paths":[{"Domain":"example.com","Url":"","SubDomain":"bw"},{"Domain":"example.com","SubDomain":""}]}}],"Errors":[]}`}}, find: []string{"host bw.example.com", "host example.com"}},
}

func intelxBody(target int) string {
	return fmt.Sprintf(`{"maxresults":10000,"media":0,"target":%d,"term":"example.com","timeout":20}`, target)
}

func numbered(n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("n%d.example.com", i))
	}
	return out
}

func hostLines(n int) []string {
	out := numbered(n)
	for i := range out {
		out[i] = "host " + out[i]
	}
	return out
}

// Every source sends the documented requests, signs them, and turns the
// documented answers into findings.
func TestEverySource(t *testing.T) {
	for _, s := range All() {
		t.Run(s.Name, func(t *testing.T) {
			t.Parallel()
			fx, ok := fixtures[s.Name]
			if !ok {
				t.Fatal("no fixture in sources_test.go")
			}
			web := &script{t: t, steps: slices.Clone(fx.steps)}
			keys := keysFor(s.Name)
			if s.Name == "redhuntlabs" {
				keys.values["REDHUNTLABS_API_URL"] = "https://rhl.test/v1"
			}
			r := runner(t, web, Config{Keys: keys})
			var got []string
			stats, err := r.Ask(t.Context(), Question{Domain: "example.com", Subdomains: true, Names: []string{s.Name}}, func(f Finding) error {
				if f.Source != s.Name {
					t.Errorf("finding of %q", f.Source)
				}
				got = append(got, render(f))
				return nil
			})
			if err != nil || len(stats) != 1 {
				t.Fatal(stats, err)
			}
			if stats[0].State != StateAnswered || stats[0].Error != "" {
				t.Errorf("state %s: %s", stats[0].State, stats[0].Error)
			}
			slices.Sort(got)
			want := slices.Sorted(slices.Values(fx.find))
			if !slices.Equal(got, want) {
				t.Errorf("got  %q\nwant %q", got, want)
			}
			for _, st := range web.steps {
				t.Errorf("not asked: %s %s", st.want, st.header)
			}
		})
	}
	for name := range maps.Keys(fixtures) {
		if registry[name] == nil {
			t.Errorf("fixture for unknown source %s", name)
		}
	}
}

// Without subdomains in scope, the archives are asked for the host alone.
func TestHostAlone(t *testing.T) {
	for name, address := range map[string]string{
		"wayback":     "GET https://web.archive.org/cdx/search/cdx?collapse=urlkey&fl=original&matchType=host&output=txt&url=www.example.com",
		"cloudflare":  "GET https://api.cloudflare.com/client/v4/accounts/key-2/urlscanner/v2/search?q=page.domain%3Awww.example.com&size=100",
		"commoncrawl": "GET https://index.commoncrawl.org/x?fl=url&output=json&url=www.example.com%2F%2A",
	} {
		web := &script{t: t, steps: []step{{want: address}}}
		if name == "commoncrawl" {
			web.steps = append(web.steps, step{want: "GET https://index.commoncrawl.org/collinfo.json", reply: `[{"id":"CC-MAIN-2026-51","cdx-api":"https://index.commoncrawl.org/x"}]`})
		}
		r := runner(t, web, Config{Keys: keysFor(name)})
		if _, err := r.Ask(t.Context(), Question{Domain: "www.example.com", Names: []string{name}}, func(Finding) error { return nil }); err != nil {
			t.Error(err)
		}
		if len(web.steps) > 0 {
			t.Errorf("%s: not asked: %v", name, web.steps)
		}
	}
}

// Without a key, Subdomain Center cuts its answer off without saying so.
func TestCappedAnswer(t *testing.T) {
	for n, want := range map[int]string{499: StateAnswered, 500: StatePartial} {
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf("h%d.example.com", i)
		}
		reply, err := json.Marshal(names)
		if err != nil {
			t.Fatal(err)
		}
		r := runner(t, &script{t: t, steps: []step{{want: "GET https://api.subdomain.center/?domain=example.com&engine=cuttlefish", reply: string(reply)}}}, Config{})
		stats, err := r.Ask(t.Context(), Question{Domain: "example.com", Subdomains: true, Names: []string{"subdomaincenter"}}, func(Finding) error { return nil })
		if err != nil || stats[0].State != want || stats[0].Hosts != int64(n) || stats[0].Requests != 1 {
			t.Errorf("%d hosts: %+v, %v", n, stats, err)
		}
	}
}

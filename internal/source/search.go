package source

import (
	"context"
	"fmt"
	"time"
)

func init() {
	register(
		Source{Name: "github", Title: "GitHub code search", Category: Search, Site: "https://github.com/settings/tokens",
			Keys: []Key{{Env: "GITHUB_API_KEY", What: "personal access token without any permission"}}, Finds: "URLs and hosts in public code",
			Note: "about 10 searches per minute, at most 1000 files", Every: 7 * time.Second, run: gitHub},
		Source{Name: "gitlab", Title: "GitLab code search", Category: Search, Site: "https://gitlab.com/-/user_settings/personal_access_tokens",
			Keys: []Key{{Env: "GITLAB_API_KEY", What: "personal access token with the scope read_api"}}, Finds: "URLs and hosts in code",
			Note: "needs a Premium or Ultimate plan", Every: 6 * time.Second, run: gitLab},
		Source{Name: "brave", Title: "Brave Search", Category: Search, Site: "https://api-dashboard.search.brave.com",
			Keys: []Key{{Env: "BRAVE_API_KEY"}}, Finds: "indexed URLs", Note: "up to 10 requests per domain", Every: 1100 * time.Millisecond, run: brave},
		Source{Name: "serpapi", Title: "SerpApi (Google)", Category: Search, Site: "https://serpapi.com/manage-api-key",
			Keys: []Key{{Env: "SERPAPI_API_KEY"}}, Finds: "indexed URLs", Note: "up to 5 searches per domain", Every: time.Second, run: serpAPI},
		Source{Name: "serper", Title: "Serper (Google)", Category: Search, Site: "https://serper.dev/api-keys",
			Keys: []Key{{Env: "SERPER_API_KEY"}}, Finds: "indexed URLs", Note: "up to 3 searches per domain", Every: time.Second, run: serper},
	)
}

func gitHub(ctx context.Context, q *Query) error {
	header := map[string]string{"Authorization": q.bearer(), "Accept": "application/vnd.github.text-match+json", "X-GitHub-Api-Version": "2022-11-28"}
	// GitHub shows no more than 1000 results, so the end is not a problem.
	for page := 1; page <= 10; page++ {
		var r struct {
			Items []struct {
				Page    string                      `json:"html_url"`
				Matches []struct{ Fragment string } `json:"text_matches"`
			}
		}
		if err := q.get(ctx, "https://api.github.com/search/code?"+query("q", `"`+q.Domain+`"`, "per_page", "100", "page", fmt.Sprint(page)), header, &r); err != nil {
			return err
		}
		for _, x := range r.Items {
			for _, m := range x.Matches {
				q.TextOn(x.Page, m.Fragment)
			}
		}
		if len(r.Items) < 100 {
			break
		}
	}
	return nil
}

func gitLab(ctx context.Context, q *Query) error {
	return pages(10, func(n int) (bool, error) {
		var r []struct{ Data string }
		address := "https://gitlab.com/api/v4/search?" + query("scope", "blobs", "search", `"`+q.Domain+`"`, "per_page", "100", "page", fmt.Sprint(n+1))
		if err := q.get(ctx, address, map[string]string{"PRIVATE-TOKEN": q.key(0)}, &r); err != nil {
			return false, err
		}
		for _, x := range r {
			q.Text(x.Data)
		}
		return len(r) == 100, nil
	})
}

func brave(ctx context.Context, q *Query) error {
	for page := range 10 { // the API has no more
		var r struct {
			Query struct {
				More bool `json:"more_results_available"`
			}
			Web struct{ Results []struct{ URL string } }
		}
		address := "https://api.search.brave.com/res/v1/web/search?" + query("q", "site:"+q.Domain, "count", "20", "offset", fmt.Sprint(page))
		if err := q.get(ctx, address, map[string]string{"X-Subscription-Token": q.key(0), "Accept": "application/json"}, &r); err != nil {
			return err
		}
		for _, x := range r.Web.Results {
			q.URL(x.URL)
		}
		if !r.Query.More || len(r.Web.Results) == 0 {
			break
		}
	}
	return nil
}

func serpAPI(ctx context.Context, q *Query) error {
	return pages(5, func(n int) (bool, error) {
		var r struct {
			Error   string
			Organic []struct{ Link string } `json:"organic_results"`
			Pages   struct{ Next string }   `json:"serpapi_pagination"`
		}
		address := "https://serpapi.com/search.json?" + query("engine", "google", "q", "site:"+q.Domain, "filter", "0", "start", fmt.Sprint(10*n), "api_key", q.key(0))
		if err := q.get(ctx, address, nil, &r); err != nil {
			return false, err
		}
		for _, x := range r.Organic {
			q.URL(x.Link)
		}
		// It also uses this field to say that Google has no results.
		return r.Error == "" && r.Pages.Next != "", nil
	})
}

func serper(ctx context.Context, q *Query) error {
	return pages(3, func(n int) (bool, error) {
		var r struct {
			Organic []struct {
				Link      string
				Sitelinks []struct{ Link string }
			}
		}
		err := q.json(ctx, request{url: "https://google.serper.dev/search", header: map[string]string{"X-API-KEY": q.key(0)},
			body: map[string]any{"q": "site:" + q.Domain, "num": 100, "page": n + 1}}, &r)
		if err != nil {
			return false, err
		}
		for _, x := range r.Organic {
			q.URL(x.Link)
			for _, s := range x.Sitelinks {
				q.URL(s.Link)
			}
		}
		return len(r.Organic) >= 10, nil
	})
}

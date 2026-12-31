// Package notify sends messages about changes to a webhook. The only thing
// that leaves the machine is the message, with secrets removed, and only to
// the address that the researcher configured.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/8GROPHY/orca/internal/config"
)

// Formats of a message.
const (
	Slack   = "slack"
	Discord = "discord"
	JSON    = "json" // for a program of your own
)

// The services cut or refuse longer messages.
const (
	maxSlack   = 3500
	maxDiscord = 2000
)

const (
	attempts = 3
	maxWait  = 30 * time.Second
)

// Webhook is where messages go.
type Webhook struct {
	url    string
	format string
	client *http.Client
	pause  time.Duration // before the second attempt
}

// New returns the configured webhook, or nil if there is none.
func New(c config.Notify, getenv func(string) string) (*Webhook, error) {
	if c.URL == "" {
		return nil, nil
	}
	raw, err := config.ExpandEnv(c.URL, getenv)
	if err != nil {
		return nil, fmt.Errorf("notify.url: %w", err)
	}
	// The address is a secret, so no error may show it.
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("notify.url is not a web address")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return nil, errors.New("notify.url must start with https://, except on this machine")
	}
	format := c.Format
	if format == "" {
		format = guess(u)
	}
	if !slices.Contains([]string{Slack, Discord, JSON}, format) {
		return nil, fmt.Errorf("notify.format must be %s, %s or %s, got %q", Slack, Discord, JSON, format)
	}
	return &Webhook{url: raw, format: format, pause: 2 * time.Second, client: &http.Client{
		Timeout: 20 * time.Second,
		// A redirect would send the message to a place that nobody configured.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func loopback(host string) bool {
	a, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && a.IsLoopback()
}

func guess(u *url.URL) string {
	switch host := strings.ToLower(u.Hostname()); {
	case host == "hooks.slack.com":
		return Slack
	case (host == "discord.com" || host == "discordapp.com" || strings.HasSuffix(host, ".discord.com")) && !strings.HasSuffix(u.Path, "/slack"):
		return Discord
	case strings.HasSuffix(u.Path, "/slack"): // Discord and others accept Slack's format there
		return Slack
	}
	return JSON
}

// Message is one message.
type Message struct {
	Title string
	Lines []string
	Data  any // what the format json sends in addition
}

// Send delivers a message. It tries again when the service is busy.
func (w *Webhook) Send(ctx context.Context, m Message) error {
	body, err := json.Marshal(w.payload(m))
	if err != nil {
		return err
	}
	pause := w.pause
	for n := 1; ; n++ {
		wait, err := w.post(ctx, body)
		if err == nil || wait < 0 || n == attempts {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(max(wait, pause), maxWait)):
		}
		pause *= 4
	}
}

// post returns how long to wait before another attempt, or a negative time if
// another attempt makes no sense.
func (w *Webhook) post(ctx context.Context, body []byte) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return -1, errors.New("cannot build the request for notify.url")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "orca")
	res, err := w.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("notification not sent: %w", withoutURL(err))
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16)) // so that the connection can be used again
	if res.StatusCode/100 == 2 {
		return 0, nil
	}
	err = fmt.Errorf("notification not sent: the service answered %d %s", res.StatusCode, http.StatusText(res.StatusCode))
	if res.StatusCode != http.StatusTooManyRequests && res.StatusCode < 500 {
		return -1, err
	}
	seconds, _ := strconv.ParseFloat(res.Header.Get("Retry-After"), 64) // a date counts as no advice
	return time.Duration(seconds * float64(time.Second)), err
}

// withoutURL removes the address, which is a secret, from an error of the HTTP
// client.
func withoutURL(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	var d *net.DNSError
	if errors.As(err, &d) {
		return errors.New("the host of notify.url was not found")
	}
	return err
}

func (w *Webhook) payload(m Message) any {
	switch w.format {
	case Slack:
		// Slack reads these three characters as markup.
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
		// Without the last two, Slack's servers would open the links.
		return map[string]any{"text": "*" + esc.Replace(m.Title) + "*\n" + fit(escaped(m.Lines, esc), maxSlack), "unfurl_links": false, "unfurl_media": false}
	case Discord:
		title := "**" + plain(m.Title) + "**\n"
		var lines []string
		for _, l := range m.Lines {
			lines = append(lines, plain(l))
		}
		return map[string]any{"content": title + fit(lines, maxDiscord-utf8.RuneCountInString(title)),
			// Nothing in a message may notify @everyone.
			"allowed_mentions": map[string]any{"parse": []string{}}, "flags": suppressEmbeds}
	}
	return map[string]any{"title": m.Title, "lines": append([]string{}, m.Lines...), "data": m.Data}
}

// suppressEmbeds keeps Discord from opening the links in a message, which
// would make its servers visit the target.
const suppressEmbeds = 1 << 2

func escaped(lines []string, esc *strings.Replacer) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = esc.Replace(l)
	}
	return out
}

// plain keeps Discord from reading markup in text that comes from a target.
func plain(s string) string {
	return strings.NewReplacer("*", `\*`, "_", `\_`, "~", `\~`, "`", "\\`", "|", `\|`).Replace(s)
}

// fit joins as many lines as max characters hold and says how many are missing.
func fit(lines []string, max int) string {
	const reserve = 30 // for the last line
	var b strings.Builder
	used := 0
	for i, l := range lines {
		n := utf8.RuneCountInString(l) + 1
		if used+n > max-reserve && (i < len(lines)-1 || used+n > max) {
			fmt.Fprintf(&b, "and %d more lines", len(lines)-i)
			break
		}
		used += n
		b.WriteString(l + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

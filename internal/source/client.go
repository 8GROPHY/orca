package source

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpproxy"
	"golang.org/x/time/rate"

	"github.com/8GROPHY/orca/internal/urlx"
)

const (
	maxAttempts   = 3
	maxWait       = time.Minute      // for a service that asks ORCA to come back later
	headerTimeout = 90 * time.Second // some archives search for a long time
	answerTimeout = 3 * time.Minute  // for an answer that is read as a whole
	stallTimeout  = 90 * time.Second // between two pieces of a longer answer
	maxAnswer     = 64 << 20
	maxLine       = 4 << 20
	maxFailures   = 3 // in a row, before a source is left out
)

// Kind says why a source did not answer.
type Kind int

// Kinds of errors.
const (
	Unreachable Kind = iota // no connection, or a failure of the service
	BadKey
	Quota
	RateLimited
	NotFound
	Refused // any other refusal
	Unreadable
)

// Error is the failure of one request. It never holds the address, because
// some services take the key as a part of it.
type Error struct {
	Kind   Kind
	Status int    // of the answer, if there was one
	Text   string // what the service said
}

func (e *Error) Error() string {
	s := map[Kind]string{
		Unreachable: "no answer", BadKey: "the key was refused", Quota: "the quota is used up", RateLimited: "the rate limit is reached",
		NotFound: "nothing known", Refused: "the request was refused", Unreadable: "the answer could not be read",
	}[e.Kind]
	if e.Status != 0 && e.Kind != Unreadable {
		if e.Kind == Unreachable {
			s = "the service failed"
		}
		s += fmt.Sprintf(" (HTTP %d)", e.Status)
	}
	if e.Text != "" {
		s += ": " + e.Text
	}
	return s
}

// refuse reports an error that a service sends with a normal status code.
func refuse(kind Kind, text string) error { return &Error{Kind: kind, Text: text} }

// problem is refuse for services that only send a text.
func problem(text string) error {
	kind, low := Refused, strings.ToLower(text)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(low, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("rate limit", "too many", "too fast", "frequen", "slow down"):
		kind = RateLimited
	case has("quota", "credit", "balance", "insufficient", "limit", "exceed", "points"):
		kind = Quota
	case has("api key", "apikey", "api-key", "token", "unauthorized", "unauthorised", "authenti", "invalid key"):
		kind = BadKey
	}
	return refuse(kind, text)
}

// client sends the requests of all sources.
type client struct {
	http  *http.Client
	agent string
	sleep func(context.Context, time.Duration) error
}

func newClient(agent string, getenv func(string) string) *client {
	proxies := (&httpproxy.Config{
		HTTPProxy: either(getenv, "HTTP_PROXY", "http_proxy"), HTTPSProxy: either(getenv, "HTTPS_PROXY", "https_proxy"),
		NoProxy: either(getenv, "NO_PROXY", "no_proxy"),
	}).ProxyFunc()
	return &client{agent: agent, sleep: sleep, http: &http.Client{
		CheckRedirect: checkRedirect,
		Transport: &http.Transport{
			Proxy:               func(r *http.Request) (*url.URL, error) { return proxies(r.URL) },
			DialContext:         (&net.Dialer{Timeout: 20 * time.Second}).DialContext,
			TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: headerTimeout,
			ForceAttemptHTTP2: true, MaxIdleConns: 64, IdleConnTimeout: 30 * time.Second,
		},
	}}
}

func either(getenv func(string) string, names ...string) string {
	for _, n := range names {
		if v := getenv(n); v != "" {
			return v
		}
	}
	return ""
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// errRedirect marks a redirect that is not followed: Go would send the header
// with the key along.
var errRedirect = errors.New("redirected to another site")

func checkRedirect(to *http.Request, via []*http.Request) error {
	from := via[0].URL
	if len(via) > 5 || to.URL.Scheme != from.Scheme && to.URL.Scheme != "https" ||
		urlx.RegisteredDomain(to.URL.Hostname()) != urlx.RegisteredDomain(from.Hostname()) {
		return errRedirect
	}
	return nil
}

// state is what all queries of a run know about one source.
type state struct {
	limiter *rate.Limiter

	mu       sync.Mutex
	pause    time.Time // set when the service asked for one
	off      error     // why the source is not asked anymore
	failures int
}

// wait blocks until the next request may be sent.
func (s *state) wait(ctx context.Context, c *client) error {
	s.mu.Lock()
	pause := time.Until(s.pause)
	s.mu.Unlock()
	if pause > 0 {
		if err := c.sleep(ctx, pause); err != nil {
			return err
		}
	}
	if err := s.limiter.Wait(ctx); err != nil {
		return cmp.Or(ctx.Err(), context.DeadlineExceeded) // it does not start a wait that is too long
	}
	return nil
}

// hold delays all further requests to the source.
func (s *state) hold(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := time.Now().Add(d); t.After(s.pause) {
		s.pause = t
	}
}

// done records how a source did. After a refusal that another request cannot
// change, or several failures in a row, it is not asked again in this run.
func (s *state) done(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.failures = 0
		return
	}
	s.failures++
	var e *Error
	if errors.As(err, &e) && (e.Kind == BadKey || e.Kind == Quota || e.Kind == RateLimited) || s.failures >= maxFailures {
		s.off = err
	}
}

func (s *state) closed() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.off
}

// request is one question to a service.
type request struct {
	url    string
	header map[string]string
	// body is sent as JSON with POST, or as a form if it is a url.Values.
	body any
	// busy is an unusual status code for a reached rate limit.
	busy int
}

// answer is a successful response.
type answer struct {
	*http.Response
	ctx  context.Context
	stop func()
}

// within ends the connection unless the timer is stopped or reset in time.
func (a *answer) within(d time.Duration) *time.Timer { return time.AfterFunc(d, a.stop) }

// send asks until there is an answer, and lets read use it. Waiting, new
// attempts and refusals are the same for all services.
func (q *Query) send(ctx context.Context, r request, read func(*answer) error) error {
	for attempt := 1; ; attempt++ {
		if err := q.state.wait(ctx, q.client); err != nil {
			return cmp.Or(ctx.Err(), err)
		}
		q.requests.Add(1)
		wait, err := q.attempt(ctx, r, read)
		if err == nil {
			if wait > 0 && wait <= maxWait { // that was the last request for now
				q.state.hold(wait)
			}
			return nil
		}
		var e *Error
		if ctx.Err() != nil || !errors.As(err, &e) {
			return cmp.Or(ctx.Err(), err)
		}
		switch e.Kind {
		case Unreachable:
			wait = max(wait, time.Duration(attempt)*2*time.Second)
		case RateLimited:
			wait = max(wait, time.Duration(attempt)*5*time.Second, 2*q.source.Every)
		default:
			return err
		}
		if attempt == maxAttempts || wait > maxWait {
			return err
		}
		if e.Kind == RateLimited { // it counts for every query of this source
			q.state.hold(wait)
		} else if err := q.client.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func (q *Query) attempt(ctx context.Context, r request, read func(*answer) error) (wait time.Duration, err error) {
	method, kind := http.MethodGet, ""
	var body io.Reader
	switch b := r.body.(type) {
	case nil:
	case url.Values:
		method, kind, body = http.MethodPost, "application/x-www-form-urlencoded", strings.NewReader(b.Encode())
	default:
		data, err := json.Marshal(b)
		if err != nil {
			return 0, err
		}
		method, kind, body = http.MethodPost, "application/json", bytes.NewReader(data)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, r.url, body)
	if err != nil {
		return 0, errors.New("the address of the request is invalid") // the error would show it
	}
	req.Header.Set("User-Agent", q.client.agent)
	req.Header.Set("Accept", "*/*")
	if kind != "" {
		req.Header.Set("Content-Type", kind)
	}
	for name, value := range r.header {
		if value != "" {
			req.Header.Set(name, value)
		}
	}
	res, err := q.client.http.Do(req)
	if err != nil {
		return 0, netError(err)
	}
	defer res.Body.Close()
	if res.StatusCode >= 200 && res.StatusCode < 300 && res.StatusCode != r.busy {
		err := read(&answer{res, ctx, cancel})
		var e *Error
		if err == nil || errors.As(err, &e) {
			return retryAfter(res.Header, time.Now()), err
		}
		return 0, netError(err)
	}
	e := &Error{Status: res.StatusCode, Text: saidText(res)}
	wait = retryAfter(res.Header, time.Now())
	switch code := res.StatusCode; {
	case code == http.StatusTooManyRequests, code == r.busy, code == http.StatusForbidden && (wait > 0 || res.Header.Get("X-RateLimit-Remaining") == "0"):
		e.Kind = RateLimited
	case code == http.StatusPaymentRequired:
		e.Kind = Quota
	case code == http.StatusUnauthorized, code == http.StatusForbidden:
		if e.Kind = BadKey; !q.source.Keyed(q.keys) {
			e.Kind = Refused
		}
	case code == http.StatusNotFound:
		e.Kind = NotFound
	case code >= 500:
		e.Kind = Unreachable
	default:
		e.Kind = Refused
	}
	return wait, e
}

// netError describes a failed connection without the address of the request.
func netError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	text := err.Error()
	var dns *net.DNSError
	var timeout net.Error
	switch {
	case errors.Is(err, errRedirect):
		return &Error{Kind: Refused, Text: errRedirect.Error()}
	case errors.As(err, &dns):
		text = "the name of the service could not be resolved"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.As(err, &timeout) && timeout.Timeout():
		text = "it took too long"
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		text = "the connection was cut off"
	}
	return &Error{Kind: Unreachable, Text: text}
}

// retryAfter returns how long a service wants ORCA to wait, or 0.
func retryAfter(h http.Header, now time.Time) time.Duration {
	seconds := func(s string) time.Duration {
		if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && f > 0 && f < 1e9 {
			return time.Duration(math.Ceil(f*1000)) * time.Millisecond
		}
		return 0
	}
	if v := h.Get("Retry-After"); v != "" {
		if d := seconds(v); d > 0 {
			return d
		}
		if t, err := http.ParseTime(v); err == nil && t.After(now) {
			return t.Sub(now)
		}
	}
	if d, err := time.ParseDuration(h.Get("X-Limited-For")); err == nil && d > 0 { // LeakIX
		return d
	}
	if h.Get("X-Rate-Limit-Remaining") == "0" { // urlscan.io
		if d := seconds(h.Get("X-Rate-Limit-Reset-After")); d > 0 {
			return d
		}
	}
	if h.Get("X-RateLimit-Remaining") == "0" { // GitHub and others: a time
		if t, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil && t > now.Unix() {
			return time.Unix(t, 0).Sub(now)
		}
	}
	return 0
}

// saidText returns the explanation in an error answer, or "".
func saidText(res *http.Response) string {
	data, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10)) // without it, there is just no explanation
	data = bytes.TrimSpace(data)
	var v any
	if json.Unmarshal(data, &v) == nil {
		return said(v, 0)
	}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") && len(data) <= 300 {
		return string(data)
	}
	return ""
}

func said(v any, depth int) string {
	if depth > 4 {
		return ""
	}
	switch v := v.(type) {
	case string:
		return v
	case []any:
		if len(v) > 0 {
			return said(v[0], depth+1)
		}
	case map[string]any:
		for _, k := range []string{"message", "error_message", "error", "errors", "errmsg", "detail", "description", "reason", "msg", "title"} {
			if s := said(v[k], depth+1); s != "" {
				return s
			}
		}
	}
	return ""
}

// get reads a JSON answer into v.
func (q *Query) get(ctx context.Context, address string, header map[string]string, v any) error {
	return q.json(ctx, request{url: address, header: header}, v)
}

// json sends r and reads the JSON answer into v.
func (q *Query) json(ctx context.Context, r request, v any) error {
	data, err := q.body(ctx, r)
	if err != nil || len(data) == 0 { // such as 204 No Content
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return &Error{Kind: Unreadable, Text: unexpected(data)}
	}
	return nil
}

// unexpected describes an answer that is not the expected JSON.
func unexpected(data []byte) string {
	var v any
	switch {
	case json.Unmarshal(data, &v) == nil:
		if s := said(v, 0); s != "" {
			return s
		}
		return "the format is not the expected one"
	case bytes.HasPrefix(data, []byte("<")):
		return "it is a web page"
	}
	return "it is not JSON"
}

// body sends r and returns the whole answer.
func (q *Query) body(ctx context.Context, r request) (data []byte, err error) {
	err = q.send(ctx, r, func(a *answer) (err error) {
		t := a.within(answerTimeout)
		defer t.Stop()
		data, err = io.ReadAll(io.LimitReader(a.Body, maxAnswer+1))
		if err == nil && len(data) > maxAnswer {
			return &Error{Kind: Unreadable, Text: fmt.Sprintf("it is larger than %d MiB", maxAnswer>>20)}
		}
		return err
	})
	return bytes.TrimSpace(data), err
}

// lines sends r and calls fn for every line that is not empty. It can start
// again after a cut-off connection, so fn has to tolerate repetition.
func (q *Query) lines(ctx context.Context, r request, fn func(line []byte) error) error {
	return q.send(ctx, r, func(a *answer) error {
		t := a.within(stallTimeout)
		defer t.Stop()
		sc := bufio.NewScanner(a.Body)
		sc.Buffer(make([]byte, 0, 64<<10), maxLine)
		for sc.Scan() {
			t.Reset(stallTimeout)
			if a.ctx.Err() != nil {
				return a.ctx.Err()
			}
			if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
				if err := fn(line); err != nil {
					return err
				}
			}
		}
		if errors.Is(sc.Err(), bufio.ErrTooLong) {
			return &Error{Kind: Unreadable, Text: "a line is too long"}
		}
		return sc.Err()
	})
}

// items sends r and calls fn for every element of a JSON array, without
// keeping the array. Like lines, it can start again.
func items[T any](ctx context.Context, q *Query, r request, fn func(T)) error {
	return q.send(ctx, r, func(a *answer) error {
		t := a.within(stallTimeout)
		defer t.Stop()
		var head bytes.Buffer
		br := bufio.NewReader(a.Body)
		if first, err := br.Peek(512); len(first) > 0 {
			head.Write(bytes.TrimSpace(first))
		} else if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if head.Len() == 0 || bytes.HasPrefix(head.Bytes(), []byte("null")) {
			return nil
		}
		if head.Bytes()[0] != '[' {
			data, _ := io.ReadAll(io.LimitReader(br, 64<<10))
			return &Error{Kind: Unreadable, Text: unexpected(data)}
		}
		dec := json.NewDecoder(br)
		if _, err := dec.Token(); err != nil {
			return &Error{Kind: Unreadable}
		}
		for dec.More() {
			t.Reset(stallTimeout)
			if a.ctx.Err() != nil {
				return a.ctx.Err()
			}
			var v T
			if err := dec.Decode(&v); err != nil {
				var syntax *json.SyntaxError
				var kind *json.UnmarshalTypeError
				if errors.As(err, &syntax) || errors.As(err, &kind) {
					return &Error{Kind: Unreadable, Text: "the format is not the expected one"}
				}
				return err
			}
			fn(v)
		}
		if _, err := dec.Token(); err != nil {
			return io.ErrUnexpectedEOF
		}
		return nil
	})
}

// number reads a JSON number that some services send as a text.
type number int

func (n *number) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `" `)
	if s == "" || s == "null" {
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err == nil {
		*n = number(f)
	}
	return nil // anything else stands for an unknown number
}

// list reads a JSON array of T, or a single T, or null.
type list[T any] []T

func (l *list[T]) UnmarshalJSON(b []byte) error {
	if b = bytes.TrimSpace(b); len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '[' {
		return json.Unmarshal(b, (*[]T)(l))
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*l = list[T]{v}
	return nil
}

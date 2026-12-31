package proxy

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"hash/maphash"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/8GROPHY/orca/internal/urlx"
)

// sharedPages lets the crawlers of a run share what the target answered. Two
// crawlers open mostly the same pages, and every request counts against the
// rate and the budget of the host. The first one to ask gets the page from the
// target, and the others get the same bytes.
//
// The answers are in a temporary file, so memory does not grow with the size of
// a site: a page takes a few dozen bytes. The file goes away with the gate.
type sharedPages struct {
	limit int64         // size of the file
	wait  time.Duration // see maxSharedWait

	mu      sync.Mutex
	seed    maphash.Seed
	pages   map[uint64]place
	loading map[uint64]*loading
	file    *os.File
	named   bool  // the file still has a name
	size    int64 // of what is in the file or being written to it
	closed  bool
}

// place is where an answer is in the file: a sharedHead and then the body.
type place struct {
	at         int64
	head, body int32
}

// loading is a page that one of the crawlers is getting from the target.
type loading struct {
	sent chan struct{} // closed when the request leaves
	done chan struct{} // closed when the answer is stored, or will not be
}

const (
	// maxShared bounds the temporary file. When it is full, the pages in it
	// stay: a crawler goes through the hosts in the same order as the one
	// before, so it needs the oldest pages first.
	maxShared = 512 << 20
	// maxSharedWait is how long a crawler waits for the answer that another one
	// is getting, before it asks for itself.
	maxSharedWait = 10 * time.Second
)

func newSharedPages() *sharedPages {
	return &sharedPages{limit: maxShared, wait: maxSharedWait, seed: maphash.MakeSeed(), pages: map[uint64]place{}, loading: map[uint64]*loading{}}
}

// sharedHead is what is stored of an answer besides its body, with the parts of
// the request that it may depend on.
type sharedHead struct {
	URL    string
	Status int
	Header http.Header
	Cookie string            // of the request
	Vary   map[string]string // further headers of the request that the answer names
}

// shareable reports whether another crawler that sends this request would get
// the same answer.
func shareable(r *http.Request) bool {
	if r.Method != http.MethodGet || r.ContentLength != 0 {
		return false
	}
	for _, h := range []string{"Range", "Authorization", "If-None-Match", "If-Modified-Since"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	return true
}

// lasting reports whether an answer would be the same a moment later. Refusals
// and errors may be about the crawler or the moment, so each crawler asks for
// itself.
func lasting(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusNotFound, http.StatusGone:
		return !slices.Contains(varies(resp.Header), "*")
	}
	return false
}

// varies lists the headers of a request that an answer depends on.
func varies(h http.Header) []string {
	var out []string
	for _, v := range h.Values("Vary") {
		for name := range strings.SplitSeq(v, ",") {
			if name = http.CanonicalHeaderKey(strings.TrimSpace(name)); name != "" {
				out = append(out, name)
			}
		}
	}
	return out
}

func newSharedHead(u urlx.URL, r *http.Request, resp *http.Response) sharedHead {
	h := sharedHead{URL: u.Normalized, Status: resp.StatusCode, Header: resp.Header, Cookie: r.Header.Get("Cookie")}
	for _, name := range varies(resp.Header) {
		switch name {
		// Crawlers name another browser each time, at random. The encoding and
		// cookies are compared for every answer.
		case "User-Agent", "Accept-Encoding", "Cookie":
			continue
		}
		if h.Vary == nil {
			h.Vary = map[string]string{}
		}
		h.Vary[name] = strings.Join(r.Header.Values(name), ",")
	}
	return h
}

// answers reports whether the stored answer is right for another request.
func (h sharedHead) answers(u urlx.URL, r *http.Request) bool {
	if h.URL != u.Normalized {
		return false
	}
	if enc := h.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") &&
		!strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), strings.ToLower(enc)) {
		return false
	}
	// A page that starts a session belongs to the crawler that got it.
	if h.Cookie != r.Header.Get("Cookie") && (len(h.Header.Values("Set-Cookie")) > 0 || slices.Contains(varies(h.Header), "Cookie")) {
		return false
	}
	for name, v := range h.Vary {
		if strings.Join(r.Header.Values(name), ",") != v {
			return false
		}
	}
	return true
}

// find returns the stored answer to a request. Without one it returns nil, and
// the caller asks the target. If load is not nil, the caller has to end it with
// finish, because other crawlers wait for the same page.
func (s *sharedPages) find(u urlx.URL, r *http.Request) (resp *http.Response, load *loading, err error) {
	key := maphash.String(s.seed, u.Normalized)
	var timeout <-chan time.Time
	for {
		s.mu.Lock()
		p, stored := s.pages[key]
		other := s.loading[key]
		if !stored && other == nil && !s.closed {
			load = &loading{sent: make(chan struct{}), done: make(chan struct{})}
			s.loading[key] = load
		}
		file := s.file
		s.mu.Unlock()
		switch {
		case stored:
			return read(file, p, u, r), nil, nil
		case other == nil:
			return nil, load, nil
		}
		select {
		case <-other.sent:
			if timeout == nil {
				t := time.NewTimer(s.wait)
				defer t.Stop()
				timeout = t.C
			}
			select {
			case <-other.done:
			case <-timeout:
				return nil, nil, nil
			case <-r.Context().Done():
				return nil, nil, context.Cause(r.Context())
			}
		case <-other.done:
		case <-r.Context().Done():
			return nil, nil, context.Cause(r.Context())
		}
	}
}

// read returns a stored answer, or nil if it is not right for the request or
// cannot be read.
func read(file *os.File, p place, u urlx.URL, r *http.Request) *http.Response {
	var h sharedHead
	if err := gob.NewDecoder(io.NewSectionReader(file, p.at, int64(p.head))).Decode(&h); err != nil || !h.answers(u, r) {
		return nil
	}
	return &http.Response{StatusCode: h.Status, Header: h.Header, ContentLength: int64(p.body), Request: r,
		Body: sharedBody{io.NewSectionReader(file, p.at+int64(p.head), int64(p.body))}}
}

// sharedBody is the body of an answer that another crawler received.
type sharedBody struct{ io.Reader }

func (sharedBody) Close() error { return nil }

// finish ends the loading of a page. head is nil if it cannot be shared.
func (s *sharedPages) finish(u urlx.URL, load *loading, head *sharedHead, body []byte) {
	key := maphash.String(s.seed, u.Normalized)
	var p place
	stored := false
	if head != nil {
		p, stored = s.write(head, body)
	}
	s.mu.Lock()
	if stored {
		s.pages[key] = p
	}
	delete(s.loading, key)
	s.mu.Unlock()
	close(load.done)
}

// write appends an answer to the file. An answer that cannot be written is not
// shared; nothing else depends on it.
func (s *sharedPages) write(head *sharedHead, body []byte) (place, bool) {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(head); err != nil {
		return place{}, false
	}
	p := place{head: int32(b.Len()), body: int32(len(body))}
	total := int64(b.Len() + len(body))
	s.mu.Lock()
	if s.file == nil && !s.closed {
		var err error
		if s.file, err = os.CreateTemp("", "orca-pages-"); err != nil {
			s.file, s.closed = nil, true // no place for it: every crawler asks for itself
		} else {
			// Without a name, the file disappears even if ORCA is killed. Windows
			// does not allow that, so close removes it there.
			s.named = os.Remove(s.file.Name()) != nil
		}
	}
	if s.closed || s.size+total > s.limit {
		s.mu.Unlock()
		return place{}, false
	}
	p.at = s.size
	s.size += total
	file := s.file
	s.mu.Unlock()
	if _, err := file.WriteAt(b.Bytes(), p.at); err != nil {
		return place{}, false
	}
	_, err := file.WriteAt(body, p.at+int64(p.head))
	return p, err == nil
}

// close removes the file.
func (s *sharedPages) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	clear(s.pages)
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	if s.named {
		err = errors.Join(err, os.Remove(s.file.Name()))
	}
	s.file = nil
	return err
}

// loadingBody is the body of an answer that other crawlers wait for. Whoever
// reads it calls share with the complete body. Closing it before means that
// there is none.
type loadingBody struct {
	io.ReadCloser
	once sync.Once
	end  func(body []byte, complete bool)
}

func (b *loadingBody) share(body []byte) { b.once.Do(func() { b.end(body, true) }) }

func (b *loadingBody) Close() error {
	b.once.Do(func() { b.end(nil, false) })
	return b.ReadCloser.Close()
}

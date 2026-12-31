package intel

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/orca/internal/model"
)

// A run is read in batches by several goroutines. The caller must not notice:
// everything comes in order, one after the other, and an endpoint with more
// URLs than a batch is still one endpoint.
func TestRunsAreReadInOrder(t *testing.T) {
	f := newFixture(t)
	var lines, want []string
	add := func(path string, variants int) {
		for i := range variants {
			u := fmt.Sprintf("https://example.com/%s?n=%04d", path, i)
			lines, want = append(lines, u+" katana 200 h"), append(want, u)
		}
		want = append(want, fmt.Sprintf("%s has %d", path, variants))
	}
	for i := range 200 {
		add(fmt.Sprintf("a%03d", i), 1+i%3)
	}
	add("b", 3*batchSize+7)
	add("c", batchSize)
	slices.Reverse(lines) // the store sorts them
	r := Reader{Store: f.store, Job: f.run(model.JobCompleted, nil, lines...)}

	var got []string
	endpoint := func(e *Endpoint) error {
		got = append(got, fmt.Sprintf("%s has %d", strings.TrimPrefix(e.Key, "https://example.com/"), e.Variants))
		return nil
	}
	err := EachPrepared(t.Context(), &r, func(u model.URLRecord) string { return u.URL.Normalized }, func(u model.URLRecord, prepared string) error {
		if prepared != u.URL.Normalized {
			t.Errorf("%s got what was prepared for %s", u.URL.Normalized, prepared)
		}
		got = append(got, prepared)
		return nil
	}, endpoint)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%d results in another order or with gaps, want %d (%v)", len(got), len(want), err)
	}

	// It stops at the first error, wherever that comes from.
	stop := errors.New("stop")
	n := 0
	err = r.Each(t.Context(), func(model.URLRecord) error {
		if n++; n == 100 {
			return stop
		}
		return nil
	}, nil)
	if !errors.Is(err, stop) || n != 100 {
		t.Errorf("read %d URLs after the error, %v", n-100, err)
	}
	n = 0
	for e, err := range r.Endpoints(t.Context()) {
		if n++; err != nil || e == nil {
			t.Fatal(err)
		}
		if n == 5 {
			break
		}
	}
	f.store.Close()
	if err := r.Each(t.Context(), nil, endpoint); err == nil {
		t.Error("no error from a closed database")
	}
}

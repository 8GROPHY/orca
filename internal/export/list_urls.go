package export

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/8GROPHY/orca/internal/analyze"
	"github.com/8GROPHY/orca/internal/intel"
	"github.com/8GROPHY/orca/internal/model"
)

// URLOptions say how URLs are printed.
type URLOptions struct {
	Endpoints      bool // print addresses without their query
	JSON           bool // one object per line
	IncludeSecrets bool
}

// URLs prints the URLs that a reader selects, one per line.
func URLs(ctx context.Context, in *intel.Reader, o URLOptions, out io.Writer) error {
	f := &file{w: bufio.NewWriter(out), seen: map[string]struct{}{}}
	var err error
	if o.Endpoints {
		err = in.Each(ctx, nil, func(e *intel.Endpoint) error {
			if !e.Reported {
				return nil
			}
			if o.JSON {
				return f.json(NewEndpoint(e, !o.IncludeSecrets))
			}
			key := e.Key
			if !o.IncludeSecrets {
				key = analyze.Display(key)
			}
			return f.uniqueLine(e.URL.Host, key)
		})
	} else {
		err = in.Each(ctx, func(r model.URLRecord) error {
			rec := newRecord(r, !o.IncludeSecrets)
			if o.JSON {
				return f.json(rec)
			}
			return f.uniqueLine(rec.endpointKey, rec.URL)
		}, nil)
	}
	return errors.Join(err, f.w.Flush())
}

// Top returns the endpoints with the highest scores.
func Top(ctx context.Context, in *intel.Reader, limit int) ([]*Endpoint, error) {
	top := intel.Top[*Endpoint]{Limit: limit}
	err := in.Each(ctx, nil, func(e *intel.Endpoint) error {
		top.Add(e.Score, e.Key, NewEndpoint(e, true))
		return nil
	})
	return top.List(), err
}

// Routes returns what code, forms and API descriptions name.
func Routes(ctx context.Context, in *intel.Reader, includeSecrets bool) ([]model.Route, error) {
	routes, err := in.Store.Routes(ctx, in.Job.Seq, in.Filter.Filter)
	if err != nil {
		return nil, fmt.Errorf("read routes: %w", err)
	}
	if !includeSecrets {
		for i := range routes {
			routes[i].Target, routes[i].Page = analyze.Display(routes[i].Target), analyze.Display(routes[i].Page)
		}
	}
	return routes, nil
}

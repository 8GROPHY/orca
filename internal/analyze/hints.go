package analyze

import (
	"cmp"
	"strings"
)

// span is a part of the content, from start up to end.
type span struct{ start, end int }

// How far around a hint a rule looks unless it says otherwise. Addresses and
// tokens are shorter than this.
const defaultBefore, defaultAfter = 300, 400

// maxSpan is how far apart the hints of one span may start. A search can read a span to its end for
// every match, so a page that is full of hints would otherwise take minutes.
const maxSpan = 4 << 10

// widen adds the surroundings of a hint to spans. Hints must come in the order
// of the text, which has size bytes. Spans overlap only when one is full.
func (r *Rule) widen(spans []span, start, end, size int) []span {
	s := span{max(0, start-cmp.Or(r.before, defaultBefore)), min(size, end+cmp.Or(r.after, defaultAfter))}
	if n := len(spans); n > 0 && s.start <= spans[n-1].end && s.start-spans[n-1].start <= maxSpan {
		spans[n-1].end = max(spans[n-1].end, s.end)
		return spans
	}
	return append(spans, s)
}

// hintIndex finds the hints of all rules in one pass over the content. There
// are several hundred, so looking for them one by one would take most of the
// time.
type hintIndex struct {
	// buckets has the hints by their first two bytes, and number has the
	// position of a bucket, or 0 if no hint starts like that.
	number  [1 << 16]uint16
	buckets [][]hint
}

type hint struct {
	text   string
	folded string
	exact  bool // the case matters
	rule   int  // position in contentRules
}

var hints = indexHints(contentRules)

func indexHints(rules []*Rule) *hintIndex {
	x := &hintIndex{buckets: make([][]hint, 1)}
	add := func(first, second byte, h hint) {
		n := &x.number[uint16(first)<<8|uint16(second)]
		if *n == 0 {
			*n = uint16(len(x.buckets))
			x.buckets = append(x.buckets, nil)
		}
		x.buckets[*n] = append(x.buckets[*n], h)
	}
	for i, r := range rules {
		for _, text := range r.hints {
			h := hint{text: text, folded: strings.ToLower(text), exact: r.caseSensitive, rule: i}
			if len(text) > 1 {
				add(h.folded[0], h.folded[1], h)
				continue
			}
			for second := range 1 << 8 {
				add(h.folded[0], byte(second), h)
			}
		}
	}
	return x
}

// spans returns the parts of the content to which each rule applies. folded is
// the same content in lower case.
func (x *hintIndex) spans(body, folded []byte) [][]span {
	out := make([][]span, len(contentRules))
	for i := 0; i+1 < len(folded); i++ {
		n := x.number[uint16(folded[i])<<8|uint16(folded[i+1])]
		if n == 0 {
			continue
		}
		for _, h := range x.buckets[n] {
			end := i + len(h.text)
			if end > len(folded) || string(folded[i:end]) != h.folded || h.exact && string(body[i:end]) != h.text {
				continue
			}
			out[h.rule] = contentRules[h.rule].widen(out[h.rule], i, end, len(body))
		}
	}
	return out
}

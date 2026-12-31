package export

import (
	"encoding/csv"
	"errors"
	"path/filepath"
	"slices"

	"github.com/8GROPHY/orca/internal/report"
)

// list writes the same records as lines of text, JSON Lines, a JSON array and
// CSV rows, whichever of them are selected.
type list struct {
	txt, jsonl, array, csvFile *file
	csv                        *csv.Writer
	n                          int
}

func newList(dir, name string, formats, header []string) (*list, error) {
	l := &list{}
	var errs []error
	open := func(format string) *file {
		if !slices.Contains(formats, format) {
			return nil
		}
		f, err := create(filepath.Join(dir, name+"."+format))
		errs = append(errs, err)
		return f
	}
	l.txt, l.jsonl, l.array, l.csvFile = open("txt"), open("jsonl"), open("json"), open("csv")
	if err := errors.Join(errs...); err != nil {
		return nil, errors.Join(err, l.closeFiles())
	}
	if l.csvFile != nil {
		l.csv = csv.NewWriter(l.csvFile.w)
		return l, l.csv.Write(header)
	}
	return l, nil
}

// add writes one record: v as JSON, line as text unless it repeats an earlier
// line with the same key, and cells as a CSV row.
func (l *list) add(v any, key, line string, cells func() []string) error {
	var errs []error
	if l.txt != nil {
		errs = append(errs, l.txt.uniqueLine(key, line))
	}
	if l.jsonl != nil {
		errs = append(errs, l.jsonl.json(v))
	}
	if l.array != nil {
		sep := ",\n"
		if l.n == 0 {
			sep = "[\n"
		}
		_, err := l.array.w.WriteString(sep)
		b, jerr := marshal(v)
		_, werr := l.array.w.Write(b)
		errs = append(errs, err, jerr, werr)
	}
	if l.csv != nil {
		errs = append(errs, l.csv.Write(report.Row(cells()...)))
	}
	l.n++
	return errors.Join(errs...)
}

func (l *list) close() error {
	var errs []error
	if l.array != nil {
		end := "\n]\n"
		if l.n == 0 {
			end = "[]\n"
		}
		_, err := l.array.w.WriteString(end)
		errs = append(errs, err)
	}
	if l.csv != nil {
		l.csv.Flush()
		errs = append(errs, l.csv.Error())
	}
	return errors.Join(append(errs, l.closeFiles())...)
}

func (l *list) closeFiles() error {
	var errs []error
	for _, f := range []*file{l.txt, l.jsonl, l.array, l.csvFile} {
		if f != nil {
			errs = append(errs, f.close())
		}
	}
	return errors.Join(errs...)
}

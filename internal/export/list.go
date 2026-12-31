package export

import (
	"bytes"
	"encoding/csv"
	"errors"
	"path/filepath"
	"slices"

	"github.com/8GROPHY/orca/internal/report"
)

// list writes the same records as lines of text, JSON Lines, a JSON array and
// CSV rows, whichever of them are selected.
type list struct {
	formats                    []string
	txt, jsonl, array, csvFile *file
	n                          int
}

// line is a record in every selected format.
type line struct {
	key, text string // the text is left out if it repeats an earlier one with the same key
	json, csv []byte
}

// newLine encodes v as JSON and cells as a CSV row, if the formats ask for it.
func newLine(formats []string, v any, key, text string, cells func() []string) (line, error) {
	l := line{key: key, text: text}
	var err error
	if slices.Contains(formats, "json") || slices.Contains(formats, "jsonl") {
		l.json, err = marshal(v)
	}
	if slices.Contains(formats, "csv") {
		l.csv = csvRow(report.Row(cells()...))
	}
	return l, err
}

func csvRow(cells []string) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write(cells) // a buffer takes everything
	w.Flush()
	return b.Bytes()
}

func newList(dir, name string, formats, header []string) (*list, error) {
	l := &list{formats: formats}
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
		_, err := l.csvFile.w.Write(csvRow(header))
		return l, err
	}
	return l, nil
}

// add writes one record; see newLine.
func (l *list) add(v any, key, text string, cells func() []string) error {
	rec, err := newLine(l.formats, v, key, text, cells)
	if err != nil {
		return err
	}
	return l.write(rec)
}

func (l *list) write(rec line) error {
	var errs []error
	if l.txt != nil {
		errs = append(errs, l.txt.uniqueLine(rec.key, rec.text))
	}
	if l.jsonl != nil {
		_, err := l.jsonl.w.Write(rec.json)
		errs = append(errs, err, l.jsonl.w.WriteByte('\n'))
	}
	if l.array != nil {
		sep := ",\n"
		if l.n == 0 {
			sep = "[\n"
		}
		_, err := l.array.w.WriteString(sep)
		_, werr := l.array.w.Write(rec.json)
		errs = append(errs, err, werr)
	}
	if l.csvFile != nil {
		_, err := l.csvFile.w.Write(rec.csv)
		errs = append(errs, err)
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

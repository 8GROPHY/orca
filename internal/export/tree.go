package export

import (
	"bufio"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/8GROPHY/orca/internal/config"
	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/store"
	"github.com/8GROPHY/orca/internal/urlx"
)

// pathTree is the logical path tree of one host. Memory is bounded by the
// host with the most distinct paths, not by the run.
type pathTree struct{ root *node }

// maxTreeDepth stops crawler traps from producing enormous trees. Deeper
// segments stay together in the last node.
const maxTreeDepth = 64

type node struct {
	name     string
	kind     string
	urls     int
	params   map[string]bool
	children map[string]*node
}

func newPathTree(host string) *pathTree { return &pathTree{&node{name: host, kind: "host"}} }

func (n *node) child(name, kind string) *node {
	if c := n.children[name]; c != nil {
		return c
	}
	if n.children == nil {
		n.children = map[string]*node{}
	}
	c := &node{name: name, kind: kind}
	n.children[name] = c
	return c
}

func (t *pathTree) add(u urlx.URL) {
	n := t.root
	if !u.DefaultPort() {
		n = n.child(":"+strconv.Itoa(u.Port), "port") // ":" cannot start a segment node's key below
	}
	if path := strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/"); path != "" {
		for _, seg := range strings.SplitN(path, "/", maxTreeDepth) {
			n = n.child("/"+seg, "path")
		}
	}
	n.urls++
	for _, p := range u.ParamNames() {
		if n.params == nil {
			n.params = map[string]bool{}
		}
		n.params[p] = true
	}
}

func (n *node) label() string {
	name := strings.TrimPrefix(n.name, "/")
	if name == "" {
		name = "(empty)"
	}
	if len(n.params) > 0 {
		name += " ?" + strings.Join(slices.Sorted(maps.Keys(n.params)), "&")
	}
	return name
}

func (n *node) text(w *bufio.Writer, prefix string) {
	keys := slices.Sorted(maps.Keys(n.children))
	for i, k := range keys {
		branch, next := "├── ", "│   "
		if i == len(keys)-1 {
			branch, next = "└── ", "    "
		}
		c := n.children[k]
		w.WriteString(prefix + branch + c.label() + "\n") // errors surface at Flush
		c.text(w, prefix+next)
	}
}

type jsonNode struct {
	Name     string      `json:"name"`
	Type     string      `json:"type"`
	URLs     int         `json:"urls"`
	Params   []string    `json:"params,omitempty"`
	Children []*jsonNode `json:"children,omitempty"`
}

func (n *node) json() *jsonNode {
	out := &jsonNode{Name: strings.TrimPrefix(n.name, "/"), Type: n.kind, URLs: n.urls, Params: slices.Sorted(maps.Keys(n.params))}
	for _, k := range slices.Sorted(maps.Keys(n.children)) {
		out.Children = append(out.Children, n.children[k].json())
	}
	return out
}

// spool writes path.txt and path.json for later composition.
func (t *pathTree) spool(path string) error {
	txt, err := create(path + ".txt")
	if err != nil {
		return err
	}
	_, werr := txt.w.WriteString(t.root.label() + "\n")
	t.root.text(txt.w, "")
	if err := errors.Join(werr, txt.close()); err != nil {
		return err
	}
	js, err := create(path + ".json")
	if err != nil {
		return err
	}
	return errors.Join(js.json(t.root.json()), js.close())
}

// treeRef points at a spooled host tree.
type treeRef struct{ domain, file string }

// writeTrees composes the domain and run trees from the host trees.
func (w *writer) writeTrees(rootName, allDir string) error {
	if w.o.Layout == config.LayoutTree {
		for start := 0; start < len(w.trees); {
			end := start
			for end < len(w.trees) && w.trees[end].domain == w.trees[start].domain {
				end++
			}
			d := w.trees[start].domain
			if err := w.emitTree(filepath.Join(w.root, safeName(d), "_all"), d, "domain", w.trees[start:end]); err != nil {
				return err
			}
			start = end
		}
	}
	return w.emitTree(allDir, rootName, "run", w.trees)
}

func (w *writer) emitTree(dir, name, kind string, refs []treeRef) error {
	if slices.Contains(w.o.Formats, "txt") {
		f, err := create(filepath.Join(dir, "urls.tree.txt"))
		if err != nil {
			return err
		}
		if err := errors.Join(composeText(f.w, name, kind, refs), f.close()); err != nil {
			return err
		}
	}
	if slices.Contains(w.o.Formats, "jsonl") || slices.Contains(w.o.Formats, "json") {
		f, err := create(filepath.Join(dir, "urls.tree.json"))
		if err != nil {
			return err
		}
		return errors.Join(composeJSON(f.w, name, kind, refs), f.close())
	}
	return nil
}

func composeText(w *bufio.Writer, name, kind string, refs []treeRef) error {
	switch kind {
	case "": // a single host
		return copyLines(w, refs[0].file+".txt", "", "")
	case "domain":
		w.WriteString(name + "\n")
		return composeHosts(w, "", refs)
	}
	w.WriteString(name + "\n")
	for start := 0; start < len(refs); {
		end := start
		for end < len(refs) && refs[end].domain == refs[start].domain {
			end++
		}
		branch, next := "├── ", "│   "
		if end == len(refs) {
			branch, next = "└── ", "    "
		}
		w.WriteString(branch + refs[start].domain + "\n")
		if err := composeHosts(w, next, refs[start:end]); err != nil {
			return err
		}
		start = end
	}
	return nil
}

func composeHosts(w *bufio.Writer, prefix string, refs []treeRef) error {
	for i, r := range refs {
		branch, next := "├── ", "│   "
		if i == len(refs)-1 {
			branch, next = "└── ", "    "
		}
		if err := copyLines(w, r.file+".txt", prefix+branch, prefix+next); err != nil {
			return err
		}
	}
	return nil
}

func copyLines(w *bufio.Writer, path, first, rest string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for prefix := first; ; prefix = rest {
		line, err := r.ReadString('\n')
		if line != "" {
			w.WriteString(prefix + line)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func composeJSON(w *bufio.Writer, name, kind string, refs []treeRef) error {
	head := func(name, kind string) error {
		b, err := marshal(name)
		w.WriteString(`{"name":` + string(b) + `,"type":"` + kind + `","children":[`)
		return err
	}
	hosts := func(refs []treeRef) error {
		for i, r := range refs {
			if i > 0 {
				w.WriteByte(',')
			}
			b, err := os.ReadFile(r.file + ".json")
			if err != nil {
				return err
			}
			w.Write(b[:len(b)-1])
		}
		return nil
	}
	if kind == "" {
		err := hosts(refs)
		w.WriteByte('\n')
		return err
	}
	if err := head(name, kind); err != nil {
		return err
	}
	if kind == "domain" {
		if err := hosts(refs); err != nil {
			return err
		}
	} else {
		for start := 0; start < len(refs); {
			end := start
			for end < len(refs) && refs[end].domain == refs[start].domain {
				end++
			}
			if start > 0 {
				w.WriteByte(',')
			}
			if err := errors.Join(head(refs[start].domain, "domain"), hosts(refs[start:end])); err != nil {
				return err
			}
			w.WriteString("]}")
			start = end
		}
	}
	_, err := w.WriteString("]}\n")
	return err
}

// Tree writes a run's path tree to out as text or JSON.
func Tree(ctx context.Context, s store.Store, job model.Job, f store.Filter, asJSON bool, out io.Writer) (err error) {
	dir, err := os.MkdirTemp("", "orca-tree-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	var refs []treeRef
	var cur *pathTree
	var domain string
	flush := func() error {
		if cur == nil {
			return nil
		}
		ref := treeRef{domain: domain, file: filepath.Join(dir, strconv.Itoa(len(refs)))}
		refs = append(refs, ref)
		return cur.spool(ref.file)
	}
	err = s.EachURL(ctx, job.Seq, f, func(r model.URLRecord) error {
		if cur == nil || cur.root.name != r.URL.Host {
			if err := flush(); err != nil {
				return err
			}
			cur, domain = newPathTree(r.URL.Host), r.RegisteredDomain
		}
		cur.add(r.URL)
		return nil
	})
	if err := errors.Join(err, flush()); err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	compose := composeText
	if asJSON {
		compose = composeJSON
	}
	return errors.Join(compose(w, job.Program+"/"+job.ID, "run", refs), w.Flush())
}

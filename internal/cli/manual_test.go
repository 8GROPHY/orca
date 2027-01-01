package cli

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const docs = "../../"

func readDoc(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sections splits a document at its headings. The keys are the anchors that
// GitHub gives them.
func sections(doc string) map[string]string {
	out, anchor := map[string]string{}, ""
	for line := range strings.Lines(doc) {
		if title := strings.TrimLeft(line, "#"); title != line && strings.HasPrefix(title, " ") {
			anchor = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(title)), " ", "-")
		}
		out[anchor] += line
	}
	return out
}

// The command reference has to name every command with all of its options.
func TestManualIsComplete(t *testing.T) {
	// An option that only an example uses is not explained.
	examples := regexp.MustCompile("(?s)```.*?```")
	parts := sections(examples.ReplaceAllString(readDoc(t, docs+"docs/manual/commands.md"), ""))
	link := regexp.MustCompile(`\]\(#([a-z-]+)\)`)
	var check func(*cobra.Command)
	check = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			check(sub)
		}
		if c.HasSubCommands() {
			return
		}
		text, ok := parts[strings.ReplaceAll(c.CommandPath(), " ", "-")]
		if !ok {
			t.Errorf("commands.md has no section for %q", c.CommandPath())
			return
		}
		for _, m := range link.FindAllStringSubmatch(text, -1) {
			text += parts[m[1]] // such as the filters, which are described once
		}
		c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
			if f.Name != "help" && !regexp.MustCompile("--"+f.Name+"[^a-z-]").MatchString(text) {
				t.Errorf("commands.md does not describe --%s of %q", f.Name, c.CommandPath())
			}
		})
	}
	root := (&app{out: io.Discard, err: io.Discard}).root()
	check(root)
	if !strings.Contains(parts["orca--update"], "`--update`") {
		t.Error("commands.md does not describe --update")
	}
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		if !strings.Contains(parts["global-options"], "`--"+f.Name) {
			t.Errorf("commands.md does not describe the global option --%s", f.Name)
		}
	})
}

// Every command line in the README and the manual has to be one that ORCA
// accepts.
func TestDocumentedCommandsAreValid(t *testing.T) {
	files, err := filepath.Glob(docs + "docs/manual/*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("no manual: %v", err)
	}
	block := regexp.MustCompile("(?ms)^ *```sh\n(.*?)^ *```$")
	inline := regexp.MustCompile("`(orca [^`]+)`")
	// These name an option, or are answered before the command itself runs.
	skip := regexp.MustCompile(`--(every|help|version)$`)
	n := 0
	for _, path := range append(files, docs+"README.md") {
		doc := readDoc(t, path)
		var lines []string
		for _, m := range block.FindAllStringSubmatch(doc, -1) {
			lines = append(lines, strings.Split(strings.ReplaceAll(m[1], "\\\n", " "), "\n")...)
		}
		for _, m := range inline.FindAllStringSubmatch(doc, -1) {
			if strings.Contains(m[1], " --") { // others may be shortened, as in "orca program create, list"
				lines = append(lines, m[1])
			}
		}
		for _, line := range lines {
			if _, after, ok := strings.Cut(line, "| orca "); ok {
				line = "orca " + after
			}
			args, ok := strings.CutPrefix(strings.TrimSpace(line), "orca ")
			if !ok || strings.Contains(args, "…") || skip.MatchString(args) {
				continue
			}
			n++
			// A new command each time, because options keep their values.
			root := (&app{out: io.Discard, err: io.Discard}).root()
			root.InitDefaultCompletionCmd()
			cmd, rest, err := root.Find(longUpdate(root, words(args)))
			if err == nil {
				err = cmd.ParseFlags(rest)
			}
			if err == nil {
				err = cmd.ValidateRequiredFlags()
			}
			if err == nil {
				err = cmd.ValidateArgs(cmd.Flags().Args())
			}
			if err != nil {
				t.Errorf("%s: %s: %v", filepath.Base(path), strings.TrimSpace(line), err)
			}
		}
	}
	if n < 100 {
		t.Errorf("found only %d commands in the documents", n)
	}
}

// words splits a command line like a shell, up to a comment, a pipe or a
// redirection.
func words(line string) []string {
	var out []string
	word, quote, open := "", rune(0), false
	for _, r := range line + " " {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word += string(r)
		case r == '"' || r == '\'':
			quote, open = r, true
		case r == ' ' || r == ')':
			if open {
				out = append(out, word)
			}
			word, open = "", false
		case !open && strings.ContainsRune("#|>", r):
			return out
		default:
			word, open = word+string(r), true
		}
	}
	return out
}

package source

import (
	"fmt"
	"slices"
	"strings"
)

// Template returns a key file with every variable and no value, sorted by
// category and source.
func Template(list []*Source) string {
	var b strings.Builder
	b.WriteString(`# API keys for the external data sources of ORCA.
#
# Copy this file to .env in the folder where you run ORCA, or to the keys.env
# that "orca sources list" names, and fill in the keys that you have. Every key
# is optional: ORCA asks the sources that it can ask. A variable in your
# environment wins over the file.
#
# Keep the copy to yourself. Git ignores .env and keys.env in this repository.
# This file was written by "orca sources template".
`)
	var free []string
	for _, c := range Categories {
		title := false
		for _, s := range list {
			if s.Category != c.ID {
				continue
			}
			if len(s.Keys) == 0 {
				free = append(free, s.Name)
				continue
			}
			if !title {
				fmt.Fprintf(&b, "\n\n# ===== %s =====\n", c.Title)
				title = true
			}
			fmt.Fprintf(&b, "\n# %s: %s\n", s.Title, s.Finds)
			if s.Note != "" {
				fmt.Fprintf(&b, "# %s%s.\n", strings.ToUpper(s.Note[:1]), s.Note[1:])
			}
			fmt.Fprintf(&b, "# %s\n", s.Site)
			for _, k := range s.Keys {
				var hint []string
				if k.What != "" {
					hint = append(hint, k.What)
				}
				if k.Optional {
					hint = append(hint, "optional")
				}
				if len(hint) > 0 {
					fmt.Fprintf(&b, "# %s: %s\n", k.Env, strings.Join(hint, ", "))
				}
			}
			for _, k := range s.Keys {
				fmt.Fprintf(&b, "%s=\n", k.Env)
			}
		}
	}
	if len(free) > 0 {
		slices.Sort(free)
		b.WriteString("\n\n# These sources need no key:\n")
		for part := range slices.Chunk(free, 8) {
			fmt.Fprintf(&b, "# %s\n", strings.Join(part, ", "))
		}
	}
	return b.String()
}

// Table returns the list of sources for the README, in Markdown.
func Table(list []*Source) string {
	var b strings.Builder
	for _, c := range Categories {
		var rows []string
		for _, s := range list {
			if s.Category != c.ID {
				continue
			}
			key := "Not needed"
			if len(s.Keys) > 0 {
				var names []string
				for _, k := range s.Keys {
					name := "`" + k.Env + "`"
					if k.Optional {
						name += " (optional)"
					}
					names = append(names, name)
				}
				key = strings.Join(names, ", ")
			}
			note := s.Note
			if note != "" {
				note = ". " + strings.ToUpper(note[:1]) + note[1:]
			}
			rows = append(rows, fmt.Sprintf("| [%s](%s) | `%s` | %s%s%s | %s |\n", s.Title, s.Site, s.Name, strings.ToUpper(s.Finds[:1]), s.Finds[1:], note, key))
		}
		if len(rows) > 0 {
			fmt.Fprintf(&b, "\n**%s** (`%s`)\n\n| Source | Name | What it knows | Key |\n|---|---|---|---|\n%s", c.Title, c.ID, strings.Join(rows, ""))
		}
	}
	return b.String() + "\n"
}

package cmd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/keyfile"
)

type keyJSON struct {
	Key   string `json:"key"`
	Line  int    `json:"line"`
	Empty bool   `json:"empty"`
}

// fileKeysJSON is one group of the --json list: a file and every key it
// holds. Host is omitted for a local file.
type fileKeysJSON struct {
	Host string    `json:"host,omitempty"`
	File string    `json:"file"`
	Mode string    `json:"mode"`
	Keys []keyJSON `json:"keys"`
}

// fileGroup is one file's keys, as list and backups print them.
type fileGroup struct {
	p    picked
	keys []confedit.Key
}

func newListCmd(g *globals) *cobra.Command {
	var file, host string
	var plain bool
	c := &cobra.Command{
		Use:   "list",
		Short: "List every discovered secret file and its keys, never their values",
		Long: `List shows the keys in every secret file it finds: the file named with -f, or
the .env, .env.local and *.env files in the working directory, or the secret
files on a host given with -H. Never a value.

At a terminal each file gets a header (host:path and mode) and its keys
below it. Piped, or with --plain, it prints one tab-separated record per
key: file, key, line, set|empty. Under --json it prints an array of files,
each with its keys.`,
		Example: examples(
			"Human: every secret file and key in this directory",
			"keymaker list",
			"Human: one file on a remote host",
			"keymaker list -H myhost -f /etc/app.env",
			"Script: key names only",
			"keymaker list --plain | cut -f2",
			"Agent: files and keys as JSON",
			"keymaker list --json | jq -r '.[] | .file, (.keys[] | .key)'",
		),
		Args: leafArgs,
		RunE: markRan(func(c *cobra.Command, _ []string) error {
			files, err := resolveAll(c, g)
			if err != nil {
				return err
			}
			groups := make([]fileGroup, 0, len(files))
			for _, p := range files {
				keys, err := keyfile.List(c.Context(), p.t)
				if err != nil {
					if !p.named && skippable(err) {
						g.note(c, "skipping unusable %s: %v", p.t.Display(p.display), err)
						continue
					}
					return err
				}
				groups = append(groups, fileGroup{p: p, keys: keys})
			}
			return printGroups(c, g, groups, plain)
		}),
	}
	fileFlag(c, &file)
	hostFlag(c, &host)
	c.Flags().BoolVar(&plain, "plain", false, "tab-separated records with no header, even at a terminal")
	return c
}

// printGroups renders list output: grouped at a terminal, flat records when
// piped or with --plain, JSON under --json.
func printGroups(c *cobra.Command, g *globals, groups []fileGroup, plain bool) error {
	out := c.OutOrStdout()
	if g.json {
		list := make([]fileKeysJSON, 0, len(groups))
		for _, gr := range groups {
			keys := make([]keyJSON, 0, len(gr.keys))
			for _, k := range gr.keys {
				keys = append(keys, keyJSON{Key: k.Name, Line: k.Line, Empty: k.Empty})
			}
			list = append(list, fileKeysJSON{
				Host: gr.p.t.Host(), File: gr.p.display, Mode: modeOrUnknown(gr.p.mode), Keys: keys,
			})
		}
		return writeJSON(out, list)
	}
	if len(groups) == 0 {
		if !plain && isTerminal(out) && !g.quiet {
			_, _ = fmt.Fprintln(out, "No secret files found; pass -f <path> or -H <host>.")
		}
		return nil
	}
	if plain || !isTerminal(out) {
		for _, gr := range groups {
			for _, k := range gr.keys {
				_, _ = fmt.Fprintf(out, "%s\t%s\t%d\t%s\n",
					gr.p.t.Display(gr.p.display), k.Name, k.Line, state(k))
			}
		}
		return nil
	}
	return printTable(out, g, groups)
}

func printTable(out io.Writer, g *globals, groups []fileGroup) error {
	p := newPalette(out, g.noColor)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for i, gr := range groups {
		if i > 0 {
			_, _ = fmt.Fprintln(w)
		}
		header := gr.p.t.Display(gr.p.display)
		if m := modeOrUnknown(gr.p.mode); m != "" {
			header += " (" + m + ")"
		}
		_, _ = fmt.Fprintln(w, header)
		for _, k := range gr.keys {
			s := p.green("✓") + " set"
			if k.Empty {
				s = p.yellow("✗") + " empty"
			}
			_, _ = fmt.Fprintf(w, "  %s\tline %d\t%s\n", k.Name, k.Line, s)
		}
	}
	return w.Flush()
}

// skippable reports a problem that makes one discovered file unusable
// without invalidating the listing: unreadable, unparsable, or ambiguous
// lines. A file the user named with -f still fails the whole command.
func skippable(err error) bool {
	return errors.Is(err, fs.ErrPermission) ||
		errors.Is(err, confedit.ErrUnparsable) ||
		errors.Is(err, confedit.ErrDuplicateKey) ||
		errors.Is(err, confedit.ErrUnencodable)
}

func state(k confedit.Key) string {
	if k.Empty {
		return "empty"
	}
	return "set"
}

// modeOrUnknown renders a mode, or "?" when the host did not report one.
func modeOrUnknown(m os.FileMode) string {
	if m == 0 {
		return "?"
	}
	return octal(m)
}

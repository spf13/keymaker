package cmd

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/spf13/cobra"
)

func newBackupsCmd(g *globals) *cobra.Command {
	var file, host string
	var limit int
	c := &cobra.Command{
		Use:   "backups",
		Short: "List the backups keymaker made of a config file",
		Long: `Every change keymaker writes first copies the old file to
FILE.bak-keymaker-<UTC time>, mode 600, never overwriting an earlier one.
Backups are never pruned automatically.

Backups lists them oldest first for the file named with -f, the configured
default_file, the only secret file found, or every secret file found.`,
		Example: examples(
			"List a file's backups, oldest first",
			"keymaker backups -f .env",
			"Every backup of every secret file in this directory",
			"keymaker backups",
			"Agent: the newest backup of a remote file",
			"keymaker backups -H myhost -f /etc/app.env --limit 1 --json",
		),
		Args: leafArgs,
		RunE: markRan(func(c *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageError(c, fmt.Errorf("--limit must be non-negative, got %d", limit))
			}
			files, err := resolveBackups(c, g)
			if err != nil {
				return err
			}
			// A file the user named must exist: a typo in -f is an error,
			// not an empty backup list, in every output mode. Discovered
			// files are known to exist from the probe or the directory scan.
			for _, p := range files {
				if !p.named {
					continue
				}
				if _, err := p.t.Mode(c.Context()); err != nil {
					return err
				}
			}
			out := c.OutOrStdout()
			if g.json {
				var list []backupJSON
				for _, p := range files {
					paths, err := p.t.Backups(c.Context())
					if err != nil {
						return err
					}
					paths = newest(paths, limit)
					for _, path := range paths {
						list = append(list, backupJSON{Path: p.t.Display(path)})
					}
				}
				if list == nil {
					list = []backupJSON{}
				}
				return writeJSON(out, list)
			}
			if len(files) == 0 {
				if isTerminal(out) && !g.quiet {
					_, _ = fmt.Fprintln(out, "No secret files found; pass -f <path> or -H <host>.")
				}
				return nil
			}
			grouped := len(files) > 1 && isTerminal(out) && !g.quiet
			for _, p := range files {
				paths, err := p.t.Backups(c.Context())
				if err != nil {
					if !p.named && errors.Is(err, fs.ErrPermission) {
						g.note(c, "skipping unreadable %s", p.t.Display(p.display))
						continue
					}
					return err
				}
				paths = newest(paths, limit)
				if grouped {
					_, _ = fmt.Fprintln(out, p.t.Display(p.display))
				}
				if len(paths) == 0 && isTerminal(out) && !g.quiet {
					_, _ = fmt.Fprintf(out, "No backups of %s.\n", p.t.Display(p.display))
					continue
				}
				for _, path := range paths {
					_, _ = fmt.Fprintln(out, p.t.Display(path))
				}
			}
			return nil
		}),
	}
	fileFlag(c, &file)
	hostFlag(c, &host)
	c.Flags().IntVar(&limit, "limit", 0, "show only the newest N backups per file (0 = all)")
	return c
}

// backupJSON is the --json shape of one backup path.
type backupJSON struct {
	Path string `json:"path"`
}

// newest keeps the last n entries of an oldest-first list.
func newest(paths []string, n int) []string {
	if n > 0 && len(paths) > n {
		return paths[len(paths)-n:]
	}
	return paths
}

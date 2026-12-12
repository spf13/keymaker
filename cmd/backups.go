package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/spf13/keymaker/target"
)

func newBackupsCmd(g *globals) *cobra.Command {
	var file string
	backups := &cobra.Command{
		Use:   "backups",
		Short: "List the backups keymaker made of a config file",
		Long: `Every change keymaker writes first copies the old file to
FILE.bak-keymaker-<UTC time>, mode 600, never overwriting an earlier one.
Backups are never pruned automatically.`,
		Example: examples(
			"List a file's backups, oldest first",
			"keymaker backups list -f .env",
			"Agent: the newest backup of a remote file",
			"keymaker backups list -f web01:/etc/app.env --limit 1 --json",
		),
		Args: subcommandArgs,
		RunE: func(c *cobra.Command, _ []string) error { return c.Help() },
		PersistentPreRunE: func(c *cobra.Command, args []string) error {
			if err := c.Root().PersistentPreRunE(c, args); err != nil {
				return err
			}
			resolveFile(c, &file)
			return nil
		},
	}
	fileFlag(backups, &file)

	var limit int
	list := &cobra.Command{
		Use:   "list",
		Short: "List a file's backups, oldest first",
		Long: `List prints one backup path per line, oldest first. Backup contents are
never printed: they hold the old secret.`,
		Example: examples(
			"Human",
			"keymaker backups list -f web01:/etc/app.env",
			"Script: the newest backup only",
			"keymaker backups list -f .env --limit 1",
			"Agent",
			"keymaker backups list -f .env --json | jq -r '.[-1].path'",
		),
		Args: leafArgs,
		RunE: markRan(func(c *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageError(c, fmt.Errorf("--limit must be non-negative, got %d", limit))
			}
			tgt, err := target.Parse(file)
			if err != nil {
				return err
			}
			if _, err := tgt.Mode(c.Context()); err != nil {
				return err // the file itself must exist
			}
			paths, err := tgt.Backups(c.Context())
			if err != nil {
				return err
			}
			if limit > 0 && len(paths) > limit {
				paths = paths[len(paths)-limit:]
			}
			out := c.OutOrStdout()
			if g.json {
				type backupJSON struct {
					Path string `json:"path"`
				}
				list := make([]backupJSON, 0, len(paths))
				for _, p := range paths {
					list = append(list, backupJSON{Path: p})
				}
				return writeJSON(out, list)
			}
			if len(paths) == 0 && isTerminal(out) && !g.quiet {
				_, _ = fmt.Fprintf(out, "No backups of %s.\n", tgt)
				return nil
			}
			for _, p := range paths {
				_, _ = fmt.Fprintln(out, p)
			}
			return nil
		}),
	}
	list.Flags().IntVar(&limit, "limit", 0, "show only the newest N backups (0 = all)")
	backups.AddCommand(list)
	return backups
}

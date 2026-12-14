package cmd

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/keyfile"
)

// describeJSON is the --json shape of describe.
type describeJSON struct {
	Key               string `json:"key"`
	File              string `json:"file"`
	Line              int    `json:"line"`
	Present           bool   `json:"present"`
	NonEmpty          bool   `json:"non_empty"`
	Mode              string `json:"mode"`
	Backup            string `json:"backup"`
	DiffersFromBackup bool   `json:"differs_from_backup"`
}

func newDescribeCmd(g *globals) *cobra.Command {
	var file, host string
	c := &cobra.Command{
		Use:   "describe KEY",
		Short: "Show whether KEY is set, the file's mode and its newest backup",
		Long: `Describe finds the file that holds KEY, then reports whether it is set to a
non-empty value, the line it is on, the file's mode, and whether the file
differs from its newest backup (a rotation that matches its backup was
probably reverted). It never prints the value. A missing key exits 4; an
empty one exits 0 and says so.`,
		Example: examples(
			"Human",
			"keymaker describe API_KEY",
			"Describe a key on a remote host",
			"keymaker describe API_KEY -H myhost -f /etc/app.env",
			"Agent: fail unless the key holds a non-empty value",
			"keymaker describe API_KEY --json | jq -e .non_empty",
		),
		Args:              keyArg,
		ValidArgsFunction: completeKeys(g),
		RunE: markRan(func(c *cobra.Command, args []string) error {
			// Describe is read-only: a key that no file holds is simply
			// not found (exit 4), never a file to create.
			p, err := selectTarget(c, g, args[0], keyfile.UpdateOnly)
			if err != nil {
				return err
			}
			g.resolvedFile = p.t.String()
			res, err := keyfile.Check(c.Context(), p.t, args[0])
			if err != nil {
				return err
			}
			if !res.Present {
				return fmt.Errorf("%w: %s in %s", confedit.ErrMissingKey, res.Key, res.File)
			}
			out := c.OutOrStdout()
			if g.json {
				return writeJSON(out, describeJSON{
					Key: res.Key, File: res.File, Line: res.Line, Present: res.Present,
					NonEmpty: res.NonEmpty, Mode: octal(res.Mode), Backup: qualify(res.File, res.Backup),
					DiffersFromBackup: res.DiffersFromBackup,
				})
			}
			pal := newPalette(out, g.noColor)
			value := pal.green("✓") + " set"
			if !res.NonEmpty {
				value = pal.yellow("✗") + " empty"
			}
			backup := "none"
			if res.Backup != "" {
				same := "same as file"
				if res.DiffersFromBackup {
					same = "differs from file"
				}
				backup = qualify(res.File, res.Backup) + " (" + same + ")"
			}
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintf(w, "key\t%s\nfile\t%s\nline\t%d\nvalue\t%s\nmode\t%s\nbackup\t%s\n",
				res.Key, res.File, res.Line, value, octal(res.Mode), backup)
			return w.Flush()
		}),
	}
	fileFlag(c, &file)
	hostFlag(c, &host)
	return c
}

// keyArg validates the KEY positional before anything runs, so a bad name is
// a usage error (exit 2) rather than a runtime one.
func keyArg(c *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(c, args); err != nil {
		return err
	}
	return confedit.ValidateKey(args[0])
}

// completeKeys offers the keys already in a local file. Remote files are not
// read: completion must never reach the network.
func completeKeys(g *globals) cobra.CompletionFunc {
	return func(c *cobra.Command, args []string, _ string) ([]cobra.Completion, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		if _, set := flagOrEnv(c, "host", envHost); set {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		spec, _ := flagOrEnv(c, "file", envFile)
		if spec == "" {
			if def, err := g.defaultFile(""); err == nil && def != "" {
				spec = def
			} else {
				spec = defaultFile
			}
		}
		t, err := g.localTarget(spec)
		if err != nil || t.Remote() {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		keys, err := keyfile.List(c.Context(), t)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		out := make([]cobra.Completion, 0, len(keys))
		for _, k := range keys {
			out = append(out, cobra.CompletionWithDesc(k.Name, fmt.Sprintf("line %d", k.Line)))
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

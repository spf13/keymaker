package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/keyfile"
	"github.com/spf13/keymaker/secret"
	"github.com/spf13/keymaker/target"
)

// envFile names the file when -f is not given: session context, such as a
// CI job that rotates several keys in one file, belongs in the environment.
const (
	envFile     = "KEYMAKER_FILE"
	defaultFile = ".env"
)

// fileFlag adds -f/--file to c's subtree.
func fileFlag(c *cobra.Command, file *string) {
	c.PersistentFlags().StringVarP(file, "file", "f", defaultFile,
		"config file: a local path or host:/path over ssh (env "+envFile+")")
	_ = c.MarkPersistentFlagFilename("file", "env", "conf")
}

// resolveFile applies KEYMAKER_FILE when -f was not given.
func resolveFile(c *cobra.Command, file *string) {
	if c.Flags().Changed("file") {
		return
	}
	if v := os.Getenv(envFile); v != "" {
		*file = v
	}
}

func newKeysCmd(g *globals) *cobra.Command {
	var file string
	keys := &cobra.Command{
		Use:   "keys",
		Short: "Create, update, describe and list keys in a config file",
		Long: `Keys are the KEY=value assignments in a config file: dotenv (KEY=v),
shell (export KEY=v) or systemd (Environment=KEY=v). The file is a local
path or host:/path on a POSIX host reached with the system ssh; it defaults
to .env, or $` + envFile + ` when set.

No keys subcommand ever prints a value.`,
		Example: examples(
			"Which keys does the file hold?",
			"keymaker keys list -f .env",
			"Replace a value from a hidden prompt",
			"keymaker keys update API_KEY -f .env",
		),
		// rotkey v0.1 spelled these "set" and "check"; point there.
		SuggestFor: []string{"set", "check", "key", "rotate"},
		Args:       subcommandArgs,
		RunE:       func(c *cobra.Command, _ []string) error { return c.Help() },
		PersistentPreRunE: func(c *cobra.Command, args []string) error {
			if err := c.Root().PersistentPreRunE(c, args); err != nil {
				return err
			}
			resolveFile(c, &file)
			return nil
		},
	}
	fileFlag(keys, &file)
	keys.AddCommand(
		newChangeCmd(g, &file, false),
		newChangeCmd(g, &file, true),
		newDescribeCmd(g, &file),
		newListCmd(g, &file),
	)
	return keys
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
func completeKeys(file *string) cobra.CompletionFunc {
	return func(c *cobra.Command, args []string, _ string) ([]cobra.Completion, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		resolveFile(c, file)
		t, err := target.Parse(*file)
		if err != nil || t.Remote() {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		keys, err := keyfile.List(c.Context(), t)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var out []cobra.Completion
		for _, k := range keys {
			out = append(out, cobra.CompletionWithDesc(k.Name, fmt.Sprintf("line %d", k.Line)))
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

type changeOpts struct {
	from     string
	copy     bool
	save     string
	keepMode bool
	preview  bool
	restart  string
}

func newChangeCmd(g *globals, file *string, create bool) *cobra.Command {
	o := &changeOpts{}
	c := &cobra.Command{Args: keyArg}
	if create {
		c.Use = "create KEY"
		c.Short = "Add a key that the file does not have yet"
		c.Long = `Create appends KEY to the file, in the line format the file already uses.
It fails with exit 5 if the key is already there; use "keys update" for that.`
		c.Example = examples(
			"Add a key, typing its value at a hidden prompt",
			"keymaker keys create API_KEY -f .env",
			"Add a random 32-byte hex secret, copy it to the clipboard and save it to 1Password",
			"keymaker keys create SESSION_SECRET -f .env --from random --copy --save op://Prod/web/session",
			"Agent: add a key from stdin on a remote host and get a JSON result",
			"printf '%s' \"$TOKEN\" | keymaker keys create API_TOKEN -f web01:/etc/app.env --from - --json",
		)
	} else {
		c.Use = "update KEY"
		c.Short = "Replace the value of a key the file already has"
		c.Long = `Update replaces KEY's value, backing the file up first. It fails with exit
4 if the key is missing; use "keys create" to add one. Setting the value
the file already holds is a no-op that exits 0 ("unchanged").`
		c.Example = examples(
			"Replace a value, typing it at a hidden prompt",
			"keymaker keys update API_KEY -f .env",
			"Preview a rotation to a new random value: shows the line, mode and backup it would touch",
			"keymaker keys update API_KEY -f web01:/etc/app.env --from random --preview",
			"Agent: rotate from 1Password, restart the service, and read the result as JSON",
			"keymaker keys update DB_PASSWORD -f web01:/etc/app.env --from op://Prod/db/password --restart app.service --json",
		)
		c.ValidArgsFunction = completeKeys(file)
	}
	c.Long += `

The value comes from --from:
  prompt                       hidden prompt (default; needs a terminal)
  -                            stdin, one line, trailing newline stripped
  op://vault/item/field        1Password, via op read
  random[:hex|base64[:BYTES]]  cryptographic random (default hex, 32 bytes)

--copy and --save also send the value to the clipboard or to a 1Password
field. All three travel over pipes: the value never appears on screen, in
any process's arguments, or in output.

The file is backed up to FILE.bak-keymaker-<UTC time> (mode 600) and set
to mode 600 unless --keep-mode. --preview shows the change and writes
nothing: not the file, not a backup, not the clipboard, not 1Password.`

	f := c.Flags()
	f.StringVar(&o.from, "from", "prompt", "value source: prompt, - (stdin), op://vault/item/field, or random[:hex|base64[:BYTES]]")
	f.BoolVar(&o.copy, "copy", false, "also copy the value to the clipboard")
	f.StringVar(&o.save, "save", "", "also save the value to an existing 1Password field: op://vault/item[/section]/field")
	f.BoolVar(&o.keepMode, "keep-mode", false, "keep the file's mode instead of setting 0600")
	f.BoolVarP(&o.preview, "preview", "n", false, "show the change without writing anything")
	f.StringVar(&o.restart, "restart", "", "restart this systemd unit on the file's host after the write")
	_ = c.RegisterFlagCompletionFunc("from", func(*cobra.Command, []string, string) ([]cobra.Completion, cobra.ShellCompDirective) {
		return []cobra.Completion{"prompt", "-", "op://", "random", "random:hex:32", "random:base64:32"}, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	})

	c.RunE = markRan(func(c *cobra.Command, args []string) error {
		return runChange(c, g, *file, o, args[0], create)
	})
	return c
}

func runChange(c *cobra.Command, g *globals, file string, o *changeOpts, key string, create bool) error {
	ctx := c.Context()
	stderr := c.ErrOrStderr()
	tgt, err := target.Parse(file)
	if err != nil {
		return err
	}
	src, err := secret.ParseSource(o.from)
	if err != nil {
		return err
	}
	if o.save != "" {
		if _, err := secret.ParseSource(o.save); err != nil || !strings.HasPrefix(o.save, "op://") {
			return fmt.Errorf("%w: --save %q; want op://vault/item[/section]/field", secret.ErrBadSpec, o.save)
		}
	}

	progress := func(string) {}
	if !g.json && !g.quiet && (g.verbose || (tgt.Remote() && isTerminal(stderr))) {
		p := newPalette(stderr, g.noColor)
		progress = func(s string) { _, _ = fmt.Fprintf(stderr, "%s %s\n", p.dim("›"), s) }
	}

	val, err := readValue(c, g, src, key)
	if err != nil {
		return err
	}
	defer val.Zero()

	req := keyfile.Request{
		Target: tgt, Key: key, Value: val, Create: create,
		KeepMode: o.keepMode, Preview: true, Restart: o.restart, Progress: progress,
	}
	sinks := o.copy || o.save != ""
	if o.preview || sinks {
		// Check every precondition (file readable, key present or absent,
		// value encodable) before anything leaves this process.
		res, err := keyfile.Set(ctx, req)
		if err != nil {
			return err
		}
		if o.copy {
			if err := secret.ClipAvailable(); err != nil {
				return err
			}
		}
		if o.preview {
			return reportChange(c, g, res, o)
		}
		if res.Action == keyfile.Unchanged {
			// The file already holds this value: nothing is written,
			// so the sinks are not written either. This was a real run,
			// not a plan: clear the probe pass's preview marker.
			res.Preview = false
			return reportChange(c, g, res, o)
		}
	}
	if o.copy {
		progress("copying to the clipboard")
		if err := secret.Clip(ctx, val); err != nil {
			return fmt.Errorf("copying to clipboard: %w", err)
		}
	}
	if o.save != "" {
		progress("saving to " + o.save)
		if err := secret.SaveOp(ctx, o.save, val); err != nil {
			return fmt.Errorf("saving to 1Password: %w", err)
		}
	}
	req.Preview = false
	res, err := keyfile.Set(ctx, req)
	if err != nil {
		return err
	}
	return reportChange(c, g, res, o)
}

// readValue gets the value from its source. The hidden prompt runs only when
// stdin and stderr are both terminals and neither --no-input nor CI=true is
// set; otherwise the caller gets exit 2 naming --from.
func readValue(c *cobra.Command, g *globals, src secret.Source, key string) (secret.Value, error) {
	ctx := c.Context()
	switch src.Kind {
	case secret.FromStdinPipe:
		return secret.FromStdin(ctx, c.InOrStdin())
	case secret.FromOnePassword:
		return secret.FromOp(ctx, src.Ref)
	case secret.FromRandom:
		return secret.Generate(src.Gen)
	}
	in, _ := c.InOrStdin().(*os.File)
	if g.noInput || ciEnv() || !isTerminal(in) || !isTerminal(c.ErrOrStderr()) {
		return secret.Value{}, secret.ErrNoTerminal
	}
	return secret.Prompt(ctx, key, in, c.ErrOrStderr())
}

func ciEnv() bool {
	v := strings.ToLower(os.Getenv("CI"))
	return v != "" && v != "false" && v != "0"
}

// changeJSON is the --json shape of keys create and keys update. Every key
// is always present; none can carry the value.
type changeJSON struct {
	Key          string `json:"key"`
	File         string `json:"file"`
	Action       string `json:"action"`
	Line         int    `json:"line"`
	ModeBefore   string `json:"mode_before"`
	ModeAfter    string `json:"mode_after"`
	Backup       string `json:"backup"`
	Preview      bool   `json:"preview"`
	Clipboard    bool   `json:"clipboard"`
	Save         string `json:"save"`
	Restart      string `json:"restart"`
	RestartState string `json:"restart_state"`
}

// reportChange prints the change as a diff: one line per thing that changes
// (~ changed, + added, = unchanged). Under --preview it is the plan.
func reportChange(c *cobra.Command, g *globals, res keyfile.Result, o *changeOpts) error {
	out := c.OutOrStdout()
	if g.json {
		return writeJSON(out, changeJSON{
			Key: res.Key, File: res.File, Action: string(res.Action), Line: res.Line,
			ModeBefore: octal(res.ModeBefore), ModeAfter: octal(res.ModeAfter),
			Backup: res.Backup, Preview: res.Preview, Clipboard: o.copy && res.Changed(), Save: o.save,
			Restart: res.Restart, RestartState: res.Restarted,
		})
	}
	if g.quiet {
		return nil
	}
	p := newPalette(out, g.noColor)
	line := func(sym, label, text string) {
		_, _ = fmt.Fprintf(out, "%s %-10s %s\n", sym, label, text)
	}
	where := fmt.Sprintf("line %d of %s", res.Line, res.File)
	switch res.Action {
	case keyfile.Unchanged:
		line(p.dim("="), res.Key, where+" (value unchanged; nothing written)")
		return nil
	case keyfile.Created:
		line(p.green("+"), res.Key, where)
	default:
		line(p.yellow("~"), res.Key, where)
	}
	if res.ModeBefore != res.ModeAfter {
		line(p.yellow("~"), "mode", octal(res.ModeBefore)+" -> "+octal(res.ModeAfter))
	}
	switch {
	case res.Backup != "":
		line(p.green("+"), "backup", res.Backup)
	case res.Preview:
		line(p.green("+"), "backup", res.File+".bak-keymaker-<UTC time>")
	}
	verb := func(done, planned string) string {
		if res.Preview {
			return planned
		}
		return done
	}
	if o.copy {
		line(p.yellow("~"), "clipboard", verb("value copied", "value would be copied"))
	}
	if o.save != "" {
		line(p.yellow("~"), "1password", verb("saved to ", "would save to ")+o.save)
	}
	if res.Restart != "" {
		state := res.Restarted
		if state == "" {
			state = "pending"
		}
		line(p.yellow("~"), "restart", res.Restart+" ("+state+")")
	}
	if res.Preview {
		_, _ = fmt.Fprintln(c.ErrOrStderr(), "Preview only: nothing was written. Run again without --preview to apply.")
	}
	return nil
}

// describeJSON is the --json shape of keys describe.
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

func newDescribeCmd(g *globals, file *string) *cobra.Command {
	return &cobra.Command{
		Use:   "describe KEY",
		Short: "Show whether a key is set, the file's mode and its newest backup",
		Long: `Describe reports whether KEY is set to a non-empty value, the line it is
on, the file's mode, and whether the file differs from its newest backup
(a rotation that matches its backup was probably reverted). It never
prints the value. A missing key exits 4; an empty one exits 0 and says so.`,
		Example: examples(
			"Human",
			"keymaker keys describe API_KEY -f .env",
			"Agent: fail unless the key holds a non-empty value",
			"keymaker keys describe API_KEY -f web01:/etc/app.env --json | jq -e .non_empty",
		),
		Args:              keyArg,
		ValidArgsFunction: completeKeys(file),
		RunE: markRan(func(c *cobra.Command, args []string) error {
			tgt, err := target.Parse(*file)
			if err != nil {
				return err
			}
			res, err := keyfile.Check(c.Context(), tgt, args[0])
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
					NonEmpty: res.NonEmpty, Mode: octal(res.Mode), Backup: res.Backup,
					DiffersFromBackup: res.DiffersFromBackup,
				})
			}
			p := newPalette(out, g.noColor)
			value := p.green("✓") + " set"
			if !res.NonEmpty {
				value = p.yellow("✗") + " empty"
			}
			backup := "none"
			if res.Backup != "" {
				same := "same as file"
				if res.DiffersFromBackup {
					same = "differs from file"
				}
				backup = res.Backup + " (" + same + ")"
			}
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintf(w, "key\t%s\nfile\t%s\nline\t%d\nvalue\t%s\nmode\t%s\nbackup\t%s\n",
				res.Key, res.File, res.Line, value, octal(res.Mode), backup)
			return w.Flush()
		}),
	}
}

type keyJSON struct {
	Key   string `json:"key"`
	Line  int    `json:"line"`
	Empty bool   `json:"empty"`
}

func newListCmd(g *globals, file *string) *cobra.Command {
	var plain bool
	c := &cobra.Command{
		Use:   "list",
		Short: "List the keys in a config file, never their values",
		Long: `List prints every key in the file with its line number and whether its value
is empty. At a terminal it prints a table; piped, or with --plain, it prints
one tab-separated record per line with no header (key, line, set|empty).`,
		Example: examples(
			"Human",
			"keymaker keys list -f .env",
			"Script: key names only",
			"keymaker keys list -f web01:/etc/app.env | cut -f1",
			"Agent",
			"keymaker keys list -f .env --json | jq -r '.[] | select(.empty) | .key'",
		),
		Args: leafArgs,
		RunE: markRan(func(c *cobra.Command, _ []string) error {
			tgt, err := target.Parse(*file)
			if err != nil {
				return err
			}
			keys, err := keyfile.List(c.Context(), tgt)
			if err != nil {
				return err
			}
			out := c.OutOrStdout()
			if g.json {
				list := make([]keyJSON, 0, len(keys))
				for _, k := range keys {
					list = append(list, keyJSON{Key: k.Name, Line: k.Line, Empty: k.Empty})
				}
				return writeJSON(out, list)
			}
			return printKeys(out, g, tgt.String(), keys, plain || !isTerminal(out))
		}),
	}
	c.Flags().BoolVar(&plain, "plain", false, "tab-separated records with no header, even at a terminal")
	return c
}

func printKeys(out io.Writer, g *globals, file string, keys []confedit.Key, plain bool) error {
	state := func(k confedit.Key) string {
		if k.Empty {
			return "empty"
		}
		return "set"
	}
	if plain {
		for _, k := range keys {
			_, _ = fmt.Fprintf(out, "%s\t%d\t%s\n", k.Name, k.Line, state(k))
		}
		return nil
	}
	if len(keys) == 0 {
		if !g.quiet {
			_, _ = fmt.Fprintf(out, "No keys in %s.\n", file)
		}
		return nil
	}
	p := newPalette(out, g.noColor)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "KEY\tLINE\tVALUE")
	for _, k := range keys {
		s := p.green("✓") + " set"
		if k.Empty {
			s = p.yellow("✗") + " empty"
		}
		_, _ = fmt.Fprintf(w, "%s\t%d\t%s\n", k.Name, k.Line, s)
	}
	return w.Flush()
}

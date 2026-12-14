package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/keyfile"
	"github.com/spf13/keymaker/secret"
	"github.com/spf13/keymaker/target"
)

// setOpts is every knob of one set.
type setOpts struct {
	from     string
	copy     bool
	save     string
	keepMode bool
	preview  bool
	restart  string
	create   bool // --new
	existing bool // --existing
}

func newSetCmd(g *globals) *cobra.Command {
	var file, host string
	o := &setOpts{}
	c := &cobra.Command{
		Use:   "set KEY",
		Short: "Create or update KEY in a config file",
		Long: `Set writes KEY=value in the file that holds KEY, in the line format the
file already uses (KEY=v, export KEY=v, or Environment=KEY=v). A key the
file does not have is appended; a key it has is replaced. Nothing that is
already there is written again: setting the same value exits 0 with
"unchanged".

The file is picked for you: the one file that holds KEY, the configured
default_file when KEY is new, or the only secret file found. Pass -f to
name it, -H to work on a remote host.

A new key that is one or two edits from an existing key (API_KYE next to
API_KEY) is almost always a typo: at a terminal keymaker asks before adding
it, and everywhere else it fails with exit 5 unless --new says you meant it.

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
nothing: not the file, not a backup, not the clipboard, not 1Password.`,
		Example: examples(
			"Set a key, typing its value at a hidden prompt",
			"keymaker set API_KEY",
			"Add a key that must not exist yet, from a random 32-byte hex secret",
			"keymaker set SESSION_SECRET --new --from random -f .env",
			"Preview a rotation on a remote host, showing the line, mode and backup",
			"keymaker set API_KEY -H myhost -f /etc/app.env --from random --preview",
			"Agent: rotate from 1Password, restart the service, read the result as JSON",
			"keymaker set DB_PASSWORD -H myhost --from op://Prod/db/password --restart app.service --json",
		),
		Args:              keyArg,
		ValidArgsFunction: completeKeys(g),
		RunE: markRan(func(c *cobra.Command, args []string) error {
			return runSet(c, g, o, args[0])
		}),
	}
	fileFlag(c, &file)
	hostFlag(c, &host)
	f := c.Flags()
	f.StringVar(&o.from, "from", "prompt", "value source: prompt, - (stdin), op://vault/item/field, or random[:hex|base64[:BYTES]]")
	f.BoolVar(&o.copy, "copy", false, "also copy the value to the clipboard")
	f.StringVar(&o.save, "save", "", "also save the value to an existing 1Password field: op://vault/item[/section]/field")
	f.BoolVar(&o.keepMode, "keep-mode", false, "keep the file's mode instead of setting 0600")
	f.BoolVarP(&o.preview, "preview", "n", false, "show the change without writing anything")
	f.StringVar(&o.restart, "restart", "", "restart this systemd unit on the file's host after the write")
	f.BoolVar(&o.create, "new", false, "fail with exit 5 if KEY already exists (also skips the typo prompt)")
	f.BoolVar(&o.existing, "existing", false, "fail with exit 4 if KEY does not exist yet")
	c.MarkFlagsMutuallyExclusive("new", "existing")
	_ = c.RegisterFlagCompletionFunc("from", func(*cobra.Command, []string, string) ([]cobra.Completion, cobra.ShellCompDirective) {
		return []cobra.Completion{"prompt", "-", "op://", "random", "random:hex:32", "random:base64:32"}, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	})
	return c
}

func runSet(c *cobra.Command, g *globals, o *setOpts, key string) error {
	ctx := c.Context()
	stderr := c.ErrOrStderr()
	if o.create && o.existing {
		return usageError(c, fmt.Errorf("--new and --existing cannot be combined"))
	}
	policy := keyfile.Upsert
	switch {
	case o.create:
		policy = keyfile.CreateOnly
	case o.existing:
		policy = keyfile.UpdateOnly
	}
	p, err := selectTarget(c, g, key, policy)
	if err != nil {
		return err
	}
	g.resolvedFile = p.t.String()
	tgt := p.t
	keys, existed, err := listState(ctx, tgt)
	if err != nil {
		return err
	}
	present := hasKey(keys, key)
	switch {
	case o.create && present:
		return fmt.Errorf("%w: %s in %s", confedit.ErrKeyExists, key, tgt)
	case o.existing && !present:
		return fmt.Errorf("%w: %s in %s", confedit.ErrMissingKey, key, tgt)
	}
	if !present && existed && !o.create {
		if near := closeKeys(keys, key); len(near) > 0 {
			if err := confirmNewKey(c, g, tgt, key, near); err != nil {
				return err
			}
		}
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
		pal := newPalette(stderr, g.noColor)
		progress = func(s string) { _, _ = fmt.Fprintf(stderr, "%s %s\n", pal.dim("›"), s) }
	}

	val, err := readValue(c, g, src, key)
	if err != nil {
		return err
	}
	defer val.Zero()

	req := keyfile.Request{
		Target: tgt, Key: key, Value: val, Policy: policy, CreateFile: !o.existing,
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

// confirmNewKey handles a new key that is a typo away from an existing one.
// At a terminal it warns and asks; everywhere else it fails with exit 5,
// naming the close keys, unless --new said the new name was intended.
func confirmNewKey(c *cobra.Command, g *globals, tgt target.Target, key string, near []nearKey) error {
	what := describeNear(near)
	if !canPrompt(c, g) {
		return &Error{
			Code:     "KEY_SUSPECT",
			ExitCode: ExitConflict,
			Message:  fmt.Sprintf("%q is new in %s, but close keys exist there: %s", key, tgt, what),
			Run:      fmt.Sprintf("rerun with --new to create %q, or use the existing %q", key, near[0].name),
		}
	}
	w := c.ErrOrStderr()
	_, _ = fmt.Fprintf(w, "Warning: %q is new in %s, but close keys exist there: %s.\n", key, tgt, what)
	ok, err := confirm(c, g, fmt.Sprintf("Create %q anyway?", key))
	if err != nil {
		return err
	}
	if !ok {
		return &Error{
			Code:     "ABORTED",
			ExitCode: ExitConflict,
			Message:  fmt.Sprintf("%q was not created", key),
			Run:      fmt.Sprintf("nothing changed; rerun with --new to create %q", key),
		}
	}
	return nil
}

// describeNear names the close keys with their edit distance.
func describeNear(near []nearKey) string {
	parts := make([]string, 0, len(near))
	for _, n := range near {
		parts = append(parts, fmt.Sprintf("%s (line %d, %d edits away)", n.name, n.line, n.dist))
	}
	return strings.Join(parts, ", ")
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
	if !canPrompt(c, g) {
		return secret.Value{}, secret.ErrNoTerminal
	}
	in, _ := c.InOrStdin().(*os.File)
	if in == nil {
		return secret.Value{}, secret.ErrNoTerminal
	}
	return secret.Prompt(ctx, key, in, c.ErrOrStderr())
}

// changeJSON is the --json shape of set. Every key is always present; none
// can carry the value.
type changeJSON struct {
	Key          string `json:"key"`
	File         string `json:"file"`
	Action       string `json:"action"`
	Line         int    `json:"line"`
	ModeBefore   string `json:"mode_before"`
	ModeAfter    string `json:"mode_after"`
	Backup       string `json:"backup"`
	Preview      bool   `json:"preview"`
	NewFile      bool   `json:"new_file"`
	Clipboard    bool   `json:"clipboard"`
	Save         string `json:"save"`
	Restart      string `json:"restart"`
	RestartState string `json:"restart_state"`
}

// reportChange prints the change as a diff: one line per thing that changes
// (~ changed, + added, = unchanged). Under --preview it is the plan.
func reportChange(c *cobra.Command, g *globals, res keyfile.Result, o *setOpts) error {
	out := c.OutOrStdout()
	if g.json {
		return writeJSON(out, changeJSON{
			Key: res.Key, File: res.File, Action: string(res.Action), Line: res.Line,
			ModeBefore: modeString(res.ModeBefore), ModeAfter: modeString(res.ModeAfter),
			Backup: qualify(res.File, res.Backup), Preview: res.Preview, NewFile: res.NewFile,
			Clipboard: o.copy && res.Changed(), Save: o.save,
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
	switch {
	case res.NewFile:
		line(p.green("+"), "mode", modeString(res.ModeAfter)+" (new file)")
	case res.ModeBefore != res.ModeAfter:
		line(p.yellow("~"), "mode", modeString(res.ModeBefore)+" -> "+modeString(res.ModeAfter))
	}
	switch {
	case res.Backup != "":
		line(p.green("+"), "backup", qualify(res.File, res.Backup))
	case res.Preview && !res.NewFile:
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

// qualify prefixes a backup path with its host, matching how the file is
// shown.
func qualify(file, path string) string {
	if path == "" {
		return ""
	}
	if t, err := target.Parse(file); err == nil && t.Remote() {
		return t.Display(path)
	}
	return path
}

// modeString renders permission bits, with "" for a file that does not
// exist yet.
func modeString(m os.FileMode) string {
	if m == 0 {
		return ""
	}
	return octal(m)
}

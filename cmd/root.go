// Package cmd is keymaker's CLI surface: the Cobra command tree, flags,
// output streams and exit codes. The work itself lives in keyfile, confedit,
// secret and target, none of which import Cobra.
package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/spf13/keymaker/config"
)

// version is stamped at release time with -ldflags.
var version = "dev"

// docsBase is the root of the versioned web docs printed under every help.
const docsBase = "https://github.com/spf13/keymaker/blob/"

// globals holds the persistent flags, the resolved configuration and the
// working directory every command shares. One is built per command tree, so
// concurrent callers never share state.
type globals struct {
	json    bool
	noColor bool
	noInput bool
	quiet   bool
	verbose bool
	debug   bool
	timeout time.Duration
	// cancel releases the --timeout timer once the command returns.
	cancel context.CancelFunc
	// terseHelp is set when help was asked for with -h rather than --help.
	terseHelp bool

	// dir is the working directory discovery and the project config use.
	dir string
	// loader reads the layered config; nil means the platform default.
	loader *config.Loader
	// cfg is the merged config, loaded at most once per run.
	cfg     config.Config
	cfgDone bool
	cfgErr  error

	// promptIn buffers prompt answers for the whole run.
	promptIn *bufio.Reader
	// resolvedFile is the target a command settled on, for next-step hints
	// when -f was not typed.
	resolvedFile string
}

// Option configures a command tree. Options exist for embedding and tests;
// the shipped binary uses the defaults.
type Option func(*globals)

// WithDir makes discovery and the project config use dir instead of the
// process working directory.
func WithDir(dir string) Option {
	return func(g *globals) { g.dir = dir }
}

// WithUserConfigDir overrides the per-user config directory, which is
// otherwise the platform default ($XDG_CONFIG_HOME, ~/Library/Application
// Support, or %AppData%).
func WithUserConfigDir(dir string) Option {
	return func(g *globals) {
		g.loader = config.NewLoader(configPath(dir))
	}
}

// WithConfigLoader injects the layered config loader.
func WithConfigLoader(l *config.Loader) Option {
	return func(g *globals) { g.loader = l }
}

func configPath(dir string) string {
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "keymaker", "config.yaml")
}

// loadConfig reads the layered config once per run. Every command that needs
// defaults calls it; the others never touch the disk.
func (g *globals) loadConfig() (config.Config, error) {
	if !g.cfgDone {
		g.cfgDone = true
		loader := g.loader
		if loader == nil {
			loader = config.NewLoader("")
		}
		g.cfg, _, g.cfgErr = loader.Load(g.dir)
	}
	return g.cfg, g.cfgErr
}

// note prints one discovery or resolution step on stderr under --verbose.
func (g *globals) note(c *cobra.Command, format string, args ...any) {
	if !g.verbose {
		return
	}
	p := newPalette(c.ErrOrStderr(), g.noColor)
	_, _ = fmt.Fprintf(c.ErrOrStderr(), "%s %s\n", p.dim("›"), fmt.Sprintf(format, args...))
}

// NewRootCmd builds the keymaker command tree. Callers drive it with
// SetArgs/SetIn/SetOut/SetErr; Run adds exit codes and error rendering.
func NewRootCmd(opts ...Option) *cobra.Command {
	_, root := newRoot(opts)
	return root
}

func newRoot(opts []Option) (*globals, *cobra.Command) {
	g := &globals{dir: "."}
	for _, opt := range opts {
		opt(g)
	}
	root := &cobra.Command{
		Use:   "keymaker",
		Short: "Set secrets in config files without ever showing them",
		Long: `keymaker sets KEY=value in a dotenv, export, or systemd Environment= file,
locally or on a POSIX host over ssh. The value never appears on screen, in
process arguments, in logs, or in output: it travels from its source to the
file over pipes only. Every change backs the file up first.`,
		Example: examples(
			"Set a key in .env, typing its value at a hidden prompt",
			"keymaker set API_KEY",
			"Agent: rotate a key on a remote host to a new random value, JSON result",
			"keymaker set SESSION_SECRET -H myhost -f /etc/app.env --from random --json",
			"See what every discovered secret file holds, never a value",
			"keymaker list --json",
		),
		Version:       versionString(),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          func(c *cobra.Command, _ []string) error { return c.Help() },
		PersistentPreRunE: func(c *cobra.Command, _ []string) error {
			if g.verbose {
				g.quiet = false // -v wins over -q
			}
			if g.timeout < 0 {
				return usageError(c, fmt.Errorf("--timeout must be non-negative, got %s", g.timeout))
			}
			if g.timeout > 0 {
				ctx, cancel := context.WithTimeoutCause(c.Context(), g.timeout, context.DeadlineExceeded)
				c.SetContext(ctx)
				g.cancel = cancel
			}
			return nil
		},
	}
	root.SetVersionTemplate("keymaker {{.Version}}\n")
	root.SetFlagErrorFunc(flagError)

	pf := root.PersistentFlags()
	pf.BoolVar(&g.json, "json", false, "print JSON on stdout (errors as JSON on stderr)")
	pf.BoolVar(&g.noColor, "no-color", false, "disable color (also NO_COLOR=1 or TERM=dumb)")
	pf.BoolVar(&g.noInput, "no-input", false, "never prompt; fail with exit 2 instead (also CI=true)")
	pf.BoolVarP(&g.quiet, "quiet", "q", false, "silence progress and reports; data and --json output still print")
	pf.BoolVarP(&g.verbose, "verbose", "v", false, "print each step on stderr (wins over --quiet)")
	pf.BoolVar(&g.debug, "debug", false, "print stack traces for internal errors")
	pf.DurationVar(&g.timeout, "timeout", 0, "give up after this long, e.g. 30s or 5m (0 = no limit; includes prompt time)")

	root.AddGroup(
		&cobra.Group{ID: "resources", Title: "Resources:"},
		&cobra.Group{ID: "other", Title: "Other:"},
	)
	set := newSetCmd(g)
	set.GroupID = "resources"
	describe := newDescribeCmd(g)
	describe.GroupID = "resources"
	list := newListCmd(g)
	list.GroupID = "resources"
	backups := newBackupsCmd(g)
	backups.GroupID = "resources"
	ver := newVersionCmd(g)
	ver.GroupID = "other"
	root.AddCommand(set, describe, list, backups, ver)
	root.SetHelpCommandGroupID("other")
	root.SetCompletionCommandGroupID("other")
	root.SetHelpCommand(newHelpCmd(g))

	defaultHelp := root.HelpFunc()
	root.SetHelpFunc(func(c *cobra.Command, args []string) {
		out := c.OutOrStdout()
		if g.json {
			_ = writeJSON(out, schemaOf(c))
			return
		}
		if g.terseHelp {
			writeTerseHelp(c, out)
			_, _ = fmt.Fprintf(out, "\nRun '%s --help' for examples and details.\n", c.CommandPath())
			return
		}
		defaultHelp(c, args)
		_, _ = fmt.Fprintf(out, "\nDocs: %s\n", docsURL(c))
	})
	return g, root
}

// writeTerseHelp answers "how do I call this" for -h: the usage line and flag
// names only. --help adds descriptions, examples and the docs link.
func writeTerseHelp(c *cobra.Command, out io.Writer) {
	_, _ = fmt.Fprintf(out, "Usage:\n  %s\n", c.UseLine())
	inherited := map[string]bool{}
	c.InheritedFlags().VisitAll(func(f *pflag.Flag) { inherited[f.Name] = true })
	var local []string
	c.Flags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden && !inherited[f.Name] {
			local = append(local, flagLabel(f))
		}
	})
	if len(local) > 0 {
		_, _ = fmt.Fprintf(out, "\nFlags: %s\n", strings.Join(local, ", "))
	}
	if names := flagNames(c.InheritedFlags()); len(names) > 0 {
		_, _ = fmt.Fprintf(out, "Global flags: %s\n", strings.Join(names, ", "))
	}
}

func flagNames(flags *pflag.FlagSet) []string {
	var names []string
	flags.VisitAll(func(f *pflag.Flag) {
		if !f.Hidden {
			names = append(names, flagLabel(f))
		}
	})
	return names
}

func flagLabel(f *pflag.Flag) string {
	if f.Shorthand != "" {
		return "-" + f.Shorthand + ", --" + f.Name
	}
	return "--" + f.Name
}

// Run executes keymaker with args and returns the process exit code. It is
// the only entry point: main and the tests both go through it, so exit codes
// and error rendering are tested exactly as shipped.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, opts ...Option) (code int) {
	g, root := newRoot(opts)
	if e := legacyCommand(args); e != nil {
		writeError(stderr, e, g.json || hasFlag(args, "--json"), newPalette(stderr, g.noColor || hasFlag(args, "--no-color")))
		return e.ExitCode
	}
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	g.terseHelp = wantsTerseHelp(args)

	ran := root
	defer func() {
		if r := recover(); r != nil {
			e := &Error{
				Code:     "INTERNAL",
				ExitCode: ExitFailure,
				Message:  fmt.Sprintf("internal error: %v", r),
				Run:      "rerun with --debug and report the output at https://github.com/spf13/keymaker/issues",
			}
			writeError(stderr, e, g.json || hasFlag(args, "--json"), newPalette(stderr, g.noColor))
			if g.debug {
				_, _ = fmt.Fprintf(stderr, "%s\n", debug.Stack())
			}
			code = e.ExitCode
		}
	}()

	defer func() {
		if g.cancel != nil {
			g.cancel()
		}
	}()

	c, err := root.ExecuteContextC(ctx)
	if g.cancel != nil {
		g.cancel()
		g.cancel = nil
	}
	if c != nil {
		ran = c
	}
	if err == nil {
		return ExitOK
	}
	// Errors that never reached a RunE (unknown commands, bad arguments,
	// flag-group violations) are Cobra's usage errors.
	e, ok := errors.AsType[*Error](err)
	if !ok {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			e = classify(g, ran, causeOf(ctx, err))
		} else if ranCommand(ran) {
			e = classify(g, ran, err)
		} else if name, hint, found := legacyFlag(args); found {
			e = usageError(ran, fmt.Errorf("unknown flag: --%s; use %s", name, hint))
		} else {
			e = usageError(ran, err)
		}
	}
	writeError(stderr, e, g.json || hasFlag(args, "--json"), newPalette(stderr, g.noColor || hasFlag(args, "--no-color")))
	return e.ExitCode
}

// ranCommand reports whether c's RunE started; errors from before that point
// are usage errors.
func ranCommand(c *cobra.Command) bool {
	return c.Annotations != nil && c.Annotations[annRan] == "true"
}

const annRan = "keymaker/ran"

// markRan wraps a RunE so Run can tell runtime failures from usage errors.
func markRan(run func(*cobra.Command, []string) error) func(*cobra.Command, []string) error {
	return func(c *cobra.Command, args []string) error {
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations[annRan] = "true"
		return run(c, args)
	}
}

func causeOf(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		if _, ok := errors.AsType[SignalError](cause); ok {
			return cause
		}
	}
	return err
}

// hasFlag spots a boolean flag before Cobra has parsed anything, so even a
// flag parse error honors --json and --no-color.
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == name || a == name+"=true" {
			return true
		}
	}
	return false
}

func wantsTerseHelp(args []string) bool {
	for _, a := range args {
		if a == "--" || a == "--help" {
			return false
		}
		if a == "-h" {
			return true
		}
	}
	return false
}

// versionString prefers the release stamp and falls back to the module
// version that go install records in the build info.
func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// docsURL is the versioned README section for c.
func docsURL(c *cobra.Command) string {
	ref := versionString()
	if ref == "dev" || strings.ContainsAny(ref, "-+") {
		ref = "main"
	}
	anchor := strings.ReplaceAll(strings.TrimPrefix(c.CommandPath(), "keymaker"), " ", "-")
	anchor = strings.TrimPrefix(anchor, "-")
	if anchor == "" {
		return docsBase + ref + "/README.md"
	}
	return docsBase + ref + "/README.md#keymaker-" + anchor
}

// examples renders description/command pairs as a Cobra Example block. The
// "# description" line above each command is also what help --json returns.
func examples(pairs ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		if i > 0 {
			b.WriteString("\n\n")
		}
		_, _ = fmt.Fprintf(&b, "  # %s\n  %s", pairs[i], pairs[i+1])
	}
	return b.String()
}

type versionInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Go      string `json:"go"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

func newVersionCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the keymaker version",
		Example: examples(
			"Human",
			"keymaker version",
			"Agent: version, commit and platform as JSON",
			"keymaker version --json | jq -r .version",
		),
		Args: leafArgs,
		RunE: markRan(func(c *cobra.Command, _ []string) error {
			info := versionInfo{Version: versionString(), Go: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
			if bi, ok := debug.ReadBuildInfo(); ok {
				for _, s := range bi.Settings {
					if s.Key == "vcs.revision" {
						info.Commit = s.Value
					}
				}
			}
			if g.json {
				return writeJSON(c.OutOrStdout(), info)
			}
			_, _ = fmt.Fprintf(c.OutOrStdout(), "keymaker %s\n", info.Version)
			return nil
		}),
	}
}

func newHelpCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "help [command]",
		Short: "Help about any command",
		Long:  "Help prints the help for any command. With --json it prints the command's\nflags, examples and subcommands as JSON, for agents.",
		Example: examples(
			"Human",
			"keymaker help set",
			"Agent: the whole command tree as JSON",
			"keymaker help --json",
		),
		ValidArgsFunction: func(c *cobra.Command, args []string, _ string) ([]cobra.Completion, cobra.ShellCompDirective) {
			parent, _, err := c.Root().Find(args)
			if err != nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var names []cobra.Completion
			for _, sub := range parent.Commands() {
				if sub.IsAvailableCommand() {
					names = append(names, cobra.CompletionWithDesc(sub.Name(), sub.Short))
				}
			}
			return names, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: markRan(func(c *cobra.Command, args []string) error {
			target, rest, err := c.Root().Find(args)
			if err != nil || target == nil || len(rest) > 0 {
				return usageError(c, fmt.Errorf("unknown help topic %q", strings.Join(args, " ")))
			}
			if g.json {
				return writeJSON(c.OutOrStdout(), schemaOf(target))
			}
			target.InitDefaultHelpFlag()
			target.InitDefaultVersionFlag()
			return target.Help()
		}),
	}
}

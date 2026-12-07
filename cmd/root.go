// Package cmd is rotkey's CLI surface.
package cmd

import (
	"fmt"
	"os"
	"runtime/debug"

	"github.com/spf13/cobra"

	"github.com/spf13/rotkey/keyfile"
	"github.com/spf13/rotkey/secret"
	"github.com/spf13/rotkey/target"
)

// version is stamped at release time with -ldflags.
var version = "dev"

// NewRootCmd builds the rotkey command tree.
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "rotkey",
		Short: "Set a secret in a config file without it ever showing on screen",
		Long: `rotkey replaces KEY=value in a secret config file, locally or on a
POSIX host over ssh. The value never appears on screen, in process
arguments, in logs, or in output: it travels from its source to the
file over pipes only.

Value sources, exactly one:
  (default)   hidden prompt; requires a terminal
  --stdin     read the value from stdin
  --generate  hex:32|base64:32 cryptographic random
  --from-op   op://vault/item/field via the 1Password CLI

Targets:
  /path/to/file        local file
  host:/path/to/file   file on a POSIX host, via the system ssh

Run "rotkey set --help" and "rotkey check --help" for details.`,
		Version:       versionString(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE:          func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	root.SetVersionTemplate("rotkey {{.Version}}\n")
	root.AddCommand(newSetCmd(), newCheckCmd())
	return root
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

func newSetCmd() *cobra.Command {
	var (
		stdinFlag bool
		generate  string
		fromOp    string
		clip      bool
		saveOp    string
		add       bool
		keepMode  bool
		preview   bool
		jsonOut   bool
		restart   string
	)
	cmd := &cobra.Command{
		Use:   "set TARGET KEY",
		Short: "Set a secret in a config file",
		Long: `Set replaces KEY's value in TARGET, backing the file up first.

TARGET is a local path, or host:/path/to/file for a POSIX host over ssh.

The value comes from exactly one source: a hidden prompt (the default,
needs a terminal), --stdin, --generate, or --from-op. With --generate the
value can also be copied to the clipboard (--clip) and saved to 1Password
(--save-op).

The file is set to mode 600 unless --keep-mode is given. A preview
(--dry-run) reports the change without writing the file or a backup.

Output reports the key, the file, whether the value changed, and the
backup path. It never prints the value.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (clip || saveOp != "") && generate == "" {
				return fmt.Errorf("--clip and --save-op store a generated value; pass --generate")
			}
			tgt, err := target.Parse(args[0])
			if err != nil {
				return err
			}
			key := args[1]

			var val secret.Value
			switch {
			case generate != "":
				val, err = secret.Generate(generate)
			case fromOp != "":
				val, err = secret.FromOp(cmd.Context(), fromOp)
			case stdinFlag:
				val, err = secret.FromStdin(cmd.InOrStdin())
			default:
				in, _ := cmd.InOrStdin().(*os.File)
				val, err = secret.Prompt(key, in, cmd.ErrOrStderr())
			}
			if err != nil {
				return err
			}
			defer val.Zero()

			if clip {
				if err := secret.Clip(cmd.Context(), val); err != nil {
					return fmt.Errorf("copying to clipboard: %w", err)
				}
			}
			if saveOp != "" {
				if err := secret.SaveOp(cmd.Context(), saveOp, val); err != nil {
					return fmt.Errorf("saving to 1Password: %w", err)
				}
			}

			res, err := keyfile.Set(cmd.Context(), keyfile.Request{
				Target:   tgt,
				Key:      key,
				Value:    val,
				Add:      add,
				KeepMode: keepMode,
				Preview:  preview,
				Restart:  restart,
			})
			if err != nil {
				if res.Backup != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "backup kept at %s\n", res.Backup)
				}
				return err
			}
			return reportSet(cmd, res, jsonOut)
		},
	}
	cmd.Flags().BoolVar(&stdinFlag, "stdin", false, "read the value from stdin (one line, trailing newline stripped)")
	cmd.Flags().StringVar(&generate, "generate", "", "generate the value: hex:32 or base64:32 (N random bytes; bare hex/base64 means 32)")
	cmd.Flags().StringVar(&fromOp, "from-op", "", "read the value from 1Password: op://vault/item/field")
	cmd.Flags().BoolVar(&clip, "clip", false, "copy a --generate value to the clipboard")
	cmd.Flags().StringVar(&saveOp, "save-op", "", "save a --generate value to 1Password (op://vault/item[/section]/field), via JSON on stdin")
	cmd.Flags().BoolVar(&add, "add", false, "append the key when it is missing instead of erroring")
	cmd.Flags().BoolVar(&keepMode, "keep-mode", false, "keep the file's current mode instead of setting 0600")
	cmd.Flags().BoolVar(&preview, "dry-run", false, "preview: report the change without writing the file or a backup")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "agent-readable JSON output")
	cmd.Flags().StringVar(&restart, "restart", "", "restart this systemd unit on the target host after a successful write")
	cmd.MarkFlagsMutuallyExclusive("stdin", "generate", "from-op")
	return cmd
}

func newCheckCmd() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "check TARGET KEY",
		Short: "Report whether a key is set in a config file",
		Long: `Check reports whether KEY is present and non-empty in TARGET, the
file's mode, and whether the file differs from its newest backup. It
never prints the value. It exits non-zero when the key is missing or
empty.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			tgt, err := target.Parse(args[0])
			if err != nil {
				return err
			}
			res, err := keyfile.Check(cmd.Context(), tgt, args[1])
			if err != nil {
				return err
			}
			if jsonOut {
				return writeJSON(cmd, checkJSON{
					Key:               res.Key,
					File:              res.File,
					Present:           res.Present,
					NonEmpty:          res.NonEmpty,
					Mode:              fmt.Sprintf("%04o", res.Mode.Perm()),
					DiffersFromBackup: res.DiffersFromBackup,
					Backup:            res.Backup,
				})
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "key: %s\n", res.Key)
			fmt.Fprintf(out, "file: %s\n", res.File)
			fmt.Fprintf(out, "present: %t\n", res.Present)
			fmt.Fprintf(out, "non-empty: %t\n", res.NonEmpty)
			fmt.Fprintf(out, "mode: %04o\n", res.Mode.Perm())
			if res.Backup != "" {
				fmt.Fprintf(out, "differs from newest backup: %t\n", res.DiffersFromBackup)
				fmt.Fprintf(out, "newest backup: %s\n", res.Backup)
			}
			if !res.Present || !res.NonEmpty {
				return fmt.Errorf("key %s is missing or empty in %s", res.Key, res.File)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "agent-readable JSON output")
	return cmd
}

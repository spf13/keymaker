# rotkey

Set a secret in a config file without it ever showing on screen.

`rotkey` replaces `KEY=value` in a dotenv, `export`, or systemd
`Environment=` file — locally or on a POSIX host over ssh. The value never
appears on screen, in process arguments, in logs, or in output: it travels
from its source to the file over pipes only.

```
rotkey set .env DATABASE_URL            # hidden prompt (needs a terminal)
rotkey set .env DATABASE_URL --stdin    # value from stdin
rotkey set host:/etc/app.env API_KEY --generate hex:32 --clip
rotkey check .env DATABASE_URL          # present? non-empty? mode? backup drift?
```

## Install

```
go install github.com/spf13/rotkey@v0.1.0
```

or from a checkout:

```
make build    # ./rotkey
```

Runs on macOS, Linux and Windows (amd64 and arm64) as the *local* machine.
Remote targets must be POSIX hosts reachable with the system `ssh`.

## Usage

### `rotkey set TARGET KEY`

`TARGET` is a local path, or `host:/path/to/file` for a file on a POSIX
host reached over ssh. A single letter before the colon is a Windows drive
(`C:\x` stays local); bracketed IPv6 hosts (`[::1]:/path`) are accepted.

The value comes from exactly one source:

| Source | Flag |
|---|---|
| Hidden prompt (default; refuses to run without a terminal) | — |
| stdin, one line, trailing newline stripped | `--stdin` |
| Cryptographic random: `hex:32`, `base64:32` (N bytes; bare `hex`/`base64` = 32) | `--generate hex:32` |
| 1Password field, via `op read` | `--from-op op://vault/item/field` |

For a generated value, optionally:

| Sink | Flag |
|---|---|
| Clipboard (`pbcopy`, `wl-copy`/`xclip`, `clip.exe`), value piped to the tool | `--clip` |
| 1Password field, value piped as item JSON to `op item edit` (never in argv) | `--save-op op://vault/item/field` |

Safety flags:

- `--add` — append the key when missing, instead of erroring. The new line
  copies the file's existing format (`KEY=v`, `export KEY=v`, or
  `Environment=KEY=v`).
- `--keep-mode` — keep the file's current mode instead of setting 0600.
- `--dry-run` — **preview**: report the change without writing the file or
  a backup.
- `--restart UNIT` — after a successful write, `systemctl restart UNIT` on
  the target host and print `systemctl is-active UNIT`.
- `--json` — agent-readable output.

Output reports the key, the file, whether the value changed, and the backup
path — never the value, or any hash of it.

### `rotkey check TARGET KEY`

Reports whether the key is present and non-empty, the file mode, and
whether the file differs from its newest backup. Exits non-zero when the
key is missing or empty. Prints no value. `--json` for agent-readable
output.

## Examples

Owner, at a terminal:

```
$ rotkey set ~/.config/api.env API_TOKEN
Value for API_TOKEN (input hidden): …typed blind…
key: API_TOKEN
file: ~/.config/api.env
changed: true
backup: ~/.config/api.env.bak-rotkey-20261207T201738.328535170Z
```

Agent, rotating a remote key from the vault with no terminal involved:

```
$ rotkey set web01:/etc/webapp.env SESSION_SECRET --from-op op://Prod/session/secret
$ rotkey check web01:/etc/webapp.env SESSION_SECRET --json
{
  "key": "SESSION_SECRET",
  "file": "web01:/etc/webapp.env",
  "present": true,
  "non_empty": true,
  "mode": "0600",
  "differs_from_backup": false
}
```

Agent, generating a new API key and parking it where the owner can grab it:

```
$ rotkey set .env API_KEY --generate base64:32 --clip --save-op op://Prod/api/key
```

## How the value is protected

- **Sources**: the hidden prompt disables echo on the terminal; `--stdin`
  and `op read` deliver the value on a pipe.
- **Sinks**: the file is written from memory; the clipboard tool and
  `op item edit` receive the value on stdin. No child process ever gets the
  value in argv or the environment — locally or remotely.
- **Remote targets**: the file is read over ssh, edited in memory locally,
  and written back over ssh stdin with `cat > FILE`, which keeps the file's
  owner and inode. No remote awk, no value in any remote argv or env.
- **Backups**: before a write, the old bytes go to
  `FILE.bak-rotkey-<UTC timestamp>`, mode 600, never overwriting an
  existing backup (a collision gets a `-N` suffix).
- **Output**: the tool prints the key, the file, whether the value changed,
  and the backup path. `secret.Value` redacts itself in every format verb
  and in JSON, and subprocess diagnostics are scrubbed of the value before
  printing, so even a misbehaving helper cannot echo it.
- **Files**: mode 600 by default; local writes go through a temp file and
  rename so a crash never truncates the secret file; symlinks are resolved
  before the rewrite, and the original owner (uid/gid) is carried onto the
  new file so `sudo rotkey set` does not hand a service's config to root.

## Line formats

dotenv `KEY=v` (quoted or unquoted), `export KEY=v`, systemd
`Environment=KEY=v` and `Environment="KEY=v"`, CRLF files. The original
quote style is kept when the new value is representable in it. Values are
quoted when they contain whitespace, quotes, `$`, `#`, `=`, or a backslash:
single quotes first (literal everywhere), double quotes with escapes when a
single quote is present. A value containing both a single quote and a
dollar sign cannot be encoded safely in a dotenv line and is refused rather
than written ambiguously. Inline `# comment` annotations after a value are
preserved. Inside `Environment="KEY=v"`, the value is C-escaped for the
double-quoted context (systemd does not expand `$` there, so it stays
literal, while `%` is escaped as `%%` because systemd expands specifiers).
Environment= lines that carry several assignments
(`Environment="A=1" "B=2"`) are refused rather than partially rewritten.

## Threat model — and what this does *not* protect

rotkey protects the value from terminals, process listings, argv, logs and
transcripts on the machines it runs on. It cannot protect against:

- **Root and other local users.** Anyone who can read the file, your
  memory, your swap, or core dumps can read the secret. Backups are mode
  600 but they sit next to the file and are never pruned.
- **The remote host's trust boundary.** The value crosses ssh to the target
  host; a compromised or untrustworthy remote (`sshd`, root there, or
  anything watching that machine) sees it.
- **Shell history and agent transcripts.** rotkey never prints the value,
  but the *command you compose* is only as safe as where you compose it.
  `--from-op` keeps even the value's provenance out of the command line.
- **The 1Password CLI's own behavior.** `op` must be authenticated and is
  trusted with the value by design; rotkey only guarantees it reaches `op`
  through stdin and pipes, never argv.
- **Clipboard contents.** `--clip` puts the secret in your clipboard, where
  every other program can read it; it stays there until you overwrite it.
- **TTY input recording.** The prompt hides the value, but a terminal
  emulator that logs raw input, a screen recorder, or a keylogger still
  captures the keystrokes.
- **Network observers between you and ssh.** The transport is whatever ssh
  gives you; rotkey adds nothing.
- **Windows remotes.** Out of scope for v0.1.0: remote targets must be
  POSIX hosts.

## Development

```
make test      # full suite, including fake ssh/op/clipboard shims
make race      # -race
make vet
make cross     # linux/darwin/windows amd64/arm64 cross-builds
```

CI runs the tests on Ubuntu, macOS and Windows and cross-builds all six
targets.

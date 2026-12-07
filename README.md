# keymaker

Set secrets in config files without ever showing them.

`keymaker` creates and updates `KEY=value` lines in dotenv, `export`, and
systemd `Environment=` files — locally or on a POSIX host over ssh. The
value never appears on screen, in process arguments, in logs, or in
output: it travels from its source to the file over pipes only.

(Named for the Keymaker, who cut keys for doors nobody else could see.)

```
keymaker keys update API_KEY                            # .env, hidden prompt
keymaker keys update API_KEY -f web01:/etc/app.env --from random --preview
keymaker keys create SESSION_SECRET --from random --copy --save op://Prod/web/session
keymaker keys describe API_KEY --json | jq -e .non_empty
```

## Install

```
go install github.com/spf13/keymaker@v0.3.0
```

or from a checkout: `make build` (writes `./keymaker`). Release archives
for Linux, macOS and Windows (amd64, arm64), with `checksums.txt`, are
attached to each GitHub release and contain the binary, README and LICENSE.

The local side runs on macOS, Linux and Windows. Remote targets must be
POSIX hosts reachable with the system `ssh` (key-based, `BatchMode`);
Windows remotes are not supported. The 1Password CLI is optional and only
needed for `op://` sources (`--from`, `--save`).

## Commands

```
keymaker keys create KEY      add a key the file does not have yet
keymaker keys update KEY      replace the value of a key the file has
keymaker keys describe KEY    is it set? which line? file mode? newest backup?
keymaker keys list            every key, its line, set or empty — never values
keymaker backups list         the file's backups, oldest first
keymaker version              version (--json for build details)
keymaker help [command]       help (--json: the command tree for agents)
keymaker completion SHELL     bash | zsh | fish | powershell
```

Every `keys` and `backups` command takes `-f, --file`: a local path, or
`host:/path` on a POSIX host over ssh. It defaults to `.env`, or to
`$KEYMAKER_FILE` when that is set. A single letter before the colon is a
Windows drive (`C:\x` stays local); bracketed IPv6 hosts (`[::1]:/path`)
work.

### keymaker keys update

Replaces KEY's value, backing the file up first. A missing key exits 4
(use `keys create`). Setting the value the file already holds is a no-op
that exits 0 and says `unchanged`.

### keymaker keys create

Appends KEY in the line format the file already uses (`KEY=v`,
`export KEY=v`, or `Environment=KEY=v`). A key that is already there exits
5 (use `keys update`).

`create` and `update` share these flags:

| Flag | What it does |
|---|---|
| `--from SOURCE` | where the value comes from (below); default `prompt` |
| `--copy` | also copy the value to the clipboard (`pbcopy`, `wl-copy`/`xclip`, `clip`), over stdin |
| `--save op://vault/item[/section]/field` | also save it to an existing 1Password field, as item JSON on stdin to `op item edit` |
| `-n, --preview` | show the change and write nothing: no file, no backup, no clipboard, no 1Password |
| `--keep-mode` | keep the file's mode instead of setting 0600 |
| `--restart UNIT` | `systemctl restart UNIT` on the file's host after the write |

| `--from` | Value source |
|---|---|
| `prompt` (default) | hidden prompt; needs a terminal on stdin and stderr |
| `-` | stdin, one line, trailing newline stripped |
| `op://vault/item/field` | 1Password, via `op read` |
| `random[:hex\|base64[:BYTES]]` | cryptographic random; default hex, 32 bytes |

The output is the change, one line per thing that changes (`~` changed,
`+` added, `=` unchanged). `--preview` prints the same lines as a plan:

```
$ keymaker keys update API_KEY -f web01:/etc/app.env --from random --preview
~ API_KEY    line 3 of web01:/etc/app.env
~ mode       0644 -> 0600
+ backup     web01:/etc/app.env.bak-keymaker-<UTC time>
Preview only: nothing was written. Run again without --preview to apply.
```

With `--copy` or `--save`, every precondition (file readable, key present
or absent, value encodable, clipboard tool installed) is checked before the
value leaves the process, so a doomed change never half-happens.

### keymaker keys describe

```
$ keymaker keys describe API_KEY
key     API_KEY
file    .env
line    3
value   ✓ set
mode    0600
backup  .env.bak-keymaker-20261207T220543.645605313Z (differs from file)
```

A missing key exits 4. An empty value exits 0 and reports `✗ empty`
(`"non_empty": false` in JSON). "Same as file" next to the backup means
the last rotation was reverted, or the service may still hold the old value.

### keymaker keys list / keymaker backups list

At a terminal, `keys list` prints a table; piped (or with `--plain`) it
prints `KEY<TAB>LINE<TAB>set|empty` records with no header, so `cut -f1`
gives key names. An empty file prints nothing piped, `[]` under `--json`,
and a sentence at a terminal; all exit 0. `backups list` prints one path per
line; `--limit N` keeps the newest N.

## For scripts and agents

- **Streams.** stdout carries only the requested data. Prompts, progress,
  hints, warnings and errors go to stderr.
- **`--json`** on every command: one JSON document on stdout. Keys are
  never renamed or removed within a major version; new keys may be added.
- **Errors** say what failed and the next step:

  ```
  Error: key not found: API_KEY in .env
  Run: keymaker keys list -f .env   (or add it: keymaker keys create API_KEY -f .env)
  ```

  Under `--json`, stdout stays empty and stderr gets one object:

  ```json
  {"error":{"code":"KEY_NOT_FOUND","exit_code":4,"message":"key not found: API_KEY in .env","run":"keymaker keys list -f .env   (or add it: keymaker keys create API_KEY -f .env)","retryable":false}}
  ```

- **No prompts without a terminal.** The hidden prompt runs only when stdin
  and stderr are both terminals and neither `--no-input` nor `CI=true` is
  set. Otherwise keymaker exits 2 naming `--from`.
- **`keymaker help --json`** returns the whole command tree (flags,
  examples, docs URLs); `keymaker help keys update --json` one command.

### Exit codes

| Code | Meaning | Error codes |
|---|---|---|
| 0 | success, `--preview`, `unchanged`, empty list, help, version | |
| 1 | runtime failure (ssh transport, write, `op`, timeout) | `FAILED`, `TIMEOUT`†, `HOST_UNREACHABLE`† |
| 2 | invalid usage: unknown command or flag, bad argument, missing input without a terminal | `USAGE`, `INPUT_REQUIRED`, `EMPTY_VALUE` |
| 3 | authentication or permission | `SSH_AUTH`, `OP_AUTH`, `PERMISSION_DENIED` |
| 4 | not found: file, key, or 1Password item | `FILE_NOT_FOUND`, `KEY_NOT_FOUND`, `OP_NOT_FOUND` |
| 5 | conflict or failed precondition | `KEY_EXISTS`, `DUPLICATE_KEY`, `UNSUPPORTED_LINE`, `VALUE_UNENCODABLE`, `NO_CLIPBOARD` |
| 130 / 143 | interrupted by SIGINT / SIGTERM; the terminal is restored | `INTERRUPTED`† |

† `"retryable": true`.

### Global flags

| Flag | |
|---|---|
| `--json` | JSON on stdout; JSON errors on stderr |
| `-q, --quiet` | silence progress and human reports; data and `--json` output still print |
| `-v, --verbose` | each step on stderr (wins over `-q`) |
| `--no-color` | no ANSI color (also `NO_COLOR`, `TERM=dumb`; color is off whenever the stream is not a terminal, and never the only signal) |
| `--no-input` | never prompt (also `CI=true`) |
| `--timeout D` | give up after D (`30s`, `5m`); bounds the hidden prompt and the `--from -` stdin read, and nothing is written after it; default none |
| `--debug` | stack trace on internal errors |

### Environment

| Variable | |
|---|---|
| `KEYMAKER_FILE` | default for `-f/--file` |
| `NO_COLOR`, `TERM=dumb` | disable color |
| `CI` | `true` disables prompts |

keymaker has no config file: every setting is about one invocation or one
session. It writes only the file you name, its `.bak-keymaker-*` backups
beside it, and a same-directory temp file it renames into place.

### Network

keymaker touches the network only when you ask it to: `ssh` for
`host:/path` targets and `--restart` on them, and the 1Password CLI for
`op://` references. Shell completion never reaches the network (it reads
local files only). No telemetry, no update checks.

### Migrating from rotkey v0.1

| rotkey v0.1 | keymaker |
|---|---|
| `rotkey set FILE KEY` | `keymaker keys update KEY -f FILE` |
| `rotkey set FILE KEY --add` | `keymaker keys create KEY -f FILE` |
| `rotkey check FILE KEY` | `keymaker keys describe KEY -f FILE` |
| `--stdin` | `--from -` |
| `--generate hex:32` | `--from random:hex:32` |
| `--from-op op://…` | `--from op://…` |
| `--clip` / `--save-op op://…` | `--copy` / `--save op://…` (any source, not only generated) |
| `--dry-run` | `-n, --preview` |
| `FILE.bak-rotkey-*` | `FILE.bak-keymaker-*` |

Typing an old flag exits 2 and names its replacement.

## How the value is protected

- **Sources**: the hidden prompt disables echo on the terminal; `--from -`
  and `op read` deliver the value on a pipe.
- **Sinks**: the file is written from memory; the clipboard tool and
  `op item edit` receive the value on stdin. No child process ever gets the
  value in argv or the environment — locally or remotely.
- **Remote targets**: the file is read over ssh, edited in memory locally,
  and sent back over ssh stdin into a mode-600 temp file beside it. Only
  once every byte has arrived (the size is checked) is it copied over the
  file with `cat >`, which keeps the file's owner and inode; a dropped
  connection never truncates the live file. No remote awk, no value in any
  remote argv or env.
- **Backups**: before a write, the old bytes go to
  `FILE.bak-keymaker-<UTC timestamp>`, mode 600, never overwriting an
  existing backup (a collision gets a `-N` suffix).
- **Output**: the tool prints the key, its line, the file, the mode
  change, and the backup path — never the value, its length, or a hash. `secret.Value` redacts itself in every format verb
  and in JSON, and subprocess diagnostics are scrubbed of the value before
  printing, so even a misbehaving helper cannot echo it.
- **Files**: mode 600 by default; local writes go through a temp file and
  rename so a crash never truncates the secret file; symlinks are resolved
  before the rewrite, and the original owner (uid/gid) is carried onto the
  new file so `sudo keymaker keys update` does not hand a service's config to root.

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

keymaker protects the value from terminals, process listings, argv, logs and
transcripts on the machines it runs on. It cannot protect against:

- **Root and other local users.** Anyone who can read the file, your
  memory, your swap, or core dumps can read the secret. Backups are mode
  600 but they sit next to the file and are never pruned
  (`keymaker backups list` shows them).
- **The remote host's trust boundary.** The value crosses ssh to the target
  host; a compromised or untrustworthy remote (`sshd`, root there, or
  anything watching that machine) sees it.
- **Shell history and agent transcripts.** keymaker never prints the value,
  but the *command you compose* is only as safe as where you compose it.
  `--from op://…` keeps even the value's provenance out of the command line.
- **The 1Password CLI's own behavior.** `op` must be authenticated and is
  trusted with the value by design; keymaker only guarantees it reaches `op`
  through stdin and pipes, never argv.
- **Clipboard contents.** `--copy` puts the secret in your clipboard, where
  every other program can read it; it stays there until you overwrite it.
- **TTY input recording.** The prompt hides the value, but a terminal
  emulator that logs raw input, a screen recorder, or a keylogger still
  captures the keystrokes.
- **Network observers between you and ssh.** The transport is whatever ssh
  gives you; keymaker adds nothing.
- **Windows remotes.** Out of scope: remote targets must be POSIX hosts.

## License

keymaker is licensed under the [Mozilla Public License 2.0](LICENSE)
(MPL-2.0). You may use, modify and distribute it, including in closed
source products; changes to MPL-covered files must be published under the
same license. The MPL is file-level copyleft, so separate files you add are
yours to license as you wish.

## Development

```
make test      # full suite: fake ssh/op/clipboard shims, pty prompt tests
make race      # -race
make vet
make cross     # linux/darwin/windows × amd64/arm64 cross-builds
```

CI runs the tests on Ubuntu, macOS and Windows, cross-builds all six
targets, and runs `golangci-lint`. Tagging `v*` publishes release archives and `checksums.txt` with
GoReleaser.

# keymaker

Set secrets in config files without ever showing them.

`keymaker` sets `KEY=value` lines in dotenv, `export`, and systemd
`Environment=` files — locally or on a POSIX host over ssh. The value never
appears on screen, in process arguments, in logs, or in output: it travels
from its source to the file over pipes only.

(Named for the Keymaker, who cut keys for doors nobody else could see.)

```
keymaker set API_KEY                              # updates .env, hidden prompt
keymaker set SESSION_SECRET --from random -H myhost --preview
keymaker describe API_KEY --json | jq -e .non_empty
keymaker list                                     # every secret file, key names only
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
keymaker set KEY           create or update KEY (upsert), backing up first
keymaker describe KEY      is it set? which line? file mode? newest backup?
keymaker list              every discovered file and its keys, set or empty
keymaker backups           the backups of the target file(s), oldest first
keymaker version           version (--json for build details)
keymaker help [command]    help (--json: the command tree for agents)
keymaker completion SHELL  bash | zsh | fish | powershell
```

Every command that touches a file takes:

| Flag | What it does |
|---|---|
| `-f, --file <path>` | the file: a local path, or `host:/path` over ssh |
| `-H, --host <host>` | act on this host over ssh; `-f` then names a path there |

`-h` stays terse help; `--help` is the full help with examples.

A single letter before the colon is a Windows drive (`C:\x` stays local);
bracketed IPv6 hosts (`[::1]:/path`) work. `-H host -f /etc/app.env` and
`-f host:/etc/app.env` are the same target; passing both ways with two
different hosts exits 2 rather than guessing.

## Choosing the file

You name the file with `-f`, or `keymaker` picks it:

1. **`set` and `describe`** look for `KEY` in every secret file they find.
   - Found in exactly one: that file is used; no `-f` needed.
   - Found in several: at a terminal you get a numbered choice and a
     `Hint: next time run -f <path>`. Piped, `--no-input`, `CI=true` or
     `--json` exits 2 and lists the matching files.
   - Not found yet: `default_file` from the config, else the only secret
     file found, else `./.env` locally (created mode 600 on write). On a
     host with no files and no `default_file`, exits 2 telling you to pass
     `-f`.
2. **`list`** shows every secret file it finds, grouped.
3. **`backups`** uses `-f`, the configured `default_file`, the only secret
   file found, or every file found.

**Local discovery** is a shallow scan of the working directory for `.env`,
`.env.local` and `*.env`, sorted by name. `*.bak-keymaker-*`,
`.env.example`, `.env.sample` and `.env.template` are skipped.

**Remote discovery** is one `BatchMode` ssh probe of the host's configured
`files` patterns plus the usual secret paths: `~/.env`, `~/.config/*.env`,
`~/.config/*/*.env`, `~/.secrets/*.env`. Paths that cannot be read are
skipped; `--verbose` names them. A path or glob from the config is
validated against a strict character set before it can reach the remote
shell, so a hostile config cannot inject commands.

## keymaker set

`set` is idempotent: it creates `KEY` when the file does not have it and
replaces its value when it does, backing the file up first. Setting the
value the file already holds writes nothing and exits 0 (`unchanged`).

A new key that is one or two edits from an existing key is almost always a
typo:

```
$ keymaker set API_KYE
Warning: "API_KYE" is new in .env, but close keys exist there: API_KEY (line 1, 2 edits away).
Create "API_KYE" anyway? [y/N]:
```

At a terminal it asks. Piped, with `--no-input`, `CI=true` or `--json` it
fails with exit 5 and names the close keys, so a script never adds a
near-duplicate by accident. `--new` says the new name was intended.

| Flag | What it does |
|---|---|
| `--new` | fail with exit 5 if `KEY` already exists; skips the typo prompt |
| `--existing` | fail with exit 4 if `KEY` does not exist yet |
| `--from SOURCE` | where the value comes from (below); default `prompt` |
| `--copy` | also copy the value to the clipboard (`pbcopy`, `wl-copy`/`xclip`, `clip`), over stdin |
| `--save op://vault/item[/section]/field` | also save it to an existing 1Password field, as item JSON on stdin to `op item edit` |
| `-n, --preview` | show the change and write nothing: no file, no backup, no clipboard, no 1Password |
| `--keep-mode` | keep the file's mode instead of setting 0600 |
| `--restart UNIT` | `systemctl restart UNIT` on the file's host after the write |

`--new --existing` is contradictory and exits 2.

| `--from` | Value source |
|---|---|
| `prompt` (default) | hidden prompt; needs a terminal on stdin and stderr |
| `-` | stdin, one line, trailing newline stripped |
| `op://vault/item/field` | 1Password, via `op read` |
| `random[:hex\|base64[:BYTES]]` | cryptographic random; default hex, 32 bytes |

The output is the change, one line per thing that changes (`~` changed,
`+` added, `=` unchanged). `--preview` prints the same lines as a plan:

```
$ keymaker set API_KEY -H myhost -f /etc/app.env --from random --preview
~ API_KEY    line 3 of myhost:/etc/app.env
~ mode       0644 -> 0600
+ backup     myhost:/etc/app.env.bak-keymaker-<UTC time>
Preview only: nothing was written. Run again without --preview to apply.
```

With `--copy` or `--save`, every precondition (file readable, key present
or absent, value encodable, clipboard tool installed) is checked before the
value leaves the process, so a doomed change never half-happens.

## keymaker describe

```
$ keymaker describe API_KEY
key     API_KEY
file    .env
line    3
value   ✓ set
mode    0600
backup  .env.bak-keymaker-20261207T220543.645605313Z (differs from file)
```

It finds the file the same way `set` does. A missing key exits 4. An empty
value exits 0 and reports `✗ empty` (`"non_empty": false` in JSON). "Same
as file" next to the backup means the last rotation was reverted, or the
service may still hold the old value.

## keymaker list

At a terminal, each file gets a header with its mode and its keys below it:

```
$ keymaker list
.env (0600)
  API_KEY      line 1   ✓ set
  EMPTY        line 2   ✗ empty

prod-box:~/.config/app.env (0600)
  DB_PASSWORD  line 1   ✓ set
```

Piped, or with `--plain`, it prints one tab-separated record per key with
no header: `file`, `key`, `line`, `set|empty`.

```
$ keymaker list --plain
.env	API_KEY	1	set
prod-box:~/.config/app.env	DB_PASSWORD	1	set
```

`--json` prints an array of files; `host` is omitted for local files:

```json
[
  {
    "file": ".env",
    "mode": "0600",
    "keys": [{"key": "API_KEY", "line": 1, "empty": false}]
  },
  {
    "host": "prod-box",
    "file": "~/.config/app.env",
    "mode": "0600",
    "keys": [{"key": "DB_PASSWORD", "line": 1, "empty": false}]
  }
]
```

No file found prints nothing piped, `[]` under `--json`, and a sentence at
a terminal; all exit 0. A value is never printed, in any mode.

## keymaker backups

Every change copies the old file to `FILE.bak-keymaker-<UTC time>`, mode
600, never overwriting an earlier one. Backups are never pruned
automatically. `keymaker backups` prints one path per line, oldest first;
`--limit N` keeps the newest N per file. A remote path is printed as
`host:path` so it is usable as a target.

## Configuration

Every setting is optional. Precedence, highest first:

1. `-f/--file` and `-H/--host` flags
2. `$KEYMAKER_FILE` and `$KEYMAKER_HOST`
3. the project file `./.keymaker.yaml`
4. the per-user file:
   - `$XDG_CONFIG_HOME/keymaker/config.yaml` (Linux, BSD)
   - `~/Library/Application Support/keymaker/config.yaml` (macOS)
   - `%APPDATA%\keymaker\config.yaml` (Windows)
5. auto-discovery

The project file wins where both set the same value; hosts merge per host.
Schema:

```yaml
default_file: .env
hosts:
  myhost:
    default_file: ~/.config/env/secrets.env
    files:
      - ~/.env
      - ~/.config/*/*.env
```

`default_file` is where a new key goes when the config names no other file.
`hosts.<host>.files` adds glob patterns to that host's discovery; the
well-known paths are always probed. Host aliases are matched
case-insensitively and may be FQDNs such as `web01.example.com`. Patterns must be plain paths and globs (letters,
digits, `. / ~ + * ? -`): anything that could change a remote shell command
is refused as invalid usage. A key the schema does not define is invalid
too (exit 2), rather than silently ignored and quietly changing where a
secret lands.

### Trust boundary

Your per-user file is trusted: it is your own choice of defaults, so it may
name any `default_file`, local or `host:path`. The project file is not — a
repository you clone can ship one — so `./.keymaker.yaml` may only name local
files. A remote `default_file`, or a `hosts.<host>.default_file` naming a
remote file, in the project file is refused as invalid usage (exit 2) before
any ssh runs; pass `-f host:path` or keep that default in your own config.
`hosts.<host>.files` is still read from the project file, but only for a host
you name with `-H`, so a repository can never redirect a new secret to a host
you did not ask for.

## For scripts and agents

- **Streams.** stdout carries only the requested data. Prompts, progress,
  hints, warnings and errors go to stderr.
- **`--json`** on every command: one JSON document on stdout. Keys are
  never renamed or removed within a major version; new keys may be added.
- **Errors** say what failed and the next step:

  ```
  Error: key not found: API_KEY in .env
  Run: keymaker describe API_KEY -f .env   (or add it: keymaker set API_KEY -f .env)
  ```

  Under `--json`, stdout stays empty and stderr gets one object:

  ```json
  {"error":{"code":"KEY_NOT_FOUND","exit_code":4,"message":"key not found: API_KEY in .env","run":"keymaker describe API_KEY -f .env   (or add it: keymaker set API_KEY -f .env)","retryable":false}}
  ```

- **No prompts without a terminal.** A prompt runs only when stdin and
  stderr are both terminals and neither `--no-input`, `CI=true` nor
  `--json` is set. Otherwise keymaker exits with the documented code and
  names the flag that answers the question.
- **`keymaker help --json`** returns the whole command tree (flags,
  examples, docs URLs); `keymaker help set --json` one command.
- `keymaker keys ...` and `keymaker backups list` exited in this release;
  typing them exits 2 and names the replacement.

### Exit codes

| Code | Meaning | Error codes |
|---|---|---|
| 0 | success, `--preview`, `unchanged`, empty results, help, version | |
| 1 | runtime failure (ssh transport, write, `op`, timeout) | `FAILED`, `TIMEOUT`†, `HOST_UNREACHABLE`† |
| 2 | invalid usage: unknown command or flag, bad argument, ambiguous file, missing input without a terminal | `USAGE`, `INPUT_REQUIRED`, `EMPTY_VALUE` |
| 3 | authentication or permission | `SSH_AUTH`, `OP_AUTH`, `PERMISSION_DENIED` |
| 4 | not found: file, key, or 1Password item | `FILE_NOT_FOUND`, `KEY_NOT_FOUND`, `OP_NOT_FOUND` |
| 5 | conflict or failed precondition | `KEY_EXISTS`, `KEY_SUSPECT`, `ABORTED`, `DUPLICATE_KEY`, `UNSUPPORTED_LINE`, `VALUE_UNENCODABLE`, `NO_CLIPBOARD` |
| 130 / 143 | interrupted by SIGINT / SIGTERM; the terminal is restored | `INTERRUPTED`† |

† `"retryable": true`.

### Global flags

| Flag | |
|---|---|
| `--json` | JSON on stdout; JSON errors on stderr |
| `-q, --quiet` | silence progress and human reports; data and `--json` output still print |
| `-v, --verbose` | each step, and skipped files, on stderr (wins over `-q`) |
| `--no-color` | no ANSI color (also `NO_COLOR`, `TERM=dumb`; color is off whenever the stream is not a terminal, and never the only signal) |
| `--no-input` | never prompt (also `CI=true`) |
| `--timeout D` | give up after D (`30s`, `5m`); bounds prompts and the `--from -` stdin read, and nothing is written after it; default none |
| `--debug` | stack trace on internal errors |

### Environment

| Variable | |
|---|---|
| `KEYMAKER_FILE` | default for `-f/--file` |
| `KEYMAKER_HOST` | default for `-H/--host` |
| `NO_COLOR`, `TERM=dumb` | disable color |
| `CI` | `true` disables prompts |

keymaker writes only the file you name (or the one it deduced), its
`.bak-keymaker-*` backups beside it, and a same-directory temp file it
renames into place. It never writes a config file.

### Network

keymaker touches the network only when you ask it to: `ssh` for a host
given with `-H` or `host:/path`, and the 1Password CLI for `op://`
references. Shell completion never reaches the network (it reads local
files only). No telemetry, no update checks.

### Migrating from keymaker v0.3 and rotkey v0.1

| Before | Now |
|---|---|
| `keymaker keys update KEY -f FILE` | `keymaker set KEY -f FILE` |
| `keymaker keys create KEY -f FILE` | `keymaker set KEY --new -f FILE` |
| `keymaker keys describe KEY` | `keymaker describe KEY` |
| `keymaker keys list` | `keymaker list` |
| `keymaker backups list` | `keymaker backups` |
| `rotkey set FILE KEY` | `keymaker set KEY -f FILE` |
| `rotkey set FILE KEY --add` | `keymaker set KEY --new -f FILE` |
| `rotkey check FILE KEY` | `keymaker describe KEY -f FILE` |
| `--stdin` | `--from -` |
| `--generate hex:32` | `--from random:hex:32` |
| `--from-op op://…` | `--from op://…` |
| `--clip` / `--save-op op://…` | `--copy` / `--save op://…` (any source, not only generated) |
| `--dry-run` | `-n, --preview` |
| `FILE.bak-rotkey-*` | `FILE.bak-keymaker-*` |

Typing an old command or old flag exits 2 and names its replacement.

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
  remote argv or env. A leading `~` in a remote path is expanded from the
  remote `$HOME` without ever passing unquoted input to the shell.
- **Backups**: before a write, the old bytes go to
  `FILE.bak-keymaker-<UTC timestamp>`, mode 600, never overwriting an
  existing backup (a collision gets a `-N` suffix). A file created from
  scratch has nothing to back up.
- **Output**: the tool prints the key, its line, the file, the mode
  change, and the backup path — never the value, its length, or a hash.
  `secret.Value` redacts itself in every format verb and in JSON, and
  subprocess diagnostics are scrubbed of the value before printing, so even
  a misbehaving helper cannot echo it.
- **Files**: mode 600 by default; local writes go through a temp file and
  rename so a crash never truncates the secret file; symlinks are resolved
  before the rewrite, and the original owner (uid/gid) is carried onto the
  new file so `sudo keymaker set` does not hand a service's config to root.
  Concurrent local writers serialize on a Unix flock, with an inode re-check
  after the lock is taken.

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
  (`keymaker backups` shows them).
- **The remote host's trust boundary.** The value crosses ssh to the target
  host; a compromised or untrustworthy remote (`sshd`, root there, or
  anything watching that machine) sees it.
- **A hostile `.keymaker.yaml` in a cloned repository.** The project file is
  untrusted and may only name local files and per-host discovery patterns; a
  remote default from it is refused (exit 2), and its per-host patterns are
  used only for a host you name with `-H`. A repository can still choose a
  local path such as `.env`, so run `-f` in code you do not trust.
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

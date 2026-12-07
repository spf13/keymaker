# Security Policy

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**
(https://github.com/spf13/keymaker/security/advisories/new). Do not open a
public issue, and do not paste a real secret into a report.

Please include:

- the keymaker version (`keymaker version --json`), OS and architecture;
- the exact command and a minimal repro;
- what leaked or what was written, and where you observed it;
- the impact you believe it has.

You can expect an acknowledgement within about a week. Fixes ship in a
patch release with a coordinated advisory when the report is confirmed.

## Scope

keymaker's core promise is that the value never reaches a terminal, a log
line, a process argument list, or a child process's environment. Reports
that break that promise — including a backup left too permissive, a remote
temp file that outlives the command, or ANSI/JSON output that carries the
value — are in scope.

The threats listed under "Threat model — and what this does not protect" in
the [README](README.md) are documented limits, not vulnerabilities: local
root, a compromised remote host, clipboard readers, keyloggers, and shell
history on the machine where you compose the command.

Only the latest release is supported with security fixes.

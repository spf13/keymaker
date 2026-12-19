# Contributing

Thanks for helping. keymaker handles secrets, so changes that touch value
handling get extra scrutiny.

## Before you start

- Open an issue first for anything larger than a bug fix, so the design can
  be agreed before you write code.
- Security problems go to [SECURITY.md](SECURITY.md), never a public issue.

## Development

Requires Go 1.26 or newer and `make`. On Linux and macOS, `golangci-lint`
v2 is used by the lint target; if it is not on `PATH`, set
`GOLANGCI_LINT=/path/to/golangci-lint`.

```
make test    # unit + contract + pty tests with fake ssh/op/clipboard shims
make race
make vet
make cross   # linux/darwin/windows x amd64/arm64
make lint    # golangci-lint (errcheck, govet, staticcheck, unused)
```

Tests run on Linux, macOS and Windows in CI; the pty tests are POSIX-only.
Keep the sentinel scans (the value must never reach output, argv or a child
environment) and the exit-code/stream contracts green: they are the
product, not decoration. Add a test with every behavior change.

## Pull requests

- One logical change per PR, with a test that fails without it.
- Run `gofmt -l .` (must print nothing), `go vet ./...`, `make test` and
  `make lint` before pushing.
- Describe the user-visible effect and the verification you ran.

## License

By contributing you agree that your contribution is licensed under the
Mozilla Public License 2.0, the same terms as the project ([LICENSE](LICENSE)).

## Developer Certificate of Origin (DCO)

All contributions must include a [Developer Certificate of Origin (DCO) 1.1](https://developercertificate.org/) sign-off in each commit message (`git commit -s`), certifying that you have the right to submit the code under this project's license. There is no CLA.

```bash
git commit -s -m "Your commit message"
```

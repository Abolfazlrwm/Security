# Contributing to Security

Thanks for wanting to improve the toolkit! This guide covers the dev
setup, the rules the codebase follows, and how releases are cut.

## Ground rules

- **Authorized use only.** Contributions that make the tools easier to
  use against systems without permission (stealth or evasion features,
  credential-theft helpers, and similar) will be rejected. The toolkit
  is for education, CTFs and testing systems you own or are permitted
  to test.
- **Standard library only.** The Python tools and the test harness must
  run with a bare `python3` (3.11+); dirbrute must build with a plain
  `go build`. If a feature truly needs a dependency, discuss it in an
  issue first.
- Keep every tool a single self-contained file next to its wordlists.

## Development setup

Requirements: Python 3.11+ (CI tests 3.11 through 3.14), Go 1.19+ (CI uses
1.23) and GNU make.

```console
$ git clone https://github.com/Abolfazlrwm/Security.git
$ cd Security
$ make build                  # compile dirbrute
$ python3 tests/integration.py
ALL CHECKS PASSED
```

`tests/integration.py` is self-contained (standard library only): it
starts a local demo webserver, runs hashcrack (plain lookup, rule
chain, salted digest, built-in wordlist fallback), drives a real
dirbrute scan including wildcard filtering, scans and audits the demo
server with port-scanner and web-audit, and finishes with an
end-to-end recon-pipeline run whose HTML report is validated. If your
change touches any tool the harness must pass; if it adds behaviour,
extend the unit tests in `tests/unit/` (and the harness) to cover it.

## Commit style

Conventional Commits, lowercase, imperative:

```
feat(hashcrack): add sha3-256 support
fix(dirbrute): skip wildcard responses on 3xx redirects
docs: expand release docs with artifact table
ci: pin pyinstaller to >=6,<7
```

`feat`, `fix`, `docs`, `ci`, `test`, `refactor` and `chore` are all
fine. One logical change per commit keeps release bisecting possible.

## Pull requests

1. Fork, create a branch (`feat/...`, `fix/...`).
2. Make the change, keep it minimal and focused.
3. Run the gates locally — CI runs exactly these on Linux, macOS and
   Windows, so anything passing locally passes remotely:

   | Gate | Command |
   | --- | --- |
   | Python unit tests | `make test` |
   | Python syntax (all tools) | `python -m compileall subdomain-enum hashcrack recon-pipeline port-scanner takeover-check web-audit jwt-analyzer cve-lookup` |
   | Go formatting (hard tabs, no CRLF) | `gofmt -l dirbrute` must print nothing |
   | Go unit tests | `make gotest` |
   | Go vet and build | `cd dirbrute && go vet ./... && go build -o dirbrute .` |
   | Integration harness | `python3 tests/integration.py` |

   One command for everything: `make check`.

4. Open the PR with a short description of what changed and why.

For Go, format with `gofmt` (hard tabs). On Windows set
`git config --global core.autocrlf false` so CRLF never reaches the
tree — CI enforces it. The full CI/CD pipeline is documented in
[docs/actions.md](docs/actions.md).

## Defensive report coverage

JWT and web-audit report changes have a separate read-only GitHub Actions
check on Linux (Python 3.11) and Windows (Python 3.13). Each tool must reach
85% combined statement and branch coverage on its own. Tests use synthetic
JWTs, mocked TLS responses, and a loopback HTTP fixture, not external targets.
This check supplements the full test suite; it does not measure other tools.

From the repo root, with a development virtual environment active:

```console
python -m pip install --only-binary=:all: --require-hashes --no-deps -r requirements/coverage.txt
python -m coverage run --branch --include="*/jwt_analyzer.py,*/web_audit.py" -m unittest discover -s tests/unit -p test_jwt_analyzer.py
python -m coverage run --append --branch --include="*/jwt_analyzer.py,*/web_audit.py" -m unittest discover -s tests/unit -p test_web_audit.py
python -m coverage report --precision=1 --show-missing --fail-under=85 jwt-analyzer/jwt_analyzer.py
python -m coverage report --precision=1 --show-missing --fail-under=85 web-audit/web_audit.py
```

Coverage is a development dependency only. No package installation is needed
to run the applications or their unit tests without instrumentation.

## Cutting a release

Releases are tag-driven; the workflow builds and attaches the binaries
automatically. Tag names must match `<tool>-v<semver>` where tool is
`dirbrute`, `subdomain-enum`, `hashcrack`, `port-scanner`,
`takeover-check` or `web-audit`:

```console
$ git tag -a dirbrute-v1.2.0 -m "dirbrute 1.2.0"
$ git push origin dirbrute-v1.2.0
```

Artifacts for every supported platform plus `checksums.txt` are
attached to the release automatically — never upload binaries by hand.
Before tagging: bump the tool's reported version (`__version__` in the
Python tools, `version` in dirbrute/main.go — the release workflow
injects it with `-ldflags "-X main.version=..."` and refuses to publish
unless the binary's `--version` / `-version` output matches the tag),
update the tool's README if flags changed, refresh `examples/` if the
output shape changed, and make sure CI is green on `main`. Every
release is also signed with build-provenance attestations, so each
downloaded binary can be verified back to the exact workflow run that
built it.

## Reporting bugs and ideas

- **Bug:** open an issue with the exact command, the tool version, the
  OS and the full output (redact anything that identifies your
  targets).
- **Feature:** describe the use case first — the smallest tool that
  solves a real recon task beats a pile of flags.
- **Security issues:** not via public issues — see
  [SECURITY.md](SECURITY.md).

# Defensive reporting review

**Baseline:** `22bbb88` (`main`). **Branch:** `fix/defensive-reporting`.
**Scope:** report privacy and integrity in jwt-analyzer and web-audit, then
pipeline integrity, terminal safety and CI supply-chain hardening across the
toolkit. This is not a production-readiness certification of all nine tools.

## Architecture

The repository contains eight standalone Python commands and one Go command,
including a subprocess-based reporting pipeline. Its project site and reports
are static; no application server, database, authentication service,
migrations or deployment container exists in the tracked tree. The tools have
no third-party runtime dependency, and none was added.

## Changes

**Report privacy (jwt-analyzer).** Text, JSON and findings no longer copy a
matched HMAC key; the legacy field is null while the match indicator, severity
and critical exit status remain. Bad base64 diagnostics no longer quote user
input. `--summary-only` uses a field allowlist. A token expires at its `exp`
instant, and non-finite or unrepresentable time claims are findings. Full
reports still contain sensitive token metadata.

**Transport and output integrity (web-audit).** An invalid certificate is no
longer retried without verification: the target gets 0/F and no headers are
fetched. HTTPS-to-HTTP redirects are refused. Text and JSON go to the selected
destination; output errors exit nonzero. Cookie flags are assessed per
`Set-Cookie` field, CSP values are not copied, non-finite timeouts are
rejected, and header values and certificate errors are printed with control
characters escaped.

**Scan completeness (dirbrute, recon-pipeline).** dirbrute silently discarded
failed requests, so an incomplete scan looked clean; it now counts them and
exits 1 with the count and first error. The pipeline ignored the exit status
of port-scanner and web-audit, so a crashed scan was reported as "no open
ports"; failures and unreadable child reports are now shown as errors, and
directory findings collected before a failure are kept and marked incomplete.

**Untrusted input (recon-pipeline, subdomain-enum, takeover-check).** Targets
are passed to child tools after `--`, so a name such as `-x.example.com` can no
longer be read as an option. `--domain`, `--hosts` and discovered names must be
host names or IPv4 addresses, and certificate transparency names are validated
at the source. Network text in `report.md` and in takeover-check output has
control characters escaped and Markdown table pipes neutralized.

**CI and supply chain.** All actions are pinned to commit SHAs with exact
release comments, workflow tokens default to `contents: read`, and only the two
publishing release jobs get write and attestation permissions. CI now tests
Python 3.11–3.14, runs the Go race detector on Linux, and runs the integration
harness on Linux and Windows. The harness itself was made Windows-compatible
(`dirbrute.exe`, a listen backlog large enough for concurrent scans, version
read from the source). A separate workflow enforces at least 85% line and
branch coverage for jwt-analyzer and web-audit individually.

## Verification

| Check | Evidence |
| --- | --- |
| Python unit discovery | 185 tests passed on CPython 3.11.16 and 3.13.5 (Windows) |
| Integration harness | All 44 checks passed on Windows against the loopback demo server |
| Go | `gofmt` clean; `go vet` and `go test` passed with Go 1.26.1 on Windows |
| Workflows | actionlint 1.7.12 reported no findings across all six workflows |
| Coverage gate | Linux and Windows CI: jwt-analyzer 86.5%, web-audit 89.6% |

Every fix has a regression test that failed before the change, using synthetic
tokens, mocked responses, fixture processes or a loopback server; no external
target was scanned. The Go race detector could not run locally (no 64-bit C
compiler) and is delegated to Linux CI. Release binaries were not rebuilt.

## Release decision and open items

Do not tag a production release from this branch until its CI run is green.
jwt-analyzer's change is backward-incompatible for consumers that read the
recovered key, so it warrants a major version bump and explicit approval.
At review time `main` had 7 open CodeQL alerts: 4 concern code fixed on this
branch and 3 flag MD5/SHA-1 test vectors in the hashcrack tests. 28 of the 31
open Scorecard alerts concern unpinned actions and token permissions addressed
here; Code-Review, CII Best Practices and Fuzzing remain. Secret scanning was
disabled. A pattern check of 238 historical Git blobs found no common
token/private-key formats; it cannot exclude other credentials. Operators
should rotate any real signing key previously written into a full report.

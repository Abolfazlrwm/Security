# Defensive reporting review

**Baseline:** `22bbb88` (`main`). **Scope:** source and regression coverage for
JWT report privacy and web configuration report integrity. This is not a release
or a production-readiness certification of all nine tools.

## Architecture and changes

The repository contains eight standalone Python commands and one Go command,
including a subprocess-based reporting pipeline. Its project site and reports
are static; no application server, database, authentication service, migrations
or deployment container was found in the tracked tree. The modified tools have
no third-party runtime dependency. No dependency or database change was needed.

- JWT text, JSON and findings no longer copy a matched HMAC key. The legacy
  field is null while the match indicator, severity and critical exit status
  remain usable. Bad base64 diagnostics no longer quote user input. The optional
  severity-only output uses a field allowlist rather than a list of claims to
  redact. Full reports still contain sensitive token metadata.
- Web audit no longer retries an invalid certificate without verification. A
  failed TLS probe yields 0/F; the header and redirect checks do not run. A
  redirect that downgrades HTTPS is refused. Header processing no longer reads
  a body sample; no latency or throughput improvement is claimed.
- Text and JSON use the selected destination without mixing text diagnostics
  into JSON. Output errors return a nonzero status. Cookie expiry commas and
  extension attributes no longer lead to a false warning for one cookie and a
  missed warning for another. CSP presence is reported without copying nonces.

## Verification on Windows

| Check | Evidence |
| --- | --- |
| Python unit discovery | All 165 tests passed on both 3.11.16 and 3.13.5 |
| Selected integration tests | All 9 assertions passed on both interpreters: existing JWT fixture checks and web audit against a loopback HTTP fixture |
| Syntax | All tracked Python source and test files byte-compiled on both interpreters |
| Static checks | Ruff passed on both changed tools and their unit suites; mypy passed on both tool sources |
| Go baseline | `go test ./...` and `go vet ./...` passed with Go 1.26.1 on Windows |

Regression cases include a synthetic matched key, malformed base64, a non-object
claims payload, output-file errors, failed TLS verification, downgrade redirects,
repeated cookie fields and private markers in CSP. HTTPS failure and redirect
policy are tested with fixtures, not with an external server. The whole
active-reconnaissance integration harness was not run. No standalone binary
was distributed or cross-platform artifact tested for this branch.

## Release decision and next checks

Do not tag this branch as production-ready. The repository's last successful
main CI run was on the baseline, not on these commits. At review time GitHub
listed 7 open CodeQL and 31 open Scorecard findings; an absence of open
Dependabot alerts is not a full dependency attestation. GitHub secret scanning
was disabled. A local pattern check across 238 historical Git blobs during the
review found no matches for the selected common token/private-key formats; it
cannot exclude other credentials or recover previously exposed secrets.

Before release, re-run code scanning on the candidate, triage its findings,
verify the changed tools on the release platforms, and test the packaged
artifacts. Keep historical demo captures labeled as historical. Operators
should rotate any real signing key previously written into a full report.

#!/usr/bin/env python3
"""Audit a web target's TLS certificate and HTTP security headers.

One run answers the questions a first-pass review always starts with:
is TLS there and how long does the certificate live, do the classic
security headers exist, are cookies protected, and does the server leak
its version. The findings roll up into a 0-100 score and a letter grade,
plus stable JSON for [recon-pipeline](../recon-pipeline/).

This is a configuration linter, not a vulnerability scanner: it only
sends normal GET requests and reads public headers. Only the Python
standard library is used.

Authorized use only: audit systems you own or have explicit permission
to test.
"""

from __future__ import annotations

__version__ = "1.0.0"

import argparse
import json
import math
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from email.message import Message
from pathlib import Path
from typing import TypedDict

TOOL_NAME = "web-audit"
TOOL_VERSION = "1.0.0"

DEFAULT_TIMEOUT = 10.0

REQUIRED_HEADERS = [
    ("strict-transport-security",
     "enable HSTS once HTTPS is stable (prevents protocol downgrade)"),
    ("content-security-policy",
     "start with a report-only CSP, then restrict script sources"),
    ("x-content-type-options",
     "send nosniff to stop MIME-type sniffing"),
    ("x-frame-options",
     "deny framing (DENY / SAMEORIGIN, or CSP frame-ancestors)"),
    ("referrer-policy",
     "limit referrer leakage, e.g. strict-origin-when-cross-origin"),
    ("permissions-policy",
     "restrict powerful browser features (camera, geolocation, ...)"),
]

MISSING_PENALTY = 12
TLS_PENALTY = 20
EXPIRED_PENALTY = 25
SOON_PENALTY = 8
REDIRECT_PENALTY = 6
DISCLOSURE_PENALTY = 5
COOKIE_PENALTY = 6
COOKIE_PENALTY_CAP = 18

GRADE_THRESHOLDS = ((90, "A"), (75, "B"), (60, "C"), (40, "D"))


def info(message: str) -> None:
    print(f"[*] {message}", file=sys.stderr)


def warn(message: str) -> None:
    print(f"[!] {message}", file=sys.stderr)


def plain(value: object) -> str:
    """One display line for untrusted data; control characters are escaped."""
    text = re.sub(r"[\t\n\v\f\r]+", " ", str(value))
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def secure_context() -> ssl.SSLContext:
    """Certificate-verifying context with an explicit TLS 1.2 floor.

    Recent Python builds already refuse TLS 1.0/1.1 by default; stating the
    floor keeps the audit independent of the interpreter and OpenSSL build.
    """
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class AuditRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect out of HTTP(S) or downgrade an HTTPS request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urllib.parse.urlsplit(newurl).scheme.lower()
        if scheme not in ("http", "https") or (req.type == "https" and scheme != "https"):
            raise urllib.error.URLError("refused insecure redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def normalize_target(raw: str) -> dict:
    """Accept sloppy input (domain, host:port, full URL) and split it up."""
    value = raw.strip()
    if "://" not in value:
        value = "https://" + value
    parsed = urllib.parse.urlparse(value)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme: {scheme!r}")
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"no host in target: {raw!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    display = f"{scheme}://{host}" + (f":{port}" if port != (443 if scheme == "https" else 80) else "")
    return {"scheme": scheme, "host": host.lower(), "port": port, "path": path, "display": display}


def lowercase_headers(pairs) -> dict[str, str]:
    """Collapse (name, value) header pairs into a lower-cased dict."""
    result: dict[str, str] = {}
    for key, value in pairs:
        key = key.lower()
        result[key] = (result[key] + ", " + value) if key in result else value
    return result


def evaluate_headers(headers: dict[str, str]) -> list[dict]:
    """Pure header audit -- unit tested; the network layer feeds it."""
    findings: list[dict] = []
    for name, advice in REQUIRED_HEADERS:
        value = headers.get(name)
        if value and value.strip():
            # This checks presence, not policy quality. CSP can contain nonces
            # and private reporting URLs; do not copy it into shareable reports.
            detail = "present" if name == "content-security-policy" else value.strip()[:80]
            findings.append({"check": name, "status": "ok", "detail": detail})
        else:
            findings.append({"check": name, "status": "missing", "detail": advice})
    server = headers.get("server", "")
    if server and re.search(r"\d", server):
        findings.append({
            "check": "server disclosure", "status": "warn",
            "detail": f"server header reveals a version: {server.strip()[:60]}",
        })
    if headers.get("x-powered-by"):
        findings.append({
            "check": "x-powered-by", "status": "warn",
            "detail": f"framework disclosed: {headers['x-powered-by'].strip()[:60]}",
        })
    return findings


def cookie_findings(fields: Iterable[str]) -> list[str]:
    """Inspect attributes per Set-Cookie field, without retaining cookie values."""
    issues: list[str] = []
    for field in fields:
        pair, *attributes = field.split(";")
        name, sep, _ = pair.strip().partition("=")
        if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            continue
        # Commas are data (not separators) in Expires and some quoted values.
        flags = set()
        same_site = None
        for attribute in attributes:
            key, _, value = attribute.partition("=")
            key = key.strip().lower()
            flags.add(key)
            if key == "samesite":
                same_site = value.strip().lower()
        missing = [flag for flag in ("Secure", "HttpOnly", "SameSite") if flag.lower() not in flags]
        reasons = ["is missing " + ", ".join(missing)] if missing else []
        if same_site is not None and same_site not in ("lax", "strict", "none"):
            reasons.append("has invalid SameSite")
        if reasons:
            issues.append(f"cookie {name!r} " + " and ".join(reasons))
    return issues


class PageResult(TypedDict):
    ok: bool
    status: int | None
    headers: Message | None
    final_url: str | None
    error: str


class TLSResult(TypedDict):
    state: str
    days_left: int | None
    subject: str | None
    issuer: str | None
    detail: str


def certificate_names(value: object) -> dict[str, str]:
    """Read each attribute of each relative distinguished name from getpeercert."""
    names: dict[str, str] = {}
    if isinstance(value, tuple):
        for group in value:
            if not isinstance(group, tuple):
                continue
            for pair in group:
                if (isinstance(pair, tuple) and len(pair) == 2
                        and isinstance(pair[0], str) and isinstance(pair[1], str)):
                    names[pair[0]] = pair[1]
    return names


def tls_probe(host: str, port: int, timeout: float) -> TLSResult:
    """TLS handshake + certificate facts; verification stays enabled."""
    result: TLSResult = {"state": "none", "days_left": None, "subject": None, "issuer": None, "detail": ""}
    context = secure_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        result["state"] = "invalid"
        result["detail"] = f"certificate verification failed: {str(exc).splitlines()[0][:120]}"
        return result
    except OSError as exc:
        result["state"] = "unreachable"
        result["detail"] = str(exc)[:120]
        return result

    result["state"] = "ok"
    subject = certificate_names(cert.get("subject"))
    issuer = certificate_names(cert.get("issuer"))
    result["subject"] = subject.get("commonName")
    result["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
    not_after = cert.get("notAfter")
    if isinstance(not_after, str) and not_after:
        seconds = ssl.cert_time_to_seconds(not_after) - time.time()
        result["days_left"] = int(seconds // 86400)
    return result


def fetch_page(url: str, timeout: float, context: ssl.SSLContext) -> PageResult:
    """GET one URL (redirects followed); HTTP errors still give headers."""
    request = urllib.request.Request(url, headers={"User-Agent": f"{TOOL_NAME}/{TOOL_VERSION}"})
    outcome: PageResult = {"ok": False, "status": None, "headers": None, "final_url": None, "error": ""}
    opener = urllib.request.build_opener(
        AuditRedirectHandler(), urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=timeout) as response:
            return {"ok": True, "status": response.status, "headers": response.headers,
                    "final_url": response.geturl(), "error": ""}
    except urllib.error.HTTPError as exc:
        with exc:
            return {"ok": True, "status": exc.code, "headers": exc.headers,
                    "final_url": exc.geturl(), "error": ""}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        outcome["error"] = str(exc)[:160]
    return outcome


def redirect_check(target: dict, timeout: float, context: ssl.SSLContext) -> dict:
    """For HTTPS targets: does plain HTTP forward to HTTPS?"""
    outcome = fetch_page(f"http://{target['host']}/", timeout, context)
    final = outcome.get("final_url") or ""
    if not outcome["ok"]:
        return {"status": "info", "detail": "could not verify the plain-HTTP redirect"}
    if final.startswith("https://"):
        return {"status": "ok", "detail": "http:// redirects to https://"}
    return {"status": "warn", "detail": "http:// does not redirect to https://"}


def score(findings: list[dict], tls: TLSResult, scheme: str, redirect: dict | None,
          cookie_issues: list[str]) -> tuple[int, str]:
    """Pure scoring -- unit tested; deterministic deductions."""
    total = 100
    for finding in findings:
        if finding["status"] == "missing":
            total -= MISSING_PENALTY
        elif finding["status"] == "warn":
            total -= DISCLOSURE_PENALTY
    if scheme == "https":
        if tls["state"] == "ok":
            if tls["days_left"] is not None and tls["days_left"] < 0:
                total -= EXPIRED_PENALTY
            elif tls["days_left"] is not None and tls["days_left"] < 15:
                total -= SOON_PENALTY
        elif tls["state"] in ("invalid", "unreachable", "none"):
            total -= TLS_PENALTY
        if redirect and redirect["status"] == "warn":
            total -= REDIRECT_PENALTY
    else:
        total -= TLS_PENALTY
    total -= min(COOKIE_PENALTY_CAP, COOKIE_PENALTY * len(cookie_issues))
    total = max(0, min(100, total))
    grade = "F"
    for threshold, letter in GRADE_THRESHOLDS:
        if total >= threshold:
            grade = letter
            break
    return total, grade


def build_report(target: dict, tls: TLSResult, findings: list[dict], cookies: list[str],
                 redirect: dict | None, total: int, grade: str) -> dict:
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": target["display"],
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tls": tls,
        "score": total,
        "grade": grade,
        "redirect": redirect,
        "cookie_issues": cookies,
        "findings": findings,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Audit TLS certificate and HTTP security headers, then score the target.",
    )
    parser.add_argument("--version", action="version",
                  version="%(prog)s " + __version__)
    parser.add_argument("target", help="URL or host, e.g. example.com or https://host:8443")
    parser.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help="TLS / HTTP timeout in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "-f", "--format", choices=("txt", "json"), default="txt",
        help="output format (default: %(default)s)",
    )
    parser.add_argument("-o", "--output", help="write results to this file instead of stdout")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be finite and positive")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        target = normalize_target(args.target)
    except ValueError as exc:
        warn(str(exc))
        return 2

    lines: list[str] = []
    marks = {"ok": "[+]", "missing": "[!]", "warn": "[!]", "fail": "[x]", "info": "[*]"}

    def add_line(status: str, message: str) -> None:
        lines.append(f"{marks[status]} {plain(message)}")

    info(f"target: {target['display']} - authorized use only")
    findings: list[dict] = []
    cookies: list[str] = []
    redirect: dict | None = None
    fetch_ctx = secure_context()

    if target["scheme"] == "https":
        tls = tls_probe(target["host"], target["port"], args.timeout)
        if tls["state"] == "ok":
            days = tls["days_left"]
            add_line("ok", f"TLS certificate valid ({days} day(s) left, issued by {tls['issuer']})")
            if days is not None and days < 15:
                add_line("warn", f"certificate expires soon: {days} day(s) left")
        else:
            add_line("fail", f"TLS problem: {tls['detail'] or tls['state']}")
        findings.append({"check": "tls", "status": "ok" if tls["state"] == "ok" else "fail",
                         "detail": tls["detail"] or f"{tls['state']} ({tls['days_left']} days)"})
        if tls["state"] == "ok":
            redirect = redirect_check(target, args.timeout, fetch_ctx)
            add_line(redirect["status"], f"HTTP->HTTPS redirect: {redirect['detail']}")
    else:
        tls = {"state": "none", "days_left": None, "subject": None, "issuer": None,
               "detail": "plain HTTP"}
        add_line("fail", "plain HTTP - no TLS on this target")

    if target["scheme"] == "https" and tls["state"] != "ok":
        page: PageResult = {"ok": False, "headers": None, "status": None, "final_url": None,
                            "error": "header audit skipped: TLS not verified"}
    else:
        page = fetch_page(target["display"] + target["path"], args.timeout, fetch_ctx)
    headers = lowercase_headers(page["headers"].items()) if page["headers"] else {}

    if not page["ok"]:
        add_line("fail", f"HTTP request failed: {page['error']}")
        findings.append({"check": "http", "status": "fail", "detail": page["error"]})
        report = build_report(target, tls, findings, cookies, redirect, 0, "F")
    else:
        status = page["status"]
        add_line("ok", f"HTTP {status} response ({len(headers)} header name(s) received)")
        findings.append({"check": "http", "status": "ok", "detail": f"HTTP {status}"})

        findings.extend(evaluate_headers(headers))
        for finding in findings:
            if finding["check"] == "tls" or finding["check"] == "http":
                continue
            if finding["status"] == "ok":
                add_line("ok", f"header {finding['check']}: {finding['detail']}")
            elif finding["status"] == "missing":
                add_line("missing", f"header {finding['check']} missing - {finding['detail']}")
            else:
                add_line("warn", f"{finding['check']}: {finding['detail']}")

        if page["headers"]:
            cookies = cookie_findings(page["headers"].get_all("Set-Cookie", []))
        for issue in cookies:
            add_line("warn", issue)

        total, grade = score(findings, tls, target["scheme"], redirect, cookies)
        add_line("info", f"Web audit score: {total}/100 (grade {grade})")
        report = build_report(target, tls, findings, cookies, redirect, total, grade)

    if args.format == "json":
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    else:
        text = "\n".join(lines) + "\n"
    if args.output:
        try:
            Path(args.output).write_text(text, encoding="utf-8")
        except OSError as exc:
            warn(f"cannot write report: {exc}")
            return 2
        info(f"results written to {args.output}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

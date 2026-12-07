#!/usr/bin/env python3
"""Unit tests for web-audit — header evaluation, cookies and scoring.

Standard library only; run with: python -m unittest discover -s tests/unit
"""

import importlib.util
import io
import json
import ssl
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import ClassVar
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL_PATH = REPO_ROOT / "web-audit" / "web_audit.py"
spec = importlib.util.spec_from_file_location("web_audit", TOOL_PATH)
web_audit = importlib.util.module_from_spec(spec)
sys.modules["web_audit"] = web_audit
spec.loader.exec_module(web_audit)


class NormalizeTargetTests(unittest.TestCase):
    def test_bare_host_defaults_to_https(self):
        target = web_audit.normalize_target("example.com")
        self.assertEqual(target["scheme"], "https")
        self.assertEqual(target["port"], 443)
        self.assertEqual(target["display"], "https://example.com")

    def test_host_with_port_and_scheme(self):
        target = web_audit.normalize_target("http://127.0.0.1:8080/")
        self.assertEqual(target["scheme"], "http")
        self.assertEqual(target["host"], "127.0.0.1")
        self.assertEqual(target["port"], 8080)
        self.assertEqual(target["path"], "/")
        self.assertEqual(target["display"], "http://127.0.0.1:8080")

    def test_default_port_is_hidden_in_display(self):
        self.assertEqual(web_audit.normalize_target("https://example.com:443/")["display"],
                         "https://example.com")

    def test_invalid_targets_raise(self):
        for bad in ("ftp://host", "https://", "just-a-scheme://"):
            with self.assertRaises(ValueError):
                web_audit.normalize_target(bad)


class EvaluateHeadersTests(unittest.TestCase):
    def test_all_present_yields_only_ok(self):
        headers = {name: "value" for name, _ in web_audit.REQUIRED_HEADERS}
        findings = web_audit.evaluate_headers(headers)
        self.assertTrue(all(f["status"] == "ok" for f in findings))
        self.assertEqual(len(findings), len(web_audit.REQUIRED_HEADERS))

    def test_missing_header_carries_advice(self):
        findings = web_audit.evaluate_headers({})
        missing = [f for f in findings if f["status"] == "missing"]
        self.assertEqual(len(missing), len(web_audit.REQUIRED_HEADERS))
        self.assertTrue(all(f["detail"] for f in missing))

    def test_server_version_disclosure_is_flagged(self):
        findings = web_audit.evaluate_headers({"server": "nginx/1.18.0"})
        warned = [f for f in findings if f["status"] == "warn"]
        self.assertTrue(any("version" in f["detail"] for f in warned))

    def test_plain_server_name_is_not_flagged(self):
        findings = web_audit.evaluate_headers({"server": "SimpleServer"})
        self.assertFalse(any(f["check"] == "server disclosure" for f in findings))


class CookieFindingsTests(unittest.TestCase):
    def test_cli_preserves_independent_set_cookie_fields(self):
        headers = Message()
        headers.add_header("Set-Cookie", "sid=private-marker; Expires=Wed, 09 Jun 2027 10:18:14 GMT; "
                           "Secure; HttpOnly; SameSite=Lax; Priority=High")
        headers.add_header("Set-Cookie", 'prefs="red,blue"; SameSite=Strict')
        headers.add_header("Content-Security-Policy", "script-src 'nonce-private-marker'")
        page = {"ok": True, "status": 200, "headers": headers}
        stdout = io.StringIO()
        with patch.object(web_audit, "fetch_page", return_value=page), \
                redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            self.assertEqual(web_audit.main(["http://fixture.invalid", "-f", "json"]), 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["cookie_issues"], ["cookie 'prefs' is missing Secure, HttpOnly"])
        self.assertNotIn("private-marker", stdout.getvalue())
        self.assertNotIn("red,blue", stdout.getvalue())

    def test_unprotected_cookie_is_reported(self):
        issues = web_audit.cookie_findings(["sid=abc123; Path=/"])
        self.assertEqual(len(issues), 1)
        self.assertIn("sid", issues[0])
        self.assertIn("Secure", issues[0])

    def test_fully_protected_cookie_passes(self):
        issues = web_audit.cookie_findings(
            ["sid=abc123; Path=/; Secure; HttpOnly; SameSite=Strict"])
        self.assertEqual(issues, [])

    def test_invalid_samesite_is_one_issue_per_cookie(self):
        issues = web_audit.cookie_findings(["sid=value; SameSite=private-marker; Secure"])
        self.assertEqual(issues, ["cookie 'sid' is missing HttpOnly and has invalid SameSite"])

    def test_garbage_cookie_header_is_ignored(self):
        self.assertEqual(web_audit.cookie_findings([",,,not a cookie"]), [])


class ScoreTests(unittest.TestCase):
    TLS_OK: ClassVar[dict] = {"state": "ok", "days_left": 120}

    def test_perfect_target(self):
        total, grade = web_audit.score([], self.TLS_OK, "https", {"status": "ok"}, [])
        self.assertEqual((total, grade), (100, "A"))

    def test_all_headers_missing(self):
        findings = [{"status": "missing"} for _ in web_audit.REQUIRED_HEADERS]
        total, grade = web_audit.score(findings, self.TLS_OK, "https", {"status": "ok"}, [])
        self.assertEqual(total, 100 - 12 * 6)
        self.assertEqual(grade, "F")

    def test_plain_http_penalized(self):
        total, grade = web_audit.score([], {"state": "none", "days_left": None}, "http", None, [])
        self.assertEqual(total, 80)
        self.assertEqual(grade, "B")

    def test_expired_certificate_penalized(self):
        total, _ = web_audit.score([], {"state": "ok", "days_left": -3}, "https",
                                   {"status": "ok"}, [])
        self.assertEqual(total, 75)

    def test_certificate_expiring_soon_penalized(self):
        total, _ = web_audit.score([], {"state": "ok", "days_left": 10}, "https",
                                   {"status": "ok"}, [])
        self.assertEqual(total, 92)

    def test_cookie_issues_are_capped(self):
        total, _ = web_audit.score([], self.TLS_OK, "https", {"status": "ok"},
                                   ["a", "b", "c", "d"])
        self.assertEqual(total, 100 - web_audit.COOKIE_PENALTY_CAP)

    def test_score_never_below_zero(self):
        findings = [{"status": "missing"} for _ in web_audit.REQUIRED_HEADERS]
        total, _ = web_audit.score(findings, {"state": "none", "days_left": None}, "http",
                                   {"status": "warn"}, ["c1", "c2", "c3"])
        self.assertEqual(total, 0)


class TransportTrustTests(unittest.TestCase):
    def test_contexts_verify_certificates_and_refuse_legacy_tls(self):
        context = web_audit.secure_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_certificate_names_include_all_attributes_of_a_group(self):
        subject = ((("organizationName", "Example"), ("commonName", "fixture.invalid")),)
        self.assertEqual(web_audit.certificate_names(subject)["commonName"], "fixture.invalid")
        self.assertEqual(web_audit.certificate_names(None), {})

    def test_verified_handshake_uses_expected_host_and_certificate(self):
        cert = {"subject": ((("commonName", "fixture.invalid"),),),
                "issuer": ((("organizationName", "Fixture CA"),),),
                "notAfter": "Jan 11 00:00:00 1970 GMT"}
        with patch.object(web_audit.socket, "create_connection") as connect, \
                patch.object(web_audit.ssl, "create_default_context") as create_context, \
                patch.object(web_audit.time, "time", return_value=0):
            sock = connect.return_value.__enter__.return_value
            tls = create_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = cert
            result = web_audit.tls_probe("fixture.invalid", 443, 1.0)
        connect.assert_called_once_with(("fixture.invalid", 443), timeout=1.0)
        create_context.return_value.wrap_socket.assert_called_once_with(sock, server_hostname="fixture.invalid")
        self.assertEqual(result, {"state": "ok", "days_left": 10, "subject": "fixture.invalid",
                                  "issuer": "Fixture CA", "detail": ""})

    def test_tls_errors_distinguish_unreachable_from_invalid_certificate(self):
        with patch.object(web_audit.socket, "create_connection", side_effect=TimeoutError("fixture")):
            self.assertEqual(web_audit.tls_probe("fixture.invalid", 443, 1)["state"], "unreachable")
        with patch.object(web_audit.socket, "create_connection"), \
                patch.object(web_audit.ssl, "create_default_context") as create_context:
            create_context.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError("fixture")
            result = web_audit.tls_probe("fixture.invalid", 443, 1)
        self.assertEqual(result["state"], "invalid")
        self.assertIsNone(result["days_left"])

    def test_fetch_keeps_headers_from_success_and_http_error(self):
        # An actual loopback HTTP exchange exercises urllib's HTTPError path.
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200 if self.path == "/" else 404)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()

            def log_message(self, format, *args):
                pass

        context = ssl.create_default_context()
        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            host, port = server.server_address[:2]
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for path, status in (("/", 200), ("/missing", 404)):
                    with self.subTest(status=status):
                        url = f"http://{host}:{port}{path}"
                        result = web_audit.fetch_page(url, 2.0, context)
                        self.assertTrue(result["ok"])
                        self.assertEqual(result["status"], status)
                        self.assertEqual(result["headers"]["X-Content-Type-Options"], "nosniff")
                        self.assertEqual(result["final_url"], url)
            finally:
                server.shutdown()
                thread.join()

    def test_failed_certificate_stops_before_fetching_headers(self):
        tls = {"state": "invalid", "days_left": None, "subject": None,
               "issuer": None, "detail": "fixture certificate mismatch"}
        stdout = io.StringIO()
        with patch.object(web_audit, "tls_probe", return_value=tls), \
                patch.object(web_audit, "fetch_page") as fetch, \
                redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            self.assertEqual(web_audit.main(["fixture.invalid", "-f", "json"]), 0)
        fetch.assert_not_called()
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["tls"]["state"], "invalid")
        self.assertEqual((report["score"], report["grade"]), (0, "F"))
        self.assertIsNone(report["redirect"])
        self.assertFalse(any(f["status"] == "ok" for f in report["findings"]))

    def test_redirect_check_keeps_verification_and_omits_destination(self):
        result = {"ok": True, "final_url": "http://fixture.invalid/?data=private-marker"}
        context = ssl.create_default_context()
        with patch.object(web_audit, "fetch_page", return_value=result) as fetch:
            redirect = web_audit.redirect_check({"host": "fixture.invalid"}, 1.0, context)
        self.assertIs(fetch.call_args.args[2], context)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(redirect["status"], "warn")
        self.assertNotIn("private-marker", redirect["detail"])

    def test_https_to_http_redirect_is_refused_before_following(self):
        request = urllib.request.Request("https://fixture.invalid/")
        handler = web_audit.AuditRedirectHandler()
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://fixture.invalid/")
        allowed = handler.redirect_request(request, None, 302, "Found", {}, "https://fixture.invalid/new")
        self.assertEqual(allowed.full_url, "https://fixture.invalid/new")


class OutputTests(unittest.TestCase):
    def run_cli(self, args, ok=True):
        page = {"ok": ok, "headers": {}, "status": 200 if ok else None,
                "error": "fixture network error" if not ok else ""}
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(web_audit, "fetch_page", return_value=page), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = web_audit.main(["http://fixture.invalid", *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_non_finite_timeouts_fail_before_fetch(self):
        for invalid in ("nan", "inf", "-inf", "0"):
            with self.subTest(timeout=invalid), patch.object(web_audit, "fetch_page") as fetch, \
                    redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                web_audit.main(["http://fixture.invalid", f"--timeout={invalid}"])
            self.assertEqual(raised.exception.code, 2)
            fetch.assert_not_called()

    def test_text_report_escapes_terminal_controls_from_headers(self):
        headers = Message()
        headers["Server"] = "nginx/1.0\x1b]0;owned\x07"
        headers["X-Powered-By"] = "PHP\x9b31m"
        page = {"ok": True, "status": 200, "headers": headers, "final_url": None, "error": ""}
        stdout = io.StringIO()
        with patch.object(web_audit, "fetch_page", return_value=page), \
                redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            self.assertEqual(web_audit.main(["http://fixture.invalid"]), 0)
        text = stdout.getvalue()
        for control in ("\x1b", "\x07", "\x9b"):
            self.assertNotIn(control, text)
        self.assertIn("nginx/1.0\\x1b]0;owned\\x07", text)
        self.assertIn("PHP\\x9b31m", text)

    def test_json_stdout_is_exactly_one_document(self):
        for ok in (True, False):
            with self.subTest(ok=ok):
                code, output, diagnostic = self.run_cli(["-f", "json"], ok)
                self.assertEqual(code, 0)
                report = json.loads(output)
                self.assertEqual(report["target"], "http://fixture.invalid")
                self.assertIn("target:", diagnostic)
                if not ok:
                    self.assertEqual((report["score"], report["grade"]), (0, "F"))

    def test_text_file_matches_stdout_report(self):
        _, expected, _ = self.run_cli([])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.txt"
            code, output, diagnostic = self.run_cli(["-o", str(path)])
            self.assertEqual(code, 0)
            self.assertEqual(path.read_text(encoding="utf-8"), expected)
            self.assertIn("Web audit score:", expected)
            self.assertEqual(output, "")
            self.assertIn("written", diagnostic)

    def test_output_error_is_reported_without_traceback(self):
        with tempfile.TemporaryDirectory() as folder:
            code, output, diagnostic = self.run_cli(["-o", folder])
        self.assertNotEqual(code, 0)
        self.assertEqual(output, "")
        self.assertIn("cannot write", diagnostic)


class BuildReportTests(unittest.TestCase):
    def test_report_shape(self):
        target = {"display": "https://example.com"}
        report = web_audit.build_report(target, {"state": "ok", "days_left": 42}, [], [],
                                        None, 88, "B")
        self.assertEqual(report["tool"], "web-audit")
        self.assertEqual(report["target"], "https://example.com")
        self.assertEqual(report["score"], 88)
        self.assertEqual(report["grade"], "B")
        self.assertIn("generated_at", report)


if __name__ == "__main__":
    unittest.main()

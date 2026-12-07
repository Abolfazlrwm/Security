#!/usr/bin/env python3
"""Unit tests for recon-pipeline — parsing, host collection and rendering.

Standard library only; run with: python -m unittest discover -s tests/unit
"""

import argparse
import importlib.util
import io
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL_PATH = REPO_ROOT / "recon-pipeline" / "recon.py"
spec = importlib.util.spec_from_file_location("recon", TOOL_PATH)
recon = importlib.util.module_from_spec(spec)
sys.modules["recon"] = recon
spec.loader.exec_module(recon)


def make_args(**kwargs) -> argparse.Namespace:
    base = dict(hosts="", domain="", url="", scheme="https", max_hosts=8)
    base.update(kwargs)
    return argparse.Namespace(**base)


class ParseDirbruteOutputTests(unittest.TestCase):
    def test_valid_lines(self):
        stdout = (
            ".env (Status: 200) [Size: 124]\n"
            "admin (Status: 301) [Size: 0]\n"
            "backup.zip (Status: 200) [Size: 152]\n"
        )
        findings = recon.parse_dirbrute_output(stdout)
        self.assertEqual(findings, [
            {"path": ".env", "status": 200, "size": 124},
            {"path": "admin", "status": 301, "size": 0},
            {"path": "backup.zip", "status": 200, "size": 152},
        ])

    def test_progress_lines_are_ignored(self):
        stdout = (
            "[!] wildcard response detected (status 404, size 335)\n"
            "[*] 145 candidates queued with 10 workers\n"
            "[x] 145/145 checked, 2 findings\n"
        )
        self.assertEqual(recon.parse_dirbrute_output(stdout), [])

    def test_malformed_lines_are_ignored(self):
        stdout = "index.html (Status: 200) [Size: 96]\ngarbage line\n\n"
        findings = recon.parse_dirbrute_output(stdout)
        self.assertEqual(len(findings), 1)


class CollectHostsTests(unittest.TestCase):
    def test_explicit_host_list_skips_subdomains(self):
        args = make_args(hosts="Web01.Example.com, web02 ")
        self.assertEqual(recon.collect_hosts(args, {"subdomains": []}),
                         ["web01.example.com", "web02"])

    def test_subdomain_phase_feeds_host_list(self):
        phase = {"subdomains": [{"name": "a.example.com"},
                                {"name": "b.example.com"}]}
        hosts = recon.collect_hosts(make_args(domain="example.com"), phase)
        # the apex domain is scanned first, then the discovered names
        self.assertEqual(hosts[0], "example.com")
        self.assertIn("a.example.com", hosts)
        self.assertIn("b.example.com", hosts)

    def test_max_hosts_caps_the_list(self):
        phase = {"subdomains": [{"name": f"h{i}.example.com"} for i in range(20)]}
        hosts = recon.collect_hosts(make_args(domain="example.com", max_hosts=3),
                                    phase)
        self.assertEqual(len(hosts), 3)


class StatusClassTests(unittest.TestCase):
    def test_buckets(self):
        self.assertEqual(recon.status_class(200), "ok")
        self.assertEqual(recon.status_class(204), "ok")
        self.assertEqual(recon.status_class(301), "redir")
        self.assertEqual(recon.status_class(302), "redir")
        self.assertEqual(recon.status_class(401), "auth")
        self.assertEqual(recon.status_class(403), "auth")
        self.assertEqual(recon.status_class(404), "danger")
        self.assertEqual(recon.status_class(500), "danger")
        self.assertEqual(recon.status_class(100), "info")


class RenderTests(unittest.TestCase):
    def make_report(self) -> dict:
        return {
            "tool": "recon-pipeline",
            "version": recon.TOOL_VERSION,
            "target": "example.com",
            "base_url": "https://example.com",
            "generated_at": "2026-01-01 00:00 UTC",
            "tools": f"subdomain-enum + dirbrute (pipeline {recon.TOOL_VERSION})",
            "phases": {
                "subdomains": {
                    "ran": False,
                    "reason": "host list provided via --hosts",
                    "count": 0,
                    "subdomains": [],
                },
                "dirbrute": {
                    "ran": True,
                    "hosts": {
                        "https://example.com": {
                            "count": 2,
                            "findings": [
                                {"path": ".env", "status": 200, "size": 124},
                                {"path": "admin", "status": 301, "size": 0},
                            ],
                        }
                    },
                },
            },
            "summary": {"subdomains": 0, "hosts_scanned": 1, "findings": 2},
        }

    def test_markdown_neutralizes_terminal_controls_and_table_pipes(self):
        report = self.make_report()
        report["phases"]["ports"] = {"ran": True, "hosts": {"example.com": {
            "open_count": 1,
            "ports": [{"port": 22, "service": "ssh", "banner": "SSH-2.0\x1b]0;title\x07|x"}],
        }}}
        report["phases"]["dirbrute"]["hosts"]["https://example.com"]["findings"] = [
            {"path": "a|b\x1b[2J", "status": 200, "size": 1},
        ]
        markdown = recon.render_markdown(report)
        self.assertNotIn("\x1b", markdown)
        self.assertNotIn("\x07", markdown)
        self.assertIn("SSH-2.0\\x1b]0;title\\x07\\|x", markdown)
        self.assertIn("a\\|b\\x1b[2J", markdown)

    def test_markdown_contains_findings(self):
        md = recon.render_markdown(self.make_report())
        self.assertIn("https://example.com (2 findings)", md)
        self.assertIn(".env", md)
        self.assertIn("host list provided via --hosts", md)

    def test_html_is_self_contained(self):
        html = recon.render_html(self.make_report())
        self.assertNotIn("<script", html)
        self.assertNotIn("<link", html)
        self.assertNotIn("cdn.", html)
        self.assertIn(f"recon-pipeline {recon.TOOL_VERSION}", html)
        self.assertIn('class="pill ok"', html)
        self.assertIn('class="pill redir"', html)

    def test_html_escapes_finding_paths(self):
        report = self.make_report()
        report["phases"]["dirbrute"]["hosts"]["https://example.com"]["findings"] = [
            {"path": "<script>alert(1)</script>", "status": 200, "size": 5},
        ]
        html = recon.render_html(report)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_markdown_matches_json_summary(self):
        import json
        report = self.make_report()
        md = recon.render_markdown(report)
        self.assertIn(str(report["summary"]["findings"]), md)
        # the HTML must embed the same count as the markdown
        self.assertIn(str(report["summary"]["findings"]),
                      re.sub(r"<[^>]+>", "", recon.render_html(report)))

    def test_new_phase_sections_render(self):
        report = self.make_report()
        report["phases"]["ports"] = {
            "ran": True,
            "hosts": {
                "example.com": {
                    "ip": "93.184.216.34", "open_count": 2,
                    "ports": [
                        {"port": 80, "state": "open", "service": "http", "banner": ""},
                        {"port": 443, "state": "open", "service": "https", "banner": ""},
                    ],
                }
            },
        }
        report["phases"]["audit"] = {
            "ran": True,
            "urls": {
                "https://example.com": {
                    "score": 64, "grade": "C",
                    "findings": [
                        {"check": "tls", "status": "ok", "detail": "valid"},
                        {"check": "content-security-policy", "status": "missing",
                         "detail": "start with a report-only CSP"},
                    ],
                }
            },
        }
        report["summary"]["open_ports"] = 2
        report["summary"]["audit_score"] = 64
        report["summary"]["audit_grade"] = "C"

        md = recon.render_markdown(report)
        self.assertIn("## Port scan", md)
        self.assertIn("example.com (2 open)", md)
        self.assertIn("443/tcp | https", md)
        self.assertIn("## Web audit", md)
        self.assertIn("64/100 (grade C)", md)

        page = recon.render_html(report)
        self.assertIn("<h2>Port scan</h2>", page)
        self.assertIn("<h2>Web audit</h2>", page)
        self.assertIn("grade C", page)
        self.assertIn('class="pill auth"', page)
        self.assertIn("no banner", page)

    def test_old_reports_without_new_phases_still_render(self):
        report = self.make_report()  # no ports/audit keys at all
        md = recon.render_markdown(report)
        page = recon.render_html(report)
        self.assertNotIn("Port scan", md)
        self.assertNotIn("Web audit", md)
        self.assertNotIn("<h2>Port scan</h2>", page)
        self.assertNotIn("<h2>Web audit</h2>", page)


class LocateDirbruteTests(unittest.TestCase):
    def test_prefers_a_built_binary_over_go_run(self):
        for name in ("dirbrute", "dirbrute.exe"):
            with self.subTest(binary=name), tempfile.TemporaryDirectory() as folder, \
                    patch.object(recon, "DIRBRUTE_DIR", Path(folder)), \
                    patch.object(recon.shutil, "which", return_value="/usr/bin/go"):
                binary = Path(folder) / name
                binary.write_bytes(b"")
                self.assertEqual(recon.locate_dirbrute(), [str(binary)])

    def test_falls_back_to_go_run_and_then_to_none(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(recon, "DIRBRUTE_DIR", Path(folder)):
            with patch.object(recon.shutil, "which", return_value="/usr/bin/go"):
                self.assertEqual(recon.locate_dirbrute(), ["/usr/bin/go", "run", "."])
            with patch.object(recon.shutil, "which", return_value=None):
                self.assertIsNone(recon.locate_dirbrute())

def phase_args(**overrides) -> argparse.Namespace:
    values = {"hosts": "", "domain": "example.com", "threads": 5, "no_crtsh": False,
              "no_brute": False, "wordlist": None, "phase_timeout": 30,
              "skip_ports": False, "skip_audit": False}
    values.update(overrides)
    return argparse.Namespace(**values)


class ChildProcessSafetyTests(unittest.TestCase):
    def capture(self, phase, *phase_arguments, report_text=None, returncode=0, stderr="",
                stdout=""):
        commands = []

        def fake_run(command, cwd=None, timeout=600):
            commands.append(command)
            if report_text is not None:
                output = Path(command[command.index("--output") + 1])
                output.write_text(report_text, encoding="utf-8")
            return subprocess.CompletedProcess(command, returncode, stdout, stderr)

        with tempfile.TemporaryDirectory() as folder, \
                patch.object(recon, "run_command", side_effect=fake_run), \
                redirect_stderr(io.StringIO()):
            result = phase(*phase_arguments, Path(folder))
        return commands, result

    def test_untrusted_targets_follow_the_end_of_options_marker(self):
        target = "-x.example.com"
        cases = (
            (recon.run_subdomain_phase, (phase_args(domain=target),), target),
            (recon.run_portscan_phase, (phase_args(), [target]), target),
            (recon.run_audit_phase, (phase_args(), [target]), target),
        )
        for phase, phase_arguments, expected in cases:
            with self.subTest(phase=phase.__name__):
                commands, _ = self.capture(phase, *phase_arguments)
                self.assertEqual(len(commands), 1)
                self.assertEqual(commands[0][-2:], ["--", expected])
                self.assertEqual(commands[0].count(expected), 1)

    def test_partial_child_reports_do_not_abort_the_pipeline(self):
        _, subdomains = self.capture(recon.run_subdomain_phase, phase_args(),
                                     report_text='{"subdomains": [')
        self.assertEqual(subdomains["count"], 0)
        _, ports = self.capture(recon.run_portscan_phase, phase_args(), ["example.com"],
                                report_text="[1, 2")
        self.assertEqual(ports["hosts"]["example.com"]["open_count"], 0)
        _, audit = self.capture(recon.run_audit_phase, phase_args(), ["https://example.com"],
                                report_text='{"score": ')
        self.assertIsNone(audit["urls"]["https://example.com"]["score"])

    def test_failed_children_are_reported_as_errors_not_clean_results(self):
        _, ports = self.capture(recon.run_portscan_phase, phase_args(), ["example.com"],
                                returncode=2, stderr="[!] cannot resolve target: 'example.com'\n")
        self.assertIn("port-scanner exited with code 2", ports["hosts"]["example.com"]["error"])
        _, audit = self.capture(recon.run_audit_phase, phase_args(), ["https://example.com"],
                                returncode=2, stderr="[!] cannot write report\x1b[2J\n")
        audit_error = audit["urls"]["https://example.com"]["error"]
        self.assertIn("web-audit exited with code 2", audit_error)
        self.assertNotIn("\x1b", audit_error)

        report = RenderTests("test_markdown_contains_findings").make_report()
        report["phases"]["ports"] = ports
        report["phases"]["audit"] = audit
        markdown = recon.render_markdown(report)
        self.assertIn("_Scan error: port-scanner exited with code 2", markdown)
        self.assertIn("_Audit error: web-audit exited with code 2", markdown)
        self.assertNotIn("No open ports", markdown)
        page = recon.render_html(report)
        self.assertIn("scan error: port-scanner exited with code 2", page)
        self.assertIn("audit error: web-audit exited with code 2", page)

    def test_incomplete_directory_scan_keeps_findings_and_reports_the_gap(self):
        args = phase_args(skip_dirbrute=False, dirbrute_wordlist=None,
                          url="https://example.com", scheme="https")
        with patch.object(recon, "locate_dirbrute", return_value=["dirbrute"]):
            _, scan = self.capture(
                recon.run_dirbrute_phase, args, ["example.com"], returncode=1,
                stdout="admin (Status: 301) [Size: 0]\n",
                stderr="error: 3 of 5 requests failed, results are incomplete\n")
        result = scan["hosts"]["https://example.com"]
        self.assertEqual(result["count"], 1)
        self.assertIn("dirbrute exited with code 1: error: 3 of 5 requests failed", result["error"])

        report = RenderTests("test_markdown_contains_findings").make_report()
        report["phases"]["dirbrute"] = scan
        markdown = recon.render_markdown(report)
        self.assertIn("| admin | 301 | 0 |", markdown)
        self.assertIn("_Scan error: dirbrute exited with code 1", markdown)
        page = recon.render_html(report)
        self.assertIn("<code>admin</code>", page)
        self.assertIn("scan error: dirbrute exited with code 1", page)


class ArgumentValidationTests(unittest.TestCase):
    def test_option_like_or_malformed_targets_are_rejected(self):
        for argv in (["--hosts=-oevil", "--url", "https://web01"],
                     ["--hosts=web01,-x", "--url", "https://web01"],
                     ["--hosts=a..b", "--url", "https://web01"],
                     ["--hosts=,", "--url", "https://web01"],
                     ["--domain=-x.example.com"],
                     ["--domain=bad name.example.com"]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()) as diagnostic, \
                    self.assertRaises(SystemExit) as raised:
                recon.parse_args(argv)
            self.assertEqual(raised.exception.code, 2)
            self.assertNotIn("Traceback", diagnostic.getvalue())

    def test_hostnames_and_ipv4_literals_are_accepted(self):
        args = recon.parse_args(["--hosts", "Web01.Example.com,10.0.0.5,localhost",
                                 "--url", "https://web01.example.com"])
        self.assertEqual(recon.collect_hosts(args, {}),
                         ["web01.example.com", "10.0.0.5", "localhost"])

    def test_discovered_names_must_be_hostnames(self):
        phase = {"subdomains": [{"name": "-x.example.com"}, {"name": "ok.example.com"},
                                {"name": "bad name.example.com"},
                                {"name": "esc\x1b.example.com"}]}
        with redirect_stderr(io.StringIO()) as diagnostic:
            hosts = recon.collect_hosts(make_args(domain="example.com"), phase)
        self.assertEqual(hosts, ["example.com", "ok.example.com"])
        self.assertIn("skipped 3", diagnostic.getvalue())
        self.assertNotIn("\x1b", diagnostic.getvalue())


if __name__ == "__main__":
    unittest.main()

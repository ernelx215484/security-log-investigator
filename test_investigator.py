"""Small controlled cases plus regression checks for the supplied dataset."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import investigator as app


FIREWALL_LINE = "2026-10-12 09:00:00 BLOCKED src=203.0.113.55 dst=10.0.0.8 proto=TCP port=22 bytes=0"
AUTH_LINE = "2026-10-12 09:01:00 LOGIN_FAILED user=admin src=203.0.113.55 host=web01 method=password"
SETTINGS = {"blocked_event_threshold": 2, "failed_login_threshold": 2, "distinct_port_threshold": 2}


class InvestigatorTests(unittest.TestCase):
    def test_valid_records_and_field_order(self):
        firewall = app.parse_line(FIREWALL_LINE, "firewall")
        self.assertEqual(firewall["port"], 22)
        self.assertEqual(firewall["bytes"], 0)
        self.assertEqual(app.parse_line(AUTH_LINE, "authentication")["user"], "admin")
        reordered = "2026-10-12 09:00:00 BLOCKED bytes=0 port=22 proto=TCP dst=10.0.0.8 src=203.0.113.55"
        self.assertEqual(app.parse_line(reordered, "firewall"), firewall)

    def test_bad_dates_are_rejected(self):
        for line in [FIREWALL_LINE.replace("09:00:00", "BADTIME"),
                     FIREWALL_LINE.replace("2026-10-12", "2026-02-30")]:
            with self.subTest(line=line), self.assertRaises(ValueError):
                app.parse_line(line, "firewall")

    def test_bad_addresses_are_rejected(self):
        for value in ["not_an_ip", "999.0.0.1", "::1"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                app.parse_line(FIREWALL_LINE.replace("203.0.113.55", value), "firewall")

    def test_bad_ports_and_byte_counts_are_rejected(self):
        for field, value in [("port", "0"), ("port", "65536"), ("port", "notaport"),
                             ("port", "22.5"), ("bytes", "-1")]:
            old = "22" if field == "port" else "0"
            line = FIREWALL_LINE.replace(f"{field}={old}", f"{field}={value}")
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                app.parse_line(line, "firewall")

    def test_missing_duplicate_and_extra_fields_are_rejected(self):
        lines = [FIREWALL_LINE.replace(" bytes=0", ""),
                 FIREWALL_LINE + " src=192.0.2.1", FIREWALL_LINE + " extra=yes",
                 AUTH_LINE.replace("user=admin", "user=")]
        for line in lines:
            kind = "authentication" if "LOGIN_FAILED" in line else "firewall"
            with self.subTest(line=line), self.assertRaises(ValueError):
                app.parse_line(line, kind)

    def test_unknown_event_and_protocol_are_rejected(self):
        for line in [FIREWALL_LINE.replace("BLOCKED", "UNKNOWN"),
                     FIREWALL_LINE.replace("TCP", "ICMP")]:
            with self.subTest(line=line), self.assertRaises(ValueError):
                app.parse_line(line, "firewall")

    def test_good_records_survive_bad_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "firewall.log"
            path.write_text(FIREWALL_LINE + "\nBAD LINE\n\n" + FIREWALL_LINE + "\n", encoding="utf-8")
            events, stats = app.load_log(path, "firewall")
        self.assertEqual(len(events), 2)
        self.assertEqual(stats["total_lines"], 4)
        self.assertEqual(stats["blank"], 1)
        self.assertEqual(stats["rejected"][0]["line"], 2)

    def test_watchlist_validation_and_deduplication(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ips.txt"
            path.write_text("# comment\n203.0.113.55\n203.0.113.55\nwrong\n\n", encoding="utf-8")
            ips, stats = app.load_watchlist(path)
        self.assertEqual(ips, ["203.0.113.55"])
        self.assertEqual((stats["duplicates"], stats["comments"], stats["blank"]), (1, 1, 1))
        self.assertEqual(len(stats["rejected"]), 1)

    def test_small_case_has_hand_calculated_totals(self):
        blocked = app.parse_line(FIREWALL_LINE, "firewall")
        allowed = app.parse_line(FIREWALL_LINE.replace("BLOCKED", "ALLOWED"), "firewall")
        failed = app.parse_line(AUTH_LINE, "authentication")
        successful = app.parse_line(AUTH_LINE.replace("LOGIN_FAILED", "LOGIN_SUCCESS"), "authentication")
        summary = app.analyse_firewall([blocked, blocked, allowed])
        self.assertEqual((summary["valid_events"], summary["blocked"], summary["allowed"]), (3, 2, 1))
        self.assertEqual(summary["unique_source_ips"], 1)
        self.assertEqual(app.analyse_authentication([failed, successful])["event_counts"]["LOGIN_FAILED"], 1)

    def test_priority_boundaries_and_watchlist_alone(self):
        blocked = app.parse_line(FIREWALL_LINE, "firewall")
        failed = app.parse_line(AUTH_LINE, "authentication")
        allowed = app.parse_line(FIREWALL_LINE.replace("BLOCKED", "ALLOWED"), "firewall")
        cases = [([blocked], [failed], [], None),
                 ([blocked, blocked], [], [], "MEDIUM"),
                 ([blocked, blocked], [failed, failed], [], "HIGH"),
                 ([allowed], [], ["203.0.113.55"], "LOW")]
        for firewall, auth, watchlist, expected in cases:
            with self.subTest(expected=expected):
                findings = app.build_findings(app.correlate_sources(firewall, auth, watchlist), SETTINGS)
                self.assertEqual(findings[0]["priority"] if findings else None, expected)

    def test_failed_logins_and_account_lock_trigger_high_priority(self):
        failed = app.parse_line(AUTH_LINE, "authentication")
        lock = app.parse_line(AUTH_LINE.replace("LOGIN_FAILED", "ACCOUNT_LOCKED"), "authentication")
        sources = app.correlate_sources([], [failed, failed, lock], [])
        self.assertEqual(app.build_findings(sources, SETTINGS)[0]["priority"], "HIGH")

    def test_distinct_ports_are_not_repeated_events(self):
        port22 = app.parse_line(FIREWALL_LINE, "firewall")
        port80 = app.parse_line(FIREWALL_LINE.replace("port=22", "port=80"), "firewall")
        sources = app.correlate_sources([port22, port22, port80], [], [])
        self.assertEqual(sources["203.0.113.55"]["blocked_ports"], [22, 80])
        self.assertEqual(sources["203.0.113.55"]["distinct_blocked_ports"], 2)

    def test_rank_ties_are_deterministic(self):
        self.assertEqual(app.rank_counts({"bob": 2, "admin": 2, "root": 1}),
                         [{"value": "admin", "count": 2}, {"value": "bob", "count": 2},
                          {"value": "root", "count": 1}])

    def test_bad_settings(self):
        invalid = ["{not json}", "[]", '{"wrong": 1}',
                   json.dumps(dict(SETTINGS, failed_login_threshold=True)),
                   json.dumps(dict(SETTINGS, blocked_event_threshold=0))]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            for content in invalid:
                path.write_text(content, encoding="utf-8")
                with self.subTest(content=content), self.assertRaises(ValueError):
                    app.load_settings(path)

    def test_empty_inputs_have_warnings_and_saved_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ["firewall.log", "authentication.log", "suspicious_ips.txt"]:
                (root / name).write_text("", encoding="utf-8")
            console = io.StringIO()
            with contextlib.redirect_stdout(console):
                code = app.main(["--data-dir", str(root), "--output-dir", str(root / "results")])
            self.assertEqual(code, 0)
            report = json.loads((root / "results" / "investigation.json").read_text(encoding="utf-8"))
            self.assertEqual(len(report["warnings"]), 3)
            self.assertEqual(report["findings"], [])
            self.assertEqual(len((root / "results" / "findings.csv").read_text().splitlines()), 1)

    def test_missing_input_has_clear_error(self):
        with tempfile.TemporaryDirectory() as directory:
            console = io.StringIO()
            with contextlib.redirect_stdout(console):
                code = app.main(["--data-dir", str(Path(directory) / "missing")])
        self.assertEqual(code, 1)
        self.assertIn("ERROR:", console.getvalue())
        self.assertNotIn("Traceback", console.getvalue())

    def test_unreadable_input_is_reported(self):
        with patch("investigator.load_log", side_effect=PermissionError("Access denied")):
            console = io.StringIO()
            with contextlib.redirect_stdout(console):
                code = app.main([])
        self.assertEqual(code, 1)
        self.assertIn("Access denied", console.getvalue())

    def test_invalid_utf8_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "firewall.log"
            path.write_bytes(b"\xff\xfe")
            with contextlib.redirect_stdout(io.StringIO()):
                code = app.main(["--data-dir", directory])
        self.assertEqual(code, 1)

    def test_invalid_output_path_has_clear_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "not_a_folder"
            path.write_text("existing file", encoding="utf-8")
            console = io.StringIO()
            with contextlib.redirect_stdout(console):
                code = app.main(["--output-dir", str(path)])
        self.assertEqual(code, 1)
        self.assertIn("ERROR:", console.getvalue())

    def test_supplied_dataset_and_saved_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            with contextlib.redirect_stdout(io.StringIO()):
                code = app.main(["--output-dir", directory])
            self.assertEqual(code, 0)
            path = Path(directory)
            report = json.loads((path / "investigation.json").read_text(encoding="utf-8"))
            self.assertEqual(report["firewall"]["valid_events"], 892)
            self.assertEqual((report["firewall"]["allowed"], report["firewall"]["blocked"]), (522, 370))
            self.assertEqual(report["firewall"]["unique_source_ips"], 202)
            self.assertEqual(report["authentication"]["event_counts"],
                             {"LOGIN_SUCCESS": 313, "LOGIN_FAILED": 163, "ACCOUNT_LOCKED": 5, "LOGOUT": 33})
            self.assertEqual(len(report["data_quality"]["firewall"]["rejected"]), 7)
            self.assertEqual(len(report["data_quality"]["authentication"]["rejected"]), 5)
            self.assertEqual(report["firewall"]["blocked_sources"][0], {"value": "203.0.113.55", "count": 78})
            self.assertEqual(report["authentication"]["failed_login_sources"][0],
                             {"value": "198.51.100.23", "count": 46})
            self.assertEqual(len(report["findings"]), 9)
            self.assertEqual([row["priority"] for row in report["findings"]].count("HIGH"), 3)
            import csv
            with open(path / "rejected_lines.csv", newline="", encoding="utf-8") as file:
                self.assertEqual(len(list(csv.DictReader(file))), 12)
            with open(path / "findings.csv", newline="", encoding="utf-8") as file:
                self.assertEqual(len(list(csv.DictReader(file))), 9)
            self.assertIn("RANKED FINDINGS", (path / "investigation.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

"""Unit tests for Mini SOC ingestion, detection rules, and reporting."""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from src.analyzer import MiniSOCAnalyzer, load_config
from src.ingest import load_auth_events, load_network_events
from src.models import AuthEvent, NetworkEvent, Severity
from src.reporter import export_csv_report, export_html_dashboard, export_json_report, filter_alerts


class TestIngestion(unittest.TestCase):
    def test_load_auth_skips_malformed_rows_with_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "auth.csv"
            csv_path.write_text(
                "timestamp,username,source_ip,event_type,status\n"
                "2026-12-05T08:00:00,alice,10.0.0.5,LOGIN,SUCCESS\n"
                "bad-timestamp,bob,10.0.0.6,LOGIN,FAILED\n"
                "2026-12-05T08:01:00,,10.0.0.7,LOGIN,FAILED\n",
                encoding="utf-8",
            )
            events, warnings = load_auth_events(csv_path)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].username, "alice")
            self.assertEqual(len(warnings), 2)

    def test_load_network_validates_port_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "net.csv"
            csv_path.write_text(
                "timestamp,source_ip,dest_ip,dest_port,protocol,action,bytes_out\n"
                "2026-12-05T08:00:00,10.0.0.5,10.0.0.10,443,TCP,ALLOW,1200\n"
                "2026-12-05T08:01:00,10.0.0.5,10.0.0.10,99999,TCP,DENY,0\n",
                encoding="utf-8",
            )
            events, warnings = load_network_events(csv_path)
            self.assertEqual(len(events), 1)
            self.assertEqual(len(warnings), 1)


class TestDetectionRules(unittest.TestCase):
    def setUp(self) -> None:
        self.config = load_config(None)
        self.config["malicious_ip_watchlist"] = {"203.0.113.50": "Known scanner"}
        self.analyzer = MiniSOCAnalyzer(self.config)
        self.base = datetime(2026, 12, 5, 10, 0, 0)

    def test_brute_force_escalates_to_critical_on_success(self) -> None:
        events = [
            AuthEvent(
                timestamp=self.base + timedelta(seconds=i * 15),
                username="admin",
                source_ip="192.0.2.10",
                event_type="LOGIN",
                status="FAILED",
            )
            for i in range(5)
        ]
        events.append(
            AuthEvent(
                timestamp=self.base + timedelta(minutes=2),
                username="admin",
                source_ip="192.0.2.10",
                event_type="LOGIN",
                status="SUCCESS",
            )
        )
        result = self.analyzer.analyze(events)
        bf_alerts = [a for a in result.alerts if a.rule_id == "SOC-AUTH-001"]
        self.assertEqual(len(bf_alerts), 1)
        self.assertEqual(bf_alerts[0].severity, Severity.CRITICAL)
        self.assertGreaterEqual(bf_alerts[0].risk_score, 90)

    def test_password_spraying_detects_multiple_users(self) -> None:
        users = ["alice", "bob", "charlie", "diana"]
        events = [
            AuthEvent(
                timestamp=self.base + timedelta(seconds=i * 20),
                username=user,
                source_ip="198.51.100.12",
                event_type="LOGIN",
                status="FAILED",
            )
            for i, user in enumerate(users)
        ]
        result = self.analyzer.analyze(events)
        spray_alerts = [a for a in result.alerts if a.rule_id == "SOC-AUTH-002"]
        self.assertEqual(len(spray_alerts), 1)
        self.assertEqual(spray_alerts[0].severity, Severity.HIGH)

    def test_off_hours_privileged_login(self) -> None:
        night_event = AuthEvent(
            timestamp=datetime(2026, 12, 5, 2, 30, 0),
            username="root",
            source_ip="198.51.100.42",
            event_type="SSH_LOGIN",
            status="SUCCESS",
            location="NL-Amsterdam",
        )
        result = self.analyzer.analyze([night_event])
        rule_ids = {a.rule_id for a in result.alerts}
        self.assertIn("SOC-AUTH-003", rule_ids)

    def test_impossible_travel_detection(self) -> None:
        events = [
            AuthEvent(
                timestamp=self.base,
                username="diana",
                source_ip="10.0.0.5",
                event_type="LOGIN",
                status="SUCCESS",
                location="UK-London",
            ),
            AuthEvent(
                timestamp=self.base + timedelta(minutes=30),
                username="diana",
                source_ip="203.0.113.88",
                event_type="LOGIN",
                status="SUCCESS",
                location="BR-SaoPaulo",
            ),
        ]
        result = self.analyzer.analyze(events)
        travel = [a for a in result.alerts if a.rule_id == "SOC-AUTH-004"]
        self.assertEqual(len(travel), 1)
        self.assertEqual(travel[0].username, "diana")

    def test_port_scan_and_suspicious_outbound_and_watchlist(self) -> None:
        net_events = [
            NetworkEvent(
                timestamp=self.base + timedelta(seconds=i * 2),
                source_ip="192.0.2.77",
                dest_ip="10.0.50.10",
                dest_port=port,
                protocol="TCP",
                action="DENY",
            )
            for i, port in enumerate([22, 23, 80, 443, 3389])
        ]
        net_events.append(
            NetworkEvent(
                timestamp=self.base + timedelta(minutes=1),
                source_ip="10.0.15.44",
                dest_ip="203.0.113.50",
                dest_port=4444,
                protocol="TCP",
                action="ALLOW",
                bytes_out=2_500_000,
                service="unknown-c2",
            )
        )
        result = self.analyzer.analyze([], net_events)
        rule_ids = {a.rule_id for a in result.alerts}
        self.assertIn("SOC-NET-001", rule_ids)
        self.assertIn("SOC-NET-002", rule_ids)
        self.assertIn("SOC-TI-001", rule_ids)


class TestReporting(unittest.TestCase):
    def test_exports_and_severity_filter(self) -> None:
        analyzer = MiniSOCAnalyzer(load_config(None))
        events = [
            AuthEvent(
                timestamp=datetime(2026, 12, 5, 3, 0, 0),
                username="secops_admin",
                source_ip="10.0.0.5",
                event_type="LOGIN",
                status="SUCCESS",
            )
        ]
        result = analyzer.analyze(events)
        self.assertEqual(len(filter_alerts(result.alerts, Severity.HIGH)), 0)
        medium_up = filter_alerts(result.alerts, Severity.MEDIUM)
        self.assertEqual(len(medium_up), 1)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            j_path = export_json_report(result, out / "alerts.json", alerts=medium_up)
            c_path = export_csv_report(medium_up, out / "alerts.csv")
            h_path = export_html_dashboard(result, medium_up, out / "dashboard.html")

            parsed = json.loads(j_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["alerts_count"], 1)
            with c_path.open("r", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 1)
            self.assertIn("Mini SOC Security Operations Dashboard", h_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

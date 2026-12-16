"""Testes unitários para o detector defensivo de logs de autenticação."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.auth_log_detector import (  # noqa: E402
    AuthEvent,
    analyze_events,
    format_json,
    format_markdown,
    load_events,
    main,
)


def make_event(
    offset_seconds: int,
    source_ip: str = "192.168.56.101",
    service: str = "ftp",
    username: str = "operador",
    status: str = "failure",
) -> AuthEvent:
    base = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
    return AuthEvent(
        timestamp=base + timedelta(seconds=offset_seconds),
        source_ip=source_ip,
        service=service,
        username=username,
        status=status,
    )


class AuthLogDetectorTests(unittest.TestCase):
    def test_legitimate_traffic_produces_no_alerts(self) -> None:
        events = [
            make_event(0, source_ip="192.168.56.10", service="ftp", username="user1", status="success"),
            make_event(15, source_ip="192.168.56.11", service="web", username="user2", status="failure"),
            make_event(25, source_ip="192.168.56.11", service="web", username="user2", status="success"),
            make_event(40, source_ip="192.168.56.12", service="smb", username="user3", status="success"),
        ]
        report = analyze_events(events)
        self.assertEqual(report["summary"]["total_alerts"], 0)
        self.assertEqual(report["alerts"], [])

    def test_detects_brute_force_at_exact_threshold_and_deduplicates_burst(self) -> None:
        events = [make_event(i * 10, service="ftp", username="svc_backup") for i in range(6)]
        report = analyze_events(events, window_minutes=5, brute_threshold=5, spray_user_threshold=4)

        self.assertEqual(report["summary"]["total_alerts"], 1)
        alert = report["alerts"][0]
        self.assertEqual(alert["alert_type"], "BRUTE_FORCE")
        self.assertEqual(alert["severity"], "ALTA")
        self.assertEqual(alert["attempt_count"], 6)
        self.assertEqual(alert["distinct_users"], ["svc_backup"])

    def test_detects_password_spraying_with_single_failure_per_user(self) -> None:
        users = ["ana", "bruno", "carla", "diego", "elena"]
        events = [
            make_event(i * 15, service="smb", username=user, status="failure")
            for i, user in enumerate(users)
        ]
        report = analyze_events(events, window_minutes=5, brute_threshold=5, spray_user_threshold=4)

        self.assertEqual(report["summary"]["total_alerts"], 1)
        alert = report["alerts"][0]
        self.assertEqual(alert["alert_type"], "PASSWORD_SPRAYING")
        self.assertEqual(alert["service"], "smb")
        self.assertEqual(alert["attempt_count"], 5)
        self.assertEqual(alert["distinct_users"], sorted(users))

    def test_detects_suspicious_success_after_failures_with_critical_severity(self) -> None:
        events = [make_event(i * 10, service="web", username="operador.web") for i in range(5)]
        events.append(make_event(65, service="web", username="operador.web", status="success"))

        report = analyze_events(events, window_minutes=5, brute_threshold=5, spray_user_threshold=4)

        self.assertEqual(report["summary"]["total_alerts"], 2)
        self.assertEqual(report["alerts"][0]["alert_type"], "SUSPICIOUS_SUCCESS_AFTER_FAILURES")
        self.assertEqual(report["alerts"][0]["severity"], "CRITICA")
        self.assertEqual(report["alerts"][1]["alert_type"], "BRUTE_FORCE")

    def test_sliding_window_expires_spaced_failures(self) -> None:
        # 5 falhas espaçadas de 3 minutos (total 12 min) não devem disparar janela de 5 min
        events = [make_event(i * 180, service="ftp", username="svc_backup") for i in range(5)]
        report = analyze_events(events, window_minutes=5, brute_threshold=5)
        self.assertEqual(report["summary"]["total_alerts"], 0)

    def test_load_events_skips_malformed_lines_and_sorts_chronologically(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "events.jsonl"
            sample.write_text(
                "\n".join(
                    [
                        '{"timestamp": "2026-12-16T10:02:00Z", "source_ip": "192.168.56.10", "service": "FTP", "username": "u2", "status": "OK"}',
                        "linha-invalida-nao-json",
                        '{"timestamp": "2026-12-16T10:01:00Z", "source_ip": "192.168.56.10", "service": "ftp", "username": "u1", "status": "failure"}',
                        '{"timestamp": "data-invalida", "source_ip": "192.168.56.10", "service": "ftp", "username": "u1", "status": "failure"}',
                    ]
                ),
                encoding="utf-8",
            )
            events, skipped = load_events(sample)
            self.assertEqual(skipped, 2)
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0].username, "u1")
            self.assertEqual(events[1].username, "u2")
            self.assertEqual(events[1].service, "ftp")
            self.assertEqual(events[1].status, "success")

    def test_sample_file_integration_and_formatters(self) -> None:
        sample_path = PROJECT_ROOT / "samples" / "auth_events_sample.jsonl"
        events, skipped = load_events(sample_path)
        self.assertEqual(skipped, 0)

        report = analyze_events(events, skipped_lines=skipped)
        self.assertEqual(report["summary"]["total_alerts"], 4)
        self.assertEqual(
            report["summary"]["alerts_by_type"],
            {
                "BRUTE_FORCE": 2,
                "PASSWORD_SPRAYING": 1,
                "SUSPICIOUS_SUCCESS_AFTER_FAILURES": 1,
            },
        )

        parsed_json = json.loads(format_json(report))
        self.assertEqual(parsed_json["summary"]["total_alerts"], 4)

        md_output = format_markdown(report)
        self.assertIn("SUSPICIOUS_SUCCESS_AFTER_FAILURES", md_output)
        self.assertIn("PASSWORD_SPRAYING", md_output)
        self.assertIn("BRUTE_FORCE", md_output)

        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "report.json"
            exit_code = main(
                ["--input", str(sample_path), "--format", "json", "--output", str(out_file)]
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue(out_file.is_file())


if __name__ == "__main__":
    unittest.main()

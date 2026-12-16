"""Testes unitários para o auditor defensivo de políticas de senha."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.password_policy_auditor import (  # noqa: E402
    evaluate_password,
    format_json,
    format_text,
    load_denylist,
    main,
    mask_password,
)


class PasswordPolicyAuditorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.denylist = load_denylist(
            PROJECT_ROOT / "samples" / "blocked_passwords_sample.txt"
        )

    def test_short_password_is_weak_and_non_compliant(self) -> None:
        result = evaluate_password("Ab1!", username="analista", denylist=self.denylist)
        self.assertEqual(result["classification"], "FRACA")
        self.assertFalse(result["compliant_nist_min"])
        self.assertEqual(result["masked_password"], "A***")

    def test_denylist_password_is_rejected(self) -> None:
        result = evaluate_password("admin123", username="operador", denylist=self.denylist)
        self.assertEqual(result["classification"], "FRACA")
        self.assertFalse(result["compliant_nist_min"])
        self.assertTrue(any("denylist" in issue.lower() for issue in result["issues"]))

    def test_password_containing_username_is_rejected(self) -> None:
        result = evaluate_password("Operador2026!", username="operador", denylist=self.denylist)
        self.assertEqual(result["classification"], "FRACA")
        self.assertFalse(result["compliant_nist_min"])
        self.assertTrue(any("usuário" in issue.lower() for issue in result["issues"]))

    def test_trivial_sequence_or_repetition_is_flagged(self) -> None:
        seq_result = evaluate_password("Abcd9876!#", username="joao", denylist=self.denylist)
        rep_result = evaluate_password("aaaa9999!#", username="joao", denylist=self.denylist)
        self.assertTrue(any("sequência" in issue.lower() for issue in seq_result["issues"]))
        self.assertTrue(any("repetição" in issue.lower() for issue in rep_result["issues"]))

    def test_strong_passphrase_is_classified_as_strong(self) -> None:
        secret = "Caminhada!Serra#Azul2026"
        result = evaluate_password(secret, username="analista", denylist=self.denylist)
        self.assertEqual(result["classification"], "FORTE")
        self.assertTrue(result["compliant_nist_min"])
        self.assertEqual(result["issues"], [])
        self.assertEqual(result["masked_password"], "C***6")

    def test_reports_never_expose_plaintext_password(self) -> None:
        secret = "SegredoSuperConfidencial#2026"
        result = evaluate_password(secret, username="auditor", denylist=self.denylist)
        text_report = format_text([result])
        json_report = format_json([result])

        self.assertNotIn(secret, text_report)
        self.assertNotIn(secret, json_report)
        parsed = json.loads(json_report)
        self.assertEqual(parsed["results"][0]["masked_password"], mask_password(secret))

    def test_demo_cli_execution_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "audit.json"
            exit_code = main(
                [
                    "--demo",
                    "--denylist",
                    str(PROJECT_ROOT / "samples" / "blocked_passwords_sample.txt"),
                    "--format",
                    "json",
                    "--output",
                    str(out_path),
                ]
            )
            self.assertEqual(exit_code, 0)
            payload = json.loads(out_path.read_text(encoding="utf-8"))
            classifications = [item["classification"] for item in payload["results"]]
            self.assertEqual(classifications, ["FRACA", "FRACA", "MODERADA", "FORTE"])


if __name__ == "__main__":
    unittest.main()

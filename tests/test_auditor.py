import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from tomcatsec.auditor import run_audit


class TestTomcatAuditor(unittest.TestCase):
    def test_before_profile_fails_all_static_checks(self):
        """Zafiyetli başlangıç profilinin 0/5 geçip YÜKSEK risk üretmesini doğrular."""
        report = run_audit(ROOT / "configs" / "before")
        self.assertEqual(report["total"], 5)
        self.assertEqual(report["passed"], 0)
        self.assertEqual(report["failed"], 5)
        self.assertEqual(report["risk_level"], "YÜKSEK")

    def test_after_profile_passes_all_static_checks(self):
        """Sıkılaştırılmış profilin 5/5 geçip DÜŞÜK risk üretmesini doğrular."""
        report = run_audit(ROOT / "configs" / "after")
        self.assertEqual(report["total"], 5)
        self.assertEqual(report["passed"], 5)
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["risk_level"], "DÜŞÜK")


if __name__ == "__main__":
    unittest.main()

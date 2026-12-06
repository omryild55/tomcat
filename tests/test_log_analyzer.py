import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from tomcatsec.log_analyzer import analyze_log_text


class TestTomcatLogAnalyzer(unittest.TestCase):
    def test_sample_log_triggers_all_three_sigma_alerts(self):
        """Örnek access log üzerinde brute-force, 403 ve WAR deploy uyarılarının tespitini doğrular."""
        log_text = (ROOT / "data" / "sample_access.log").read_text(encoding="utf-8")
        result = analyze_log_text(log_text, sigma_dir=ROOT / "sigma")

        sigma_ids = {a["sigma_id"] for a in result["alerts"]}
        self.assertIn("SIGMA-TOMCAT-001", sigma_ids)
        self.assertIn("SIGMA-TOMCAT-002", sigma_ids)
        self.assertIn("SIGMA-TOMCAT-003", sigma_ids)
        self.assertEqual(len(result["sigma_rules"]), 3)


if __name__ == "__main__":
    unittest.main()

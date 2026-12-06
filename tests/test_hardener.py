import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from tomcatsec.auditor import run_audit
from tomcatsec.hardener import apply_hardening, preview_hardening


class TestTomcatHardener(unittest.TestCase):
    def test_preview_before_and_after(self):
        """Dry-run önizlemesinin before için 5, after için 0 aksiyon döndürmesini doğrular."""
        p_before = preview_hardening(ROOT / "configs" / "before")
        p_after = preview_hardening(ROOT / "configs" / "after")
        self.assertEqual(p_before["action_count"], 5)
        self.assertEqual(p_after["action_count"], 0)

    def test_apply_hardening_on_temp_copy_reaches_full_score(self):
        """Geçici dizinde sıkılaştırma uygulandığında skorun 0/5'ten 5/5'e çıktığını doğrular."""
        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "tomcat_sim"
            shutil.copytree(ROOT / "configs" / "before", work_dir)

            before_audit = run_audit(work_dir)
            self.assertEqual(before_audit["passed"], 0)

            res = apply_hardening(work_dir, dry_run=False)
            self.assertTrue(res.get("applied"))
            self.assertTrue(Path(res["backup_dir"]).exists())

            after_audit = run_audit(work_dir)
            self.assertEqual(after_audit["passed"], 5)
            self.assertEqual(after_audit["risk_level"], "DÜŞÜK")


if __name__ == "__main__":
    unittest.main()

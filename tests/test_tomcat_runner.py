import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from tomcatsec.tomcat_runner import (
    _read_manager_credentials,
    is_private_or_loopback,
    run_live_dual_probe,
)


class TestTomcatRunner(unittest.TestCase):
    def test_private_and_loopback_ip_guard(self):
        """SSRF korumasının yalnız loopback ve özel ağ IP'lerine izin verdiğini doğrular."""
        self.assertTrue(is_private_or_loopback("127.0.0.1"))
        self.assertTrue(is_private_or_loopback("172.24.80.1"))
        self.assertTrue(is_private_or_loopback("192.168.1.50"))
        self.assertFalse(is_private_or_loopback("8.8.8.8"))
        self.assertFalse(is_private_or_loopback("example.com"))

    def test_read_manager_credentials_skips_redacted_and_reads_real(self):
        """Maskeli parolaları atlayıp gerçek yerel manager-gui kimlik bilgisini okuduğunu doğrular."""
        self.assertIsNone(_read_manager_credentials(ROOT / "configs" / "after"))

        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "conf"
            conf.mkdir(parents=True)
            (conf / "tomcat-users.xml").write_text(
                '<tomcat-users><user username="tomcat" password="SuperSecretTestValue123!" roles="manager-gui"/></tomcat-users>',
                encoding="utf-8",
            )
            creds = _read_manager_credentials(Path(tmp))
            self.assertEqual(creds, ("tomcat", "SuperSecretTestValue123!"))

    def test_live_dual_probe_mocked_and_no_password_leak(self):
        """Çift ağ önizlemesinde 200/403 ayrımını ve parolanın JSON yanıtına sızmadığını doğrular."""
        def fake_fetch(url, basic_auth=None, timeout=4.0):
            if "127.0.0.1" in url and "/manager/html" in url:
                return {
                    "url": url,
                    "reachable": True,
                    "status": 200,
                    "status_text": "OK",
                    "server_header": "",
                    "latency_ms": 12,
                    "body_html": "<html><body>Tomcat Web Application Manager</body></html>",
                }
            if "172.24.80.1" in url and "/manager/html" in url:
                return {
                    "url": url,
                    "reachable": True,
                    "status": 403,
                    "status_text": "Forbidden",
                    "server_header": "",
                    "latency_ms": 9,
                    "body_html": "<html><body>403 Access Denied</body></html>",
                }
            return {
                "url": url,
                "reachable": True,
                "status": 404,
                "status_text": "Not Found",
                "server_header": "",
                "latency_ms": 5,
                "body_html": "<html><body>Not Found</body></html>",
            }

        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "conf"
            conf.mkdir(parents=True)
            secret_pw = "UniquePasswordNeverInResponse999!"
            (conf / "tomcat-users.xml").write_text(
                f'<tomcat-users><user username="tomcat" password="{secret_pw}" roles="manager-gui"/></tomcat-users>',
                encoding="utf-8",
            )
            with patch("tomcatsec.tomcat_runner._fetch_live_page", side_effect=fake_fetch):
                res = run_live_dual_probe(Path(tmp), host="127.0.0.1", port=8080, lan_ip="172.24.80.1")

            self.assertTrue(res["safe_network"]["passed"])
            self.assertEqual(res["safe_network"]["status"], 200)
            self.assertTrue(res["blocked_network"]["passed"])
            self.assertEqual(res["blocked_network"]["status"], 403)
            self.assertEqual(len(res["extra_probes"]), 3)
            self.assertTrue(all(p["passed"] for p in res["extra_probes"]))
            self.assertNotIn(secret_pw, json.dumps(res))


if __name__ == "__main__":
    unittest.main()

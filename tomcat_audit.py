#!/usr/bin/env python3
"""
Apache Tomcat Yönetim Paneli Güvenlik Denetim Aracı (CLI)
---------------------------------------------------------
src/tomcatsec/auditor.py modülünün komut satırı arayüzüdür.
Web arayüzü için: python web_app.py (veya start_web.bat)
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from tomcatsec.auditor import print_report, run_audit


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Apache Tomcat yönetim paneli güvenlik yapılandırma denetim aracı."
    )
    parser.add_argument(
        "--tomcat-dir",
        default=r"C:\xampp\tomcat",
        help="Yerel Tomcat kurulum dizini (varsayılan: C:\\xampp\\tomcat)",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="Çevrimdışı örnek profil dizini (örn. configs/before veya configs/after)",
    )
    parser.add_argument(
        "--http-check",
        action="store_true",
        help="Canlı Tomcat HTTP erişim ve başlık testlerini de çalıştırır",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP test hedefi (varsayılan: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="HTTP test portu (varsayılan: 8080)")
    parser.add_argument("--lan-ip", default=None, help="403 kontrolü için yerel ağ IP adresi (örn. 172.24.80.1)")
    parser.add_argument("--json-out", default=None, help="Denetim sonucunu JSON dosyasına yazar")
    parser.add_argument("--no-color", action="store_true", help="ANSI terminal renklerini kapatır")

    args = parser.parse_args()
    target = Path(args.profile if args.profile else args.tomcat_dir)

    report = run_audit(
        base_dir=target,
        http_check=args.http_check,
        host=args.host,
        port=args.port,
        lan_ip=args.lan_ip,
    )

    print_report(report, use_color=(not args.no_color and sys.stdout.isatty()))

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"JSON raporu kaydedildi: {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

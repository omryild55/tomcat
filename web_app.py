#!/usr/bin/env python3
"""TomcatSec Web Güvenlik Denetim Konsolu başlatıcısı."""

import argparse
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from tomcatsec.web_server import create_server


def main() -> int:
    parser = argparse.ArgumentParser(description="TomcatSec Web Güvenlik Denetim Konsolu")
    parser.add_argument("--host", default="127.0.0.1", help="Dinlenecek adres (varsayılan: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8090, help="Port numarası (varsayılan: 8090)")
    parser.add_argument("--no-browser", action="store_true", help="Tarayıcıyı otomatik açma")
    args = parser.parse_args()

    server = create_server(ROOT, host=args.host, port=args.port)
    url = f"http://{args.host}:{args.port}"
    print("=" * 68)
    print("  TomcatSec — Apache Tomcat Güvenlik Denetim Web Konsolu")
    print(f"  Adres      : {url}")
    print("  Durdurmak  : CTRL + C")
    print("=" * 68)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSunucu kapatıldı.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

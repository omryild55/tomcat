"""Apache Tomcat yapılandırma ve canlı HTTP güvenlik denetim motoru."""

from __future__ import annotations

import datetime
import re
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path


class Ansi:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"


def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def check_tc01_users_and_roles(base_dir: Path) -> dict:
    """TC-01: conf/tomcat-users.xml rol ve parola politikası denetimi."""
    xml_path = base_dir / "conf" / "tomcat-users.xml"
    check_id = "TC-01"
    title = "Rol ve Hesap Politikası (tomcat-users.xml)"

    if not xml_path.exists():
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"Dosya bulunamadı: {xml_path}",
            "remediation": "conf/tomcat-users.xml dosyasının mevcut ve okunabilir olduğunu doğrulayın.",
        }

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as exc:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"XML ayrıştırma hatası: {exc}",
            "remediation": "conf/tomcat-users.xml sözdizimini düzeltin.",
        }

    excessive_roles = {"manager-script", "manager-jmx", "admin-gui", "admin-script"}
    weak_passwords = {"tomcat", "admin", "s3cret", "password", "123456", "root", "manager", "both"}

    users = [el for el in root.iter() if strip_ns(el.tag) == "user"]
    issues = []

    if not users:
        return {
            "id": check_id,
            "title": title,
            "status": "GEÇTİ",
            "detail": "Aktif kullanıcı tanımlı değil (yönetim paneli hesapları kapalı).",
            "remediation": "",
        }

    for user in users:
        username = (user.attrib.get("username") or "").strip()
        password = (user.attrib.get("password") or "").strip()
        roles_raw = user.attrib.get("roles") or ""
        roles = {r.strip() for r in roles_raw.split(",") if r.strip()}

        bad_roles = sorted(roles.intersection(excessive_roles))
        if bad_roles:
            issues.append(f"'{username}' kullanıcısında aşırı yetkili roller var: {', '.join(bad_roles)}")

        pw_lower = password.lower()
        is_redacted_strong = password.startswith("[REDACTED") and "weak" not in pw_lower
        if not is_redacted_strong:
            if pw_lower in weak_passwords or "weak" in pw_lower or pw_lower == username.lower():
                issues.append(f"'{username}' kullanıcısında zayıf/varsayılan parola tespit edildi")
            elif len(password) < 12:
                issues.append(f"'{username}' parolası 12 karakterden kısa ({len(password)} karakter)")

    if issues:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": "; ".join(issues) + ".",
            "remediation": "manager-script/admin-gui rollerini kaldırın; yalnızca manager-gui bırakın ve güçlü (16+ karakter) parola atayın.",
        }

    return {
        "id": check_id,
        "title": title,
        "status": "GEÇTİ",
        "detail": f"{len(users)} kullanıcı denetlendi; yalnız en az yetkili 'manager-gui' rolü ve güçlü/maskeli parola politikası geçerli.",
        "remediation": "",
    }


def check_tc02_remote_addr_valve(base_dir: Path) -> dict:
    """TC-02: webapps/manager/META-INF/context.xml RemoteAddrValve ağ kısıtlaması."""
    xml_path = base_dir / "webapps" / "manager" / "META-INF" / "context.xml"
    check_id = "TC-02"
    title = "Manager Ağ Erişim Kısıtlaması (RemoteAddrValve)"

    if not xml_path.exists():
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"Dosya bulunamadı: {xml_path}",
            "remediation": "Manager context.xml içinde RemoteAddrValve tanımlayın.",
        }

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as exc:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"XML ayrıştırma hatası: {exc}",
            "remediation": "context.xml dosyasını geçerli XML biçimine getirin.",
        }

    valves = [
        el for el in root.iter()
        if strip_ns(el.tag) == "Valve"
        and "RemoteAddrValve" in (el.attrib.get("className") or "")
    ]
    if not valves:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": "RemoteAddrValve tanımlı değil; Manager paneli dış ağdan erişilebilir.",
            "remediation": "RemoteAddrValve ekleyerek allow='127\\.0\\.0\\.1|::1|0:0:0:0:0:0:0:1' kuralını uygulayın.",
        }

    allow_expr = (valves[0].attrib.get("allow") or "").strip()
    allowed_tokens = {tok.strip() for tok in allow_expr.split("|") if tok.strip()}
    strict_loopback = {r"127\.0\.0\.1", "::1", "0:0:0:0:0:0:0:1"}

    if not allowed_tokens:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": "RemoteAddrValve allow özniteliği boş.",
            "remediation": "allow='127\\.0\\.0\\.1|::1|0:0:0:0:0:0:0:1' değerini tanımlayın.",
        }

    disallowed = sorted(allowed_tokens - strict_loopback)
    if disallowed or any(p in allow_expr for p in (".*", r"\d+", "0.0.0.0")):
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"Aşırı geniş allow kuralı tespit edildi: '{allow_expr}'",
            "remediation": "Kuralı yalnızca 127\\.0\\.0\\.1|::1|0:0:0:0:0:0:0:1 ile daraltın.",
        }

    return {
        "id": check_id,
        "title": title,
        "status": "GEÇTİ",
        "detail": f"Erişim sıkı biçimde localhost ile sınırlı: allow='{allow_expr}'",
        "remediation": "",
    }


def check_tc03_default_webapps(base_dir: Path) -> dict:
    """TC-03: webapps/ altındaki gereksiz varsayılan uygulamalar."""
    webapps_dir = base_dir / "webapps"
    check_id = "TC-03"
    title = "Varsayılan Uygulamaların Kaldırılması (webapps/)"

    if not webapps_dir.exists():
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"webapps dizini bulunamadı: {webapps_dir}",
            "remediation": "Geçerli bir Tomcat kök dizini veya profil yolu belirtin.",
        }

    unwanted = ["examples", "docs", "host-manager"]
    present = [name for name in unwanted if (webapps_dir / name).exists()]

    if present:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"Gereksiz varsayılan uygulamalar hâlâ etkin: {', '.join(present)}",
            "remediation": "examples, docs ve host-manager klasörlerini webapps dışındaki yedek dizinine taşıyın.",
        }

    remaining = sorted(p.name for p in webapps_dir.iterdir() if p.is_dir())
    return {
        "id": check_id,
        "title": title,
        "status": "GEÇTİ",
        "detail": f"examples, docs ve host-manager bulunmadı. Etkin dizinler: {', '.join(remaining)}",
        "remediation": "",
    }


def check_tc04_server_header_and_errors(base_dir: Path) -> dict:
    """TC-04: conf/server.xml HTTP Server başlığı ve ErrorReportValve kontrolü."""
    xml_path = base_dir / "conf" / "server.xml"
    check_id = "TC-04"
    title = "Sunucu Başlığı ve Hata Sayfası Sızıntısı (server.xml)"

    if not xml_path.exists():
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"Dosya bulunamadı: {xml_path}",
            "remediation": "conf/server.xml dosyasını doğrulayın.",
        }

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as exc:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"XML ayrıştırma hatası: {exc}",
            "remediation": "conf/server.xml sözdizimini düzeltin.",
        }

    issues = []

    http_connectors = [
        el for el in root.iter()
        if strip_ns(el.tag) == "Connector"
        and "HTTP" in (el.attrib.get("protocol") or "HTTP/1.1").upper()
    ]
    if not http_connectors:
        issues.append("HTTP Connector tanımı bulunamadı")
    else:
        for conn in http_connectors:
            port = conn.attrib.get("port", "?")
            if "server" not in conn.attrib or conn.attrib.get("server", "").strip() != "":
                issues.append(f"Port {port} Connector üzerinde server=\"\" başlık gizleme ayarı eksik")

    error_valves = [
        el for el in root.iter()
        if strip_ns(el.tag) == "Valve"
        and "ErrorReportValve" in (el.attrib.get("className") or "")
    ]
    if not error_valves:
        issues.append("ErrorReportValve tanımlı değil")
    else:
        ev = error_valves[0]
        if (ev.attrib.get("showReport") or "").lower() != "false":
            issues.append("ErrorReportValve showReport='false' değil")
        if (ev.attrib.get("showServerInfo") or "").lower() != "false":
            issues.append("ErrorReportValve showServerInfo='false' değil")

    if issues:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": "; ".join(issues) + ".",
            "remediation": "HTTP Connector'a server=\"\" ekleyin; Host içine showReport='false' showServerInfo='false' ile ErrorReportValve tanımlayın.",
        }

    return {
        "id": check_id,
        "title": title,
        "status": "GEÇTİ",
        "detail": "HTTP Connector server=\"\" ayarlı ve ErrorReportValve sürüm/hata gizleme etkin.",
        "remediation": "",
    }


def check_tc05_lockout_realm(base_dir: Path) -> dict:
    """TC-05: conf/server.xml LockOutRealm kaba kuvvet koruması kontrolü."""
    xml_path = base_dir / "conf" / "server.xml"
    check_id = "TC-05"
    title = "Kaba Kuvvet Koruması (LockOutRealm)"

    if not xml_path.exists():
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"Dosya bulunamadı: {xml_path}",
            "remediation": "conf/server.xml dosyasını doğrulayın.",
        }

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as exc:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": f"XML ayrıştırma hatası: {exc}",
            "remediation": "conf/server.xml sözdizimini düzeltin.",
        }

    lockout = [
        el for el in root.iter()
        if strip_ns(el.tag) == "Realm"
        and "LockOutRealm" in (el.attrib.get("className") or "")
    ]
    if not lockout:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": "LockOutRealm tanımlı değil; tomcat_mgr_login gibi kaba kuvvet denemeleri kilitlenmez.",
            "remediation": "UserDatabaseRealm'i org.apache.catalina.realm.LockOutRealm içine alın.",
        }

    return {
        "id": check_id,
        "title": title,
        "status": "GEÇTİ",
        "detail": "LockOutRealm etkin; ardışık hatalı parola denemelerinde hesap geçici olarak kilitlenir.",
        "remediation": "",
    }


def _http_probe(url: str, timeout: float = 3.0) -> tuple[int | None, str, str]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(4096).decode("utf-8", errors="ignore")
            return resp.status, (resp.headers.get("Server") or ""), body
    except urllib.error.HTTPError as err:
        body = ""
        try:
            body = err.read(4096).decode("utf-8", errors="ignore")
        except Exception:
            pass
        server_hdr = err.headers.get("Server") if err.headers else ""
        return err.code, (server_hdr or ""), body
    except Exception as exc:
        return None, "", str(exc)


def check_tc06_live_http(host: str, port: int, lan_ip: str | None) -> dict:
    """TC-06: Canlı HTTP erişim, durum kodu ve bilgi sızıntısı doğrulaması."""
    check_id = "TC-06"
    title = f"Canlı HTTP Doğrulaması ({host}:{port})"
    issues = []
    notes = []

    for path in ("/examples", "/host-manager/html"):
        code, _, err = _http_probe(f"http://{host}:{port}{path}")
        if code is None:
            return {
                "id": check_id,
                "title": title,
                "status": "UYARI",
                "detail": f"Tomcat HTTP servisine erişilemedi ({host}:{port}): {err}",
                "remediation": "Canlı HTTP testi için Apache Tomcat servisini başlatıp tekrar çalıştırın.",
            }
        if code != 404:
            issues.append(f"{path} beklenti=404 ancak dönen={code}")
        else:
            notes.append(f"{path}=404")

    code, server_hdr, body = _http_probe(f"http://{host}:{port}/nonexistent-audit-probe-404")
    if code != 404:
        issues.append(f"Bilinmeyen yol 404 yerine {code} döndürdü")
    if server_hdr.strip():
        issues.append(f"Server başlığı boş değil: '{server_hdr}'")
    else:
        notes.append("Server=''(boş)")

    if re.search(r"Apache Tomcat/\d|java\.lang\.|org\.apache\.catalina", body, re.IGNORECASE):
        issues.append("404 hata sayfasında sürüm veya stack trace izi tespit edildi")
    else:
        notes.append("Hata gövdesi temiz")

    if lan_ip:
        lan_code, _, _ = _http_probe(f"http://{lan_ip}:{port}/manager/html")
        if lan_code is None:
            notes.append(f"LAN({lan_ip}) erişilemedi")
        elif lan_code != 403:
            issues.append(f"LAN IP ({lan_ip}/manager/html) beklenti=403 ancak dönen={lan_code}")
        else:
            notes.append(f"LAN({lan_ip}/manager)=403")

    if issues:
        return {
            "id": check_id,
            "title": title,
            "status": "KALDI",
            "detail": "; ".join(issues) + ".",
            "remediation": "Yapılandırma değişikliklerinden sonra Tomcat'i yeniden başlatıp tekrar test edin.",
        }

    return {
        "id": check_id,
        "title": title,
        "status": "GEÇTİ",
        "detail": " | ".join(notes),
        "remediation": "",
    }


def read_profile_files(base_dir: Path) -> dict[str, str]:
    """Önce/Sonra karşılaştırması için temel XML dosyalarını okur."""
    rel_paths = [
        "conf/tomcat-users.xml",
        "webapps/manager/META-INF/context.xml",
        "conf/server.xml",
    ]
    out = {}
    for rel in rel_paths:
        p = base_dir / rel
        out[rel] = p.read_text(encoding="utf-8", errors="replace") if p.exists() else f"<!-- Dosya bulunamadı: {rel} -->"
    return out


def run_audit(
    base_dir: Path,
    http_check: bool = False,
    host: str = "127.0.0.1",
    port: int = 8080,
    lan_ip: str | None = None,
) -> dict:
    checks_to_run = [
        lambda: check_tc01_users_and_roles(base_dir),
        lambda: check_tc02_remote_addr_valve(base_dir),
        lambda: check_tc03_default_webapps(base_dir),
        lambda: check_tc04_server_header_and_errors(base_dir),
        lambda: check_tc05_lockout_realm(base_dir),
    ]
    if http_check:
        checks_to_run.append(lambda: check_tc06_live_http(host, port, lan_ip))

    results = []
    trace = []
    for fn in checks_to_run:
        t0 = time.perf_counter()
        chk = fn()
        ms = round((time.perf_counter() - t0) * 1000, 1)
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        results.append(chk)
        trace.append({
            "id": chk["id"],
            "status": chk["status"],
            "ms": ms,
            "line": f"[{ts}] {chk['id']} ({ms} ms) -> {chk['status']} | {chk['detail']}",
        })

    passed = sum(1 for r in results if r["status"] == "GEÇTİ")
    failed = sum(1 for r in results if r["status"] == "KALDI")
    total = len(results)

    if failed == 0:
        risk = "DÜŞÜK"
    elif failed <= 2:
        risk = "ORTA"
    else:
        risk = "YÜKSEK"

    return {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target": str(base_dir),
        "passed": passed,
        "failed": failed,
        "total": total,
        "risk_level": risk,
        "checks": results,
        "trace": trace,
    }


def print_report(report: dict, use_color: bool = True) -> None:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{Ansi.RESET}" if use_color else text

    line = "=" * 78
    print(c(Ansi.CYAN, line))
    print(c(Ansi.BOLD + Ansi.CYAN, "  APACHE TOMCAT YÖNETİM PANELİ GÜVENLİK DENETİM ARACI (tomcat_audit.py)"))
    print(c(Ansi.CYAN, line))
    print(f"  Hedef Dizin : {report['target']}")
    print(f"  Tarih       : {report['timestamp']}")
    print("-" * 78)

    for item in report["checks"]:
        st = item["status"]
        if st == "GEÇTİ":
            badge = c(Ansi.BOLD + Ansi.GREEN, "[GEÇTİ]")
        elif st == "UYARI":
            badge = c(Ansi.BOLD + Ansi.YELLOW, "[UYARI]")
        else:
            badge = c(Ansi.BOLD + Ansi.RED, "[KALDI]")

        print(f"  {badge} {c(Ansi.BOLD, item['id'])} - {item['title']}")
        print(f"          Bulgu  : {item['detail']}")
        if item["remediation"]:
            print(f"          Öneri  : {item['remediation']}")

    print("-" * 78)
    risk = report["risk_level"]
    risk_color = Ansi.GREEN if risk == "DÜŞÜK" else (Ansi.YELLOW if risk == "ORTA" else Ansi.RED)
    print(
        f"  ÖZET: Geçen Kontroller: {report['passed']} / {report['total']}  |  "
        f"Kalan: {report['failed']}  |  Genel Risk Düzeyi: {c(Ansi.BOLD + risk_color, risk)}"
    )
    print(c(Ansi.CYAN, line))

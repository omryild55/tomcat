"""Yerel Apache Tomcat yaşam döngüsü (başlat/durdur) ve çift ağ canlı önizleme motoru."""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from .auditor import strip_ns


def detect_local_ipv4s() -> list[str]:
    """Makinedeki loopback dışı yerel IPv4 adreslerini (172.x / 192.168.x / 10.x öncelikli) bulur."""
    found: set[str] = set()
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        for info in infos:
            ip = info[4][0]
            try:
                addr = ipaddress.ip_address(ip)
                if not addr.is_loopback and not addr.is_link_local:
                    found.add(ip)
            except ValueError:
                pass
    except Exception:
        pass

    def sort_key(ip: str) -> tuple[int, str]:
        if ip.startswith("172."):
            return (0, ip)
        if ip.startswith("192.168."):
            return (1, ip)
        if ip.startswith("10."):
            return (2, ip)
        return (3, ip)

    return sorted(found, key=sort_key)


def is_private_or_loopback(ip_str: str) -> bool:
    """SSRF koruması: yalnızca loopback veya özel ağ (RFC1918) IP adreslerine izin verir."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return bool(addr.is_loopback or addr.is_private)
    except ValueError:
        return False


def _is_port_open(host: str, port: int, timeout: float = 0.8) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _find_scripts(tomcat_dir: Path) -> tuple[Path | None, Path | None]:
    start_candidates = [
        tomcat_dir.parent / "catalina_start.bat",
        tomcat_dir / "bin" / "startup.bat",
    ]
    stop_candidates = [
        tomcat_dir.parent / "catalina_stop.bat",
        tomcat_dir / "bin" / "shutdown.bat",
    ]
    start_script = next((p for p in start_candidates if p.is_file()), None)
    stop_script = next((p for p in stop_candidates if p.is_file()), None)
    return start_script, stop_script


def get_tomcat_status(tomcat_dir: Path, host: str = "127.0.0.1", port: int = 8080) -> dict:
    start_script, stop_script = _find_scripts(tomcat_dir)
    running = _is_port_open(host, port)
    return {
        "running": running,
        "host": host,
        "port": port,
        "tomcat_dir": str(tomcat_dir),
        "tomcat_exists": tomcat_dir.exists(),
        "can_start": start_script is not None,
        "can_stop": stop_script is not None,
        "start_script": str(start_script) if start_script else "",
        "stop_script": str(stop_script) if stop_script else "",
        "lan_ips": detect_local_ipv4s(),
    }


def _detect_java_home(tomcat_dir: Path) -> str | None:
    for env_key in ("JAVA_HOME", "JRE_HOME"):
        val = os.environ.get(env_key)
        if val and Path(val).exists():
            return val
    candidates = [tomcat_dir.parent / "jre", tomcat_dir.parent / "jdk"]
    for base in (Path(r"C:\Program Files\Java"), Path(r"C:\Program Files\Eclipse Adoptium"), Path(r"C:\Program Files\Microsoft")):
        if base.is_dir():
            candidates.extend(sorted(base.iterdir(), reverse=True))
    for cand in candidates:
        if (cand / "bin" / "java.exe").is_file():
            return str(cand)
    return None


def start_tomcat(tomcat_dir: Path, host: str = "127.0.0.1", port: int = 8080, wait_sec: float = 12.0) -> dict:
    if _is_port_open(host, port):
        return {
            "ok": True,
            "running": True,
            "elapsed_ms": 0,
            "message": f"Apache Tomcat zaten {host}:{port} üzerinde çalışıyor.",
        }

    start_script, _ = _find_scripts(tomcat_dir)
    if not start_script:
        return {
            "ok": False,
            "running": False,
            "elapsed_ms": 0,
            "message": f"Başlatma betiği bulunamadı ({tomcat_dir}).",
        }

    env = os.environ.copy()
    env.setdefault("CATALINA_HOME", str(tomcat_dir))
    env.setdefault("CATALINA_BASE", str(tomcat_dir))
    java_home = _detect_java_home(tomcat_dir)
    if java_home:
        env.setdefault("JAVA_HOME", java_home)
        env.setdefault("JRE_HOME", java_home)

    creation_flags = 0
    if os.name == "nt":
        creation_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)

    t0 = time.perf_counter()
    try:
        subprocess.Popen(
            ["cmd", "/c", str(start_script)],
            cwd=str(script_parent := start_script.parent),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags,
        )
    except Exception as exc:
        return {
            "ok": False,
            "running": False,
            "elapsed_ms": 0,
            "message": f"Tomcat başlatılamadı: {exc}",
        }

    deadline = time.monotonic() + wait_sec
    while time.monotonic() < deadline:
        if _is_port_open(host, port, timeout=0.5):
            elapsed = int(round((time.perf_counter() - t0) * 1000))
            return {
                "ok": True,
                "running": True,
                "elapsed_ms": elapsed,
                "message": f"Apache Tomcat başarıyla başlatıldı ({elapsed} ms · {start_script.name}).",
            }
        time.sleep(0.4)

    elapsed = int(round((time.perf_counter() - t0) * 1000))
    java_note = f"JAVA_HOME={java_home}" if java_home else "JAVA_HOME bulunamadı"
    return {
        "ok": False,
        "running": False,
        "elapsed_ms": elapsed,
        "message": f"Betik çalıştırıldı ({start_script}) ancak {int(wait_sec)} sn içinde port {port} açılmadı ({java_note}). XAMPP Control Panel'den de başlatıp tekrar test edebilirsiniz.",
    }


def stop_tomcat(tomcat_dir: Path, host: str = "127.0.0.1", port: int = 8080, wait_sec: float = 6.0) -> dict:
    if not _is_port_open(host, port):
        return {
            "ok": True,
            "running": False,
            "message": f"Apache Tomcat zaten kapalı ({host}:{port}).",
        }

    _, stop_script = _find_scripts(tomcat_dir)
    if not stop_script:
        return {
            "ok": False,
            "running": True,
            "message": f"Durdurma betiği bulunamadı ({tomcat_dir}).",
        }

    env = os.environ.copy()
    env.setdefault("CATALINA_HOME", str(tomcat_dir))
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        subprocess.run(
            ["cmd", "/c", str(stop_script)],
            cwd=str(stop_script.parent),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            creationflags=creation_flags,
        )
    except Exception as exc:
        return {"ok": False, "running": True, "message": f"Durdurma hatası: {exc}"}

    deadline = time.monotonic() + wait_sec
    while time.monotonic() < deadline:
        if not _is_port_open(host, port, timeout=0.4):
            return {"ok": True, "running": False, "message": "Apache Tomcat durduruldu."}
        time.sleep(0.35)

    return {
        "ok": False,
        "running": True,
        "message": f"Durdurma komutu gönderildi ancak port {port} hâlâ açık görünüyor.",
    }


def _read_manager_credentials(tomcat_dir: Path) -> tuple[str, str] | None:
    """Yalnız sunucu belleğinde yerel Manager doğrulaması için kullanılır; asla JSON ile döndürülmez."""
    xml_path = tomcat_dir / "conf" / "tomcat-users.xml"
    if not xml_path.is_file():
        return None
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return None

    for el in root.iter():
        if strip_ns(el.tag) == "user":
            roles = {r.strip() for r in (el.attrib.get("roles") or "").split(",") if r.strip()}
            if "manager-gui" in roles:
                user = (el.attrib.get("username") or "").strip()
                pw = (el.attrib.get("password") or "").strip()
                if user and pw and not pw.startswith("[REDACTED"):
                    return user, pw
    return None


def _inject_base_href(body_html: str, base_url: str) -> str:
    base_tag = f'<base href="{base_url}" target="_blank" />'
    if re.search(r"<head[^>]*>", body_html, re.IGNORECASE):
        return re.sub(r"(<head[^>]*>)", r"\1" + base_tag, body_html, count=1, flags=re.IGNORECASE)
    return f"<!DOCTYPE html><html><head>{base_tag}</head><body>{body_html}</body></html>"


def _offline_error_html(url: str, reason: str) -> str:
    return (
        "<!DOCTYPE html><html lang='tr'><head><meta charset='UTF-8'>"
        "<style>body{font-family:'Segoe UI',sans-serif;background:#111827;color:#e2e8f0;"
        "padding:28px;margin:0}h3{color:#f87171;margin-top:0}code{color:#38bdf8}</style></head>"
        f"<body><h3>Bağlantı Kurulamadı</h3><p>Hedef: <code>{url}</code></p>"
        f"<p>Ayrıntı: {reason}</p>"
        "<p>Yukarıdaki <b>Tomcat'ı Başlat &amp; Canlı Test Et</b> düğmesine tıklayarak yerel servisi başlatabilirsiniz.</p>"
        "</body></html>"
    )


def _fetch_live_page(url: str, basic_auth: tuple[str, str] | None = None, timeout: float = 4.0) -> dict:
    headers = {"User-Agent": "TomcatSec-LiveProbe/1.0"}
    if basic_auth:
        token = base64.b64encode(f"{basic_auth[0]}:{basic_auth[1]}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"

    req = urllib.request.Request(url, headers=headers, method="GET")
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262_144).decode("utf-8", errors="replace")
            elapsed = int(round((time.perf_counter() - t0) * 1000))
            base_url = url.rsplit("/", 1)[0] + "/"
            return {
                "url": url,
                "reachable": True,
                "status": resp.status,
                "status_text": resp.reason or "OK",
                "server_header": resp.headers.get("Server") or "",
                "latency_ms": elapsed,
                "body_html": _inject_base_href(raw, base_url),
            }
    except urllib.error.HTTPError as err:
        raw = ""
        try:
            raw = err.read(262_144).decode("utf-8", errors="replace")
        except Exception:
            pass
        elapsed = int(round((time.perf_counter() - t0) * 1000))
        base_url = url.rsplit("/", 1)[0] + "/"
        server_hdr = err.headers.get("Server") if err.headers else ""
        return {
            "url": url,
            "reachable": True,
            "status": err.code,
            "status_text": err.reason or str(err.code),
            "server_header": server_hdr or "",
            "latency_ms": elapsed,
            "body_html": _inject_base_href(raw or f"<h1>HTTP {err.code} {err.reason}</h1>", base_url),
        }
    except Exception as exc:
        elapsed = int(round((time.perf_counter() - t0) * 1000))
        return {
            "url": url,
            "reachable": False,
            "status": 0,
            "status_text": "BAĞLANTI YOK",
            "server_header": "",
            "latency_ms": elapsed,
            "body_html": _offline_error_html(url, str(exc)),
        }


def run_live_dual_probe(
    tomcat_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8080,
    lan_ip: str | None = None,
    use_auth: bool = True,
) -> dict:
    """Güvenli ağ (127.0.0.1) ve yasaklı ağ (172.x.x.x) canlı HTTP önizleme testini çalıştırır."""
    host = (host or "127.0.0.1").strip()
    if not is_private_or_loopback(host):
        return {"error": f"Yalnızca loopback veya özel ağ adresleri test edilebilir: {host}"}

    detected_ips = detect_local_ipv4s()
    chosen_lan = (lan_ip or "").strip() or (detected_ips[0] if detected_ips else "172.24.80.1")
    if not is_private_or_loopback(chosen_lan):
        return {"error": f"Yalnızca özel ağ IP adresleri test edilebilir: {chosen_lan}"}

    creds = _read_manager_credentials(tomcat_dir) if use_auth else None

    safe_res = _fetch_live_page(f"http://{host}:{port}/manager/html", basic_auth=creds)
    safe_res["expected"] = 200
    safe_res["passed"] = safe_res["reachable"] and safe_res["status"] == 200
    safe_res["auth_used"] = creds is not None

    blocked_res = _fetch_live_page(f"http://{chosen_lan}:{port}/manager/html", basic_auth=None)
    blocked_res["expected"] = 403
    blocked_res["passed"] = blocked_res["reachable"] and blocked_res["status"] == 403

    extra = []
    for path, label in (
        ("/examples", "Örnek Uygulamalar (/examples)"),
        ("/host-manager/html", "Host Manager (/host-manager/html)"),
        ("/bilinmeyen-test-yolu", "Hata Sayfası & Bilgi Sızıntısı (404)"),
    ):
        probe = _fetch_live_page(f"http://{host}:{port}{path}", basic_auth=None)
        leak = bool(re.search(r"Apache Tomcat/\d|java\.lang\.|org\.apache\.catalina", probe["body_html"], re.IGNORECASE))
        passed = probe["reachable"] and probe["status"] == 404 and (not leak if path == "/bilinmeyen-test-yolu" else True)
        extra.append({
            "path": path,
            "label": label,
            "status": probe["status"],
            "expected": 404,
            "server_header": probe["server_header"],
            "leak_detected": leak,
            "passed": passed,
            "latency_ms": probe["latency_ms"],
        })

    return {
        "host": host,
        "port": port,
        "lan_ip": chosen_lan,
        "lan_ips": detected_ips,
        "safe_network": safe_res,
        "blocked_network": blocked_res,
        "extra_probes": extra,
    }

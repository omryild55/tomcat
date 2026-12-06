"""Tomcat erişim loglarında brute-force, 403 engelleme ve WAR yükleme tespiti."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]+"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
)

LOOPBACK_IPS = {"127.0.0.1", "::1", "0:0:0:0:0:0:0:1"}


def load_sigma_rules(sigma_dir: Path) -> list[dict]:
    """sigma/ klasöründeki YAML kurallarını okur."""
    rules = []
    if not sigma_dir.exists():
        return rules
    for yml_file in sorted(sigma_dir.glob("*.yml")):
        content = yml_file.read_text(encoding="utf-8", errors="replace")
        title = ""
        rule_id = yml_file.stem
        level = "medium"
        for line in content.splitlines():
            if line.startswith("title:"):
                title = line.split(":", 1)[1].strip()
            elif line.startswith("id:"):
                rule_id = line.split(":", 1)[1].strip()
            elif line.startswith("level:"):
                level = line.split(":", 1)[1].strip()
        rules.append({
            "filename": yml_file.name,
            "id": rule_id,
            "title": title or yml_file.stem,
            "level": level,
            "yaml": content,
        })
    return rules


def analyze_log_text(log_text: str, sigma_dir: Path | None = None) -> dict:
    """Tomcat Common/Combined Access Log metnini ayrıştırıp Sigma uyarıları üretir."""
    total_lines = 0
    parsed_lines = 0
    ips = set()
    status_counts: Counter[str] = Counter()

    manager_401_by_ip: defaultdict[str, list[dict]] = defaultdict(list)
    manager_403_by_ip: defaultdict[str, list[dict]] = defaultdict(list)
    war_deploy_events: list[dict] = []

    for raw in log_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        total_lines += 1
        m = LOG_PATTERN.match(line)
        if not m:
            continue
        parsed_lines += 1
        entry = m.groupdict()
        ip = entry["ip"]
        method = entry["method"].upper()
        path = entry["path"]
        status = entry["status"]

        ips.add(ip)
        status_counts[status] += 1

        is_mgr = path.startswith("/manager") or path.startswith("/host-manager")

        if is_mgr and status == "401":
            manager_401_by_ip[ip].append(entry)

        if is_mgr and status == "403" and ip not in LOOPBACK_IPS:
            manager_403_by_ip[ip].append(entry)

        if (
            method in ("PUT", "POST")
            and (
                "/manager/text/deploy" in path
                or "/manager/html/upload" in path
                or ".war" in path.lower()
            )
        ):
            war_deploy_events.append(entry)

    alerts = []

    for ip, evs in sorted(manager_401_by_ip.items()):
        if len(evs) >= 5:
            alerts.append({
                "sigma_id": "SIGMA-TOMCAT-001",
                "rule_file": "tomcat_mgr_bruteforce.yml",
                "severity": "YÜKSEK",
                "title": "Apache Tomcat Manager Kaba Kuvvet (Brute-Force) Giriş Denemesi",
                "source_ip": ip,
                "count": len(evs),
                "detail": (
                    f"{ip} adresinden /manager yoluna {len(evs)} adet ardışık HTTP 401 başarısız "
                    "kimlik doğrulama isteği tespit edildi (Metasploit tomcat_mgr_login örüntüsü)."
                ),
                "mitigation": "RemoteAddrValve ile erişimi 127.0.0.1 ile sınırlayın ve LockOutRealm etkinleştirin.",
            })

    for ip, evs in sorted(manager_403_by_ip.items()):
        alerts.append({
            "sigma_id": "SIGMA-TOMCAT-002",
            "rule_file": "tomcat_mgr_unauthorized_ip.yml",
            "severity": "ORTA",
            "title": "Yerel Ağ / Dış IP Üzerinden Yetkisiz Yönetim Paneli Erişim Girişimi (403)",
            "source_ip": ip,
            "count": len(evs),
            "detail": (
                f"{ip} adresinden yönetim paneline yapılan {len(evs)} istek RemoteAddrValve tarafından "
                "HTTP 403 Access Denied ile engellendi."
            ),
            "mitigation": "Kaynak IP'nin ağ üzerindeki tarama/keşif aktivitesini inceleyin; 8080 portunu güvenlik duvarında daraltın.",
        })

    if war_deploy_events:
        ips_str = ", ".join(sorted({e["ip"] for e in war_deploy_events}))
        paths_str = ", ".join(sorted({e["path"] for e in war_deploy_events}))
        alerts.append({
            "sigma_id": "SIGMA-TOMCAT-003",
            "rule_file": "tomcat_mgr_war_upload.yml",
            "severity": "KRİTİK",
            "title": "Şüpheli WAR Uygulama Dağıtım / Yükleme Girişimi (tomcat_mgr_upload)",
            "source_ip": ips_str,
            "count": len(war_deploy_events),
            "detail": (
                f"Kaynak IP ({ips_str}) üzerinden zararlı WAR yükleme örüntüsü tespit edildi: {paths_str}"
            ),
            "mitigation": "manager-script rolünü kaldırın, yönetim panelini yalnız localhost ile sınırlayın ve dağıtılan uygulamaları denetleyin.",
        })

    return {
        "total_lines": total_lines,
        "parsed_lines": parsed_lines,
        "unique_ips": len(ips),
        "status_counts": dict(status_counts),
        "alert_count": len(alerts),
        "alerts": alerts,
        "sigma_rules": load_sigma_rules(sigma_dir) if sigma_dir else [],
    }

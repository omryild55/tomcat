"""Apache Tomcat otomatik yapılandırma sıkılaştırma (dry-run ve apply) motoru."""

from __future__ import annotations

import datetime
import secrets
import shutil
import string
import xml.etree.ElementTree as ET
from pathlib import Path

from .auditor import (
    check_tc01_users_and_roles,
    check_tc02_remote_addr_valve,
    check_tc03_default_webapps,
    check_tc04_server_header_and_errors,
    check_tc05_lockout_realm,
    strip_ns,
)


def _generate_strong_password(length: int = 28) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#%^*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def preview_hardening(base_dir: Path) -> dict:
    """Salt-okunur sıkılaştırma önizlemesi (dry-run) üretir."""
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    actions = []

    c1 = check_tc01_users_and_roles(base_dir)
    if c1["status"] == "KALDI":
        actions.append({
            "id": "TC-01",
            "file": "conf/tomcat-users.xml",
            "title": "Aşırı yetkili rollerin kaldırılması ve güçlü parola atanması",
            "summary": "manager-script ve admin-gui rolleri silinir; yalnız manager-gui bırakılır ve 28 karakter rastgele parola tanımlanır.",
            "current": c1["detail"],
        })

    c2 = check_tc02_remote_addr_valve(base_dir)
    if c2["status"] == "KALDI":
        actions.append({
            "id": "TC-02",
            "file": "webapps/manager/META-INF/context.xml",
            "title": "RemoteAddrValve kuralının localhost ile daraltılması",
            "summary": "allow özniteliği '127\\.0\\.0\\.1|::1|0:0:0:0:0:0:0:1' olarak sıkılaştırılır.",
            "current": c2["detail"],
        })

    c3 = check_tc03_default_webapps(base_dir)
    if c3["status"] == "KALDI":
        actions.append({
            "id": "TC-03",
            "file": "webapps/",
            "title": "Gereksiz varsayılan uygulamaların yedek dizinine taşınması",
            "summary": f"examples, docs ve host-manager klasörleri disabled-webapps-{stamp}/ altına taşınır.",
            "current": c3["detail"],
        })

    c4 = check_tc04_server_header_and_errors(base_dir)
    if c4["status"] == "KALDI":
        actions.append({
            "id": "TC-04",
            "file": "conf/server.xml",
            "title": "HTTP Server başlığı ve ErrorReportValve yapılandırması",
            "summary": "8080 Connector'a server=\"\" eklenir; Host bloğuna showReport='false' showServerInfo='false' ile ErrorReportValve tanımlanır.",
            "current": c4["detail"],
        })

    c5 = check_tc05_lockout_realm(base_dir)
    if c5["status"] == "KALDI":
        actions.append({
            "id": "TC-05",
            "file": "conf/server.xml",
            "title": "LockOutRealm kaba kuvvet korumasının etkinleştirilmesi",
            "summary": "UserDatabaseRealm bileşeni org.apache.catalina.realm.LockOutRealm içine sarılır.",
            "current": c5["detail"],
        })

    return {
        "target": str(base_dir),
        "dry_run": True,
        "backup_dir": str(base_dir / f"security-backup-{stamp}"),
        "disabled_webapps_dir": str(base_dir / f"disabled-webapps-{stamp}"),
        "action_count": len(actions),
        "actions": actions,
    }


def apply_hardening(base_dir: Path, dry_run: bool = True) -> dict:
    """Sıkılaştırma adımlarını yedek alarak uygular (dry_run=True iken değişiklik yapmaz)."""
    plan = preview_hardening(base_dir)
    if dry_run or plan["action_count"] == 0:
        return plan

    backup_dir = Path(plan["backup_dir"])
    disabled_dir = Path(plan["disabled_webapps_dir"])
    backup_dir.mkdir(parents=True, exist_ok=True)

    # Backup XML files before modifying
    for rel in ("conf/tomcat-users.xml", "conf/server.xml", "webapps/manager/META-INF/context.xml"):
        src = base_dir / rel
        if src.exists():
            dst = backup_dir / Path(rel).name
            shutil.copy2(src, dst)

    action_ids = {a["id"] for a in plan["actions"]}

    if "TC-01" in action_ids:
        users_xml = base_dir / "conf" / "tomcat-users.xml"
        new_pw = _generate_strong_password(28)
        content = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<tomcat-users xmlns="http://tomcat.apache.org/xml"\n'
            '              xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"\n'
            '              xsi:schemaLocation="http://tomcat.apache.org/xml tomcat-users.xsd"\n'
            '              version="1.0">\n\n'
            '  <!-- Örnek ve varsayılan hesaplar etkin değildir. -->\n'
            '  <role rolename="manager-gui"/>\n'
            f'  <user username="tomcat" password="{new_pw}" roles="manager-gui"/>\n'
            '</tomcat-users>\n'
        )
        users_xml.write_text(content, encoding="utf-8")

    if "TC-02" in action_ids:
        ctx_xml = base_dir / "webapps" / "manager" / "META-INF" / "context.xml"
        ctx_xml.parent.mkdir(parents=True, exist_ok=True)
        ctx_content = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<Context antiResourceLocking="false" privileged="true">\n'
            '  <Valve className="org.apache.catalina.valves.RemoteAddrValve"\n'
            '         allow="127\\.0\\.0\\.1|::1|0:0:0:0:0:0:0:1" />\n'
            '</Context>\n'
        )
        ctx_xml.write_text(ctx_content, encoding="utf-8")

    if "TC-03" in action_ids:
        webapps_dir = base_dir / "webapps"
        disabled_dir.mkdir(parents=True, exist_ok=True)
        for name in ("examples", "docs", "host-manager"):
            app_path = webapps_dir / name
            if app_path.exists():
                shutil.move(str(app_path), str(disabled_dir / name))

    if "TC-04" in action_ids or "TC-05" in action_ids:
        server_xml = base_dir / "conf" / "server.xml"
        tree = ET.parse(server_xml)
        root = tree.getroot()

        if "TC-04" in action_ids:
            for el in root.iter():
                if strip_ns(el.tag) == "Connector" and "HTTP" in (el.attrib.get("protocol") or "HTTP/1.1").upper():
                    el.set("server", "")
            for host in root.iter():
                if strip_ns(host.tag) == "Host":
                    has_ev = any(
                        strip_ns(c.tag) == "Valve" and "ErrorReportValve" in (c.attrib.get("className") or "")
                        for c in host
                    )
                    if not has_ev:
                        ET.SubElement(
                            host,
                            "Valve",
                            {
                                "className": "org.apache.catalina.valves.ErrorReportValve",
                                "showReport": "false",
                                "showServerInfo": "false",
                            },
                        )

        if "TC-05" in action_ids:
            has_lockout = any(
                strip_ns(el.tag) == "Realm" and "LockOutRealm" in (el.attrib.get("className") or "")
                for el in root.iter()
            )
            if not has_lockout:
                for engine in root.iter():
                    if strip_ns(engine.tag) == "Engine":
                        realms = [c for c in list(engine) if strip_ns(c.tag) == "Realm"]
                        lockout_el = ET.Element("Realm", {"className": "org.apache.catalina.realm.LockOutRealm"})
                        for r in realms:
                            engine.remove(r)
                            lockout_el.append(r)
                        engine.insert(0, lockout_el)
                        break

        tree.write(server_xml, encoding="utf-8", xml_declaration=True)

    plan["dry_run"] = False
    plan["applied"] = True
    return plan

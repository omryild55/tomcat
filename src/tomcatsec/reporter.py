"""JSON, Markdown ve tek dosya HTML güvenlik denetim raporu üreticisi."""

from __future__ import annotations

import html
import json


def render_json(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)


def render_markdown(report: dict) -> str:
    lines = [
        "# Apache Tomcat Yönetim Paneli Güvenlik Denetim Raporu",
        "",
        f"- **Hedef Dizin:** `{report['target']}`",
        f"- **Denetim Tarihi:** {report['timestamp']}",
        f"- **Skor:** {report['passed']} / {report['total']} geçti",
        f"- **Genel Risk Düzeyi:** **{report['risk_level']}**",
        "",
        "| Kod | Kontrol | Durum | Bulgu |",
        "|---|---|---|---|",
    ]
    for chk in report["checks"]:
        lines.append(
            f"| `{chk['id']}` | {chk['title']} | **{chk['status']}** | {chk['detail']} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_html(report: dict) -> str:
    risk = report["risk_level"]
    risk_cls = "low" if risk == "DÜŞÜK" else ("med" if risk == "ORTA" else "high")
    pct = int(round((report["passed"] / report["total"]) * 100)) if report["total"] else 0

    rows_html = []
    for chk in report["checks"]:
        st = chk["status"]
        badge_cls = "pass" if st == "GEÇTİ" else ("warn" if st == "UYARI" else "fail")
        rem_html = (
            f'<div class="rem"><strong>Öneri:</strong> {html.escape(chk["remediation"])}</div>'
            if chk.get("remediation")
            else ""
        )
        rows_html.append(
            f"""
            <tr>
              <td><code>{html.escape(chk['id'])}</code></td>
              <td><strong>{html.escape(chk['title'])}</strong></td>
              <td><span class="badge {badge_cls}">{html.escape(st)}</span></td>
              <td>{html.escape(chk['detail'])}{rem_html}</td>
            </tr>"""
        )

    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Apache Tomcat Güvenlik Denetim Raporu</title>
  <style>
    body {{ font-family: 'Segoe UI', system-ui, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:32px; }}
    .wrap {{ max-width:980px; margin:0 auto; background:#1e293b; border:1px solid #334155; border-radius:12px; padding:28px; }}
    h1 {{ margin:0 0 6px; font-size:22px; color:#f8fafc; }}
    .meta {{ color:#94a3b8; font-size:13px; margin-bottom:20px; }}
    .kpis {{ display:grid; grid-template-columns:repeat(3,1fr); gap:14px; margin-bottom:24px; }}
    .kpi {{ background:#0f172a; border:1px solid #334155; border-radius:10px; padding:16px; }}
    .kpi .lbl {{ font-size:12px; color:#94a3b8; text-transform:uppercase; }}
    .kpi .val {{ font-size:24px; font-weight:700; margin-top:6px; }}
    .low {{ color:#4ade80; }} .med {{ color:#facc15; }} .high {{ color:#f87171; }}
    table {{ width:100%; border-collapse:collapse; font-size:14px; }}
    th, td {{ text-align:left; padding:12px; border-bottom:1px solid #334155; vertical-align:top; }}
    th {{ background:#0f172a; color:#cbd5e1; font-size:12px; text-transform:uppercase; }}
    .badge {{ display:inline-block; padding:3px 9px; border-radius:999px; font-size:12px; font-weight:700; }}
    .pass {{ background:#14532d; color:#86efac; }}
    .fail {{ background:#7f1d1d; color:#fca5a5; }}
    .warn {{ background:#713f12; color:#fde047; }}
    .rem {{ margin-top:6px; font-size:12.5px; color:#94a3b8; }}
    code {{ background:#0f172a; padding:2px 6px; border-radius:4px; color:#38bdf8; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Apache Tomcat Yönetim Paneli Güvenlik Denetim Raporu</h1>
    <div class="meta">Hedef: <code>{html.escape(report['target'])}</code> &nbsp;|&nbsp; Tarih: {html.escape(report['timestamp'])}</div>
    <div class="kpis">
      <div class="kpi"><div class="lbl">Güvenlik Skoru</div><div class="val">{report['passed']} / {report['total']} (%{pct})</div></div>
      <div class="kpi"><div class="lbl">Kalan Kontrol</div><div class="val">{report['failed']}</div></div>
      <div class="kpi"><div class="lbl">Genel Risk Düzeyi</div><div class="val {risk_cls}">{html.escape(risk)}</div></div>
    </div>
    <table>
      <thead><tr><th>Kod</th><th>Kontrol</th><th>Durum</th><th>Bulgu ve Öneri</th></tr></thead>
      <tbody>{''.join(rows_html)}</tbody>
    </table>
  </div>
</body>
</html>
"""

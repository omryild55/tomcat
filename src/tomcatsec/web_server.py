"""Sıfır dış bağımlılıklı Python Web Konsolu sunucusu (http.server)."""

from __future__ import annotations

import json
import mimetypes
import shutil
import tempfile
import time
import unittest
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .auditor import read_profile_files, run_audit
from .hardener import apply_hardening, preview_hardening
from .log_analyzer import analyze_log_text, load_sigma_rules
from .reporter import render_html, render_json, render_markdown
from .tomcat_runner import detect_local_ipv4s, get_tomcat_status, run_live_dual_probe, start_tomcat, stop_tomcat


class _CollectorResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.cases: list[dict] = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.cases.append({
            "name": test._testMethodName,
            "module": test.__class__.__name__,
            "status": "GEÇTİ",
            "message": test.shortDescription() or "",
        })

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.cases.append({
            "name": test._testMethodName,
            "module": test.__class__.__name__,
            "status": "KALDI",
            "message": self._exc_info_to_string(err, test),
        })

    def addError(self, test, err):
        super().addError(test, err)
        self.cases.append({
            "name": test._testMethodName,
            "module": test.__class__.__name__,
            "status": "HATA",
            "message": self._exc_info_to_string(err, test),
        })


def _run_unittest_suite(tests_dir: Path) -> dict:
    t0 = time.perf_counter()
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(tests_dir), pattern="test_*.py")
    res = _CollectorResult()
    suite.run(res)
    elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
    passed = sum(1 for c in res.cases if c["status"] == "GEÇTİ")
    return {
        "total": res.testsRun,
        "passed": passed,
        "failed": len(res.failures),
        "errors": len(res.errors),
        "duration_ms": elapsed_ms,
        "cases": res.cases,
    }


def create_server(workspace_root: Path, host: str = "127.0.0.1", port: int = 8090) -> ThreadingHTTPServer:
    web_dir = (workspace_root / "web").resolve()
    configs_dir = workspace_root / "configs"
    data_dir = workspace_root / "data"
    sigma_dir = workspace_root / "sigma"
    tests_dir = workspace_root / "tests"

    def resolve_target(mode: str, custom_dir: str | None) -> Path:
        if mode == "before":
            return configs_dir / "before"
        if mode == "after":
            return configs_dir / "after"
        return Path(custom_dir.strip()) if custom_dir else Path(r"C:\xampp\tomcat")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args):
            # Quiet clean server logging
            pass

        def _send_bytes(self, body: bytes, content_type: str, status: int = 200, extra_headers: dict | None = None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, payload: dict, status: int = 200):
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(data, "application/json; charset=utf-8", status=status)

        def _read_json_body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000)).decode("utf-8", errors="replace")
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return {}

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                idx = web_dir / "index.html"
                if idx.exists():
                    self._send_bytes(idx.read_bytes(), "text/html; charset=utf-8")
                    return
                self._send_json({"error": "web/index.html bulunamadı"}, status=404)
                return

            if path.startswith("/static/"):
                rel = path[len("/static/"):]
                candidate = (web_dir / rel).resolve()
                if web_dir in candidate.parents and candidate.is_file():
                    ctype, _ = mimetypes.guess_type(str(candidate))
                    if candidate.suffix == ".js":
                        ctype = "application/javascript; charset=utf-8"
                    elif candidate.suffix == ".css":
                        ctype = "text/css; charset=utf-8"
                    self._send_bytes(candidate.read_bytes(), ctype or "application/octet-stream")
                    return
                self._send_json({"error": "Statik dosya bulunamadı"}, status=404)
                return

            if path == "/api/info":
                xampp_path = Path(r"C:\xampp\tomcat")
                sample_log_path = data_dir / "sample_access.log"
                self._send_json({
                    "app": "TomcatSec Web Konsolu",
                    "version": "1.1.0",
                    "profiles": {
                        "before": str(configs_dir / "before"),
                        "after": str(configs_dir / "after"),
                    },
                    "local_tomcat_exists": xampp_path.exists(),
                    "default_tomcat_dir": str(xampp_path),
                    "lan_ips": detect_local_ipv4s(),
                    "tomcat_status": get_tomcat_status(xampp_path),
                    "sample_log": sample_log_path.read_text(encoding="utf-8", errors="replace") if sample_log_path.exists() else "",
                    "sigma_rules": load_sigma_rules(sigma_dir),
                })
                return

            if path == "/api/tomcat/status":
                qs = parse_qs(parsed.query)
                t_dir = Path((qs.get("tomcat_dir") or [r"C:\xampp\tomcat"])[0])
                try:
                    t_port = int((qs.get("port") or ["8080"])[0])
                except ValueError:
                    t_port = 8080
                self._send_json(get_tomcat_status(t_dir, port=t_port))
                return

            if path == "/api/diff":
                before_files = read_profile_files(configs_dir / "before")
                after_files = read_profile_files(configs_dir / "after")
                files = []
                for rel in ("conf/tomcat-users.xml", "webapps/manager/META-INF/context.xml", "conf/server.xml"):
                    files.append({
                        "name": Path(rel).name,
                        "path": rel,
                        "before": before_files.get(rel, ""),
                        "after": after_files.get(rel, ""),
                    })
                self._send_json({"files": files})
                return

            if path == "/api/export":
                qs = parse_qs(parsed.query)
                mode = (qs.get("mode") or ["after"])[0]
                fmt = (qs.get("format") or ["html"])[0].lower()
                custom_dir = (qs.get("tomcat_dir") or [None])[0]
                target = resolve_target(mode, custom_dir)
                report = run_audit(target)
                if fmt == "json":
                    self._send_bytes(
                        render_json(report).encode("utf-8"),
                        "application/json; charset=utf-8",
                        extra_headers={"Content-Disposition": f'attachment; filename="tomcat_audit_{mode}.json"'},
                    )
                    return
                if fmt == "md":
                    self._send_bytes(
                        render_markdown(report).encode("utf-8"),
                        "text/markdown; charset=utf-8",
                        extra_headers={"Content-Disposition": f'attachment; filename="tomcat_audit_{mode}.md"'},
                    )
                    return
                self._send_bytes(
                    render_html(report).encode("utf-8"),
                    "text/html; charset=utf-8",
                    extra_headers={"Content-Disposition": f'attachment; filename="tomcat_audit_{mode}.html"'},
                )
                return

            self._send_json({"error": f"Bilinmeyen uç nokta: {path}"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()

            if path == "/api/audit":
                mode = body.get("mode", "after")
                target = resolve_target(mode, body.get("tomcat_dir"))
                http_check = bool(body.get("http_check", False))
                http_host = (body.get("host") or "127.0.0.1").strip()
                try:
                    http_port = int(body.get("port") or 8080)
                except (TypeError, ValueError):
                    http_port = 8080
                lan_ip = (body.get("lan_ip") or "").strip() or None
                report = run_audit(target, http_check=http_check, host=http_host, port=http_port, lan_ip=lan_ip)
                self._send_json(report)
                return

            if path == "/api/harden-preview":
                mode = body.get("mode", "before")
                target = resolve_target(mode, body.get("tomcat_dir"))
                self._send_json(preview_hardening(target))
                return

            if path == "/api/harden-sandbox":
                with tempfile.TemporaryDirectory(prefix="tomcatsec_sim_") as tmp:
                    work_dir = Path(tmp) / "tomcat_live_sim"
                    shutil.copytree(configs_dir / "before", work_dir)
                    before_rep = run_audit(work_dir)
                    applied = apply_hardening(work_dir, dry_run=False)
                    after_rep = run_audit(work_dir)
                    b_dir = Path(applied["backup_dir"])
                    d_dir = Path(applied["disabled_webapps_dir"])
                    backup_files = sorted(p.name for p in b_dir.iterdir()) if b_dir.exists() else []
                    disabled_apps = sorted(p.name for p in d_dir.iterdir()) if d_dir.exists() else []
                    self._send_json({
                        "before_score": f"{before_rep['passed']}/{before_rep['total']}",
                        "after_score": f"{after_rep['passed']}/{after_rep['total']}",
                        "before_risk": before_rep["risk_level"],
                        "after_risk": after_rep["risk_level"],
                        "backup_files": backup_files,
                        "disabled_apps": disabled_apps,
                        "actions": applied.get("actions", []),
                        "after_report": after_rep,
                    })
                return

            if path == "/api/logs":
                log_text = body.get("log_text")
                if log_text is None:
                    sample_log_path = data_dir / "sample_access.log"
                    log_text = sample_log_path.read_text(encoding="utf-8", errors="replace") if sample_log_path.exists() else ""
                self._send_json(analyze_log_text(log_text, sigma_dir=sigma_dir))
                return

            if path == "/api/tests":
                self._send_json(_run_unittest_suite(tests_dir))
                return

            if path == "/api/tomcat/start":
                t_dir = Path((body.get("tomcat_dir") or r"C:\xampp\tomcat").strip())
                try:
                    t_port = int(body.get("port") or 8080)
                except (TypeError, ValueError):
                    t_port = 8080
                self._send_json(start_tomcat(t_dir, port=t_port))
                return

            if path == "/api/tomcat/stop":
                t_dir = Path((body.get("tomcat_dir") or r"C:\xampp\tomcat").strip())
                try:
                    t_port = int(body.get("port") or 8080)
                except (TypeError, ValueError):
                    t_port = 8080
                self._send_json(stop_tomcat(t_dir, port=t_port))
                return

            if path == "/api/live-probe":
                t_dir = Path((body.get("tomcat_dir") or r"C:\xampp\tomcat").strip())
                p_host = (body.get("host") or "127.0.0.1").strip()
                try:
                    p_port = int(body.get("port") or 8080)
                except (TypeError, ValueError):
                    p_port = 8080
                p_lan = (body.get("lan_ip") or "").strip() or None
                use_auth = bool(body.get("use_auth", True))
                res = run_live_dual_probe(t_dir, host=p_host, port=p_port, lan_ip=p_lan, use_auth=use_auth)
                self._send_json(res, status=400 if "error" in res else 200)
                return

            self._send_json({"error": f"Bilinmeyen POST uç noktası: {path}"}, status=HTTPStatus.NOT_FOUND)

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    return ReusableThreadingHTTPServer((host, port), Handler)

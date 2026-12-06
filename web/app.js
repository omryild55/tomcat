(() => {
  let currentMode = "after";
  let diffFiles = [];
  let auditRunCount = 0;
  let toastTimer = null;

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3600);
  }

  let consoleBooted = false;
  function appendConsole(lines) {
    const el = $("#live-console");
    if (!el) return;
    if (!consoleBooted) {
      el.textContent = "";
      consoleBooted = true;
    }
    const text = Array.isArray(lines) ? lines.join("\n") : String(lines);
    el.textContent += (el.textContent ? "\n" : "") + text;
    el.scrollTop = el.scrollHeight;
  }

  $("#btn-clear-console").addEventListener("click", () => {
    $("#live-console").textContent = "Günlük temizlendi.";
    consoleBooted = false;
  });

  function switchTab(tabName) {
    $$(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
  }

  $$(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.tab);
      if (btn.dataset.tab === "live") {
        refreshTomcatStatus();
      }
    });
  });

  $("#btn-goto-live").addEventListener("click", () => {
    switchTab("live");
    refreshTomcatStatus();
  });

  // Profile selection
  $$(".profile-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(".profile-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      currentMode = btn.dataset.mode;
      const isCustom = currentMode === "custom";
      $("#custom-options").classList.toggle("hidden", !isCustom);
      if (isCustom) {
        $("#chk-http").checked = true;
        $("#http-fields").classList.remove("hidden");
      }
      runAudit(true);
    });
  });

  $("#chk-http").addEventListener("change", (e) => {
    $("#http-fields").classList.toggle("hidden", !e.target.checked);
  });

  $("#btn-run-audit").addEventListener("click", () => runAudit(true));
  $("#btn-harden-sandbox").addEventListener("click", async () => {
    const btn = $("#btn-harden-sandbox");
    btn.disabled = true;
    btn.textContent = "Sıkılaştırma Uygulanıyor...";
    try {
      const res = await fetch("/api/harden-sandbox", { method: "POST" });
      if (res.status === 404) {
        showToast("Eski sunucu hâlâ 8090 portunda açık — start_web.bat dosyasını tekrar çalıştırın.");
        return;
      }
      const sim = await res.json();
      auditRunCount += 1;
      renderAudit(sim.after_report);
      appendConsole([
        `=== CANLI SIKILAŞTIRMA SİMÜLASYONU (Geçici Gerçek Dizin) ===`,
        `Önce  : ${sim.before_score} (${sim.before_risk})`,
        `Yedeklenen XML'ler : ${(sim.backup_files || []).join(", ")}`,
        `Taşınan Uygulamalar: ${(sim.disabled_apps || []).join(", ")}`,
        ...(sim.after_report.trace || []).map((t) => t.line),
        `Sonra : ${sim.after_score} (${sim.after_risk}) — Tüm 5 kural doğrulandı.`,
      ]);
      showToast(`Canlı sıkılaştırma tamamlandı: ${sim.before_score} -> ${sim.after_score} (${sim.after_risk})`);
    } finally {
      btn.disabled = false;
      btn.textContent = "Gerçek Sıkılaştırmayı Simüle Et (0/5 → 5/5)";
    }
  });
  $("#btn-export-html").addEventListener("click", () => exportReport("html"));
  $("#btn-export-json").addEventListener("click", () => exportReport("json"));

  function exportReport(format) {
    const params = new URLSearchParams({ mode: currentMode, format });
    if (currentMode === "custom") {
      params.set("tomcat_dir", $("#input-tomcat-dir").value.trim());
    }
    window.location.href = `/api/export?${params.toString()}`;
  }

  async function runAudit(notify = false) {
    const btn = $("#btn-run-audit");
    btn.disabled = true;
    btn.textContent = "Denetleniyor...";
    $("#audit-meta").textContent = "Denetim çalışıyor...";

    const payload = { mode: currentMode };
    if (currentMode === "custom") {
      payload.tomcat_dir = $("#input-tomcat-dir").value.trim();
      payload.http_check = $("#chk-http").checked;
      payload.host = $("#input-host").value.trim() || "127.0.0.1";
      payload.port = Number($("#input-port").value) || 8080;
      payload.lan_ip = $("#input-lan-ip").value.trim() || null;
    }

    try {
      const res = await fetch("/api/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      auditRunCount += 1;
      renderAudit(data);
      if (data.trace && data.trace.length) {
        appendConsole([`--- Denetim #${auditRunCount} | Hedef: ${data.target} ---`, ...data.trace.map((t) => t.line)]);
      }
      if (notify) {
        showToast(`Denetim #${auditRunCount} tamamlandı: ${data.passed}/${data.total} GEÇTİ (${data.risk_level})`);
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Denetimi Çalıştır";
    }
  }

  function renderAudit(data) {
    const pct = data.total ? Math.round((data.passed / data.total) * 100) : 0;
    $("#kpi-score").textContent = `${data.passed} / ${data.total} (%${pct})`;
    const bar = $("#kpi-bar");
    bar.style.width = `${pct}%`;
    bar.style.background = pct === 100 ? "var(--green)" : pct >= 50 ? "var(--amber)" : "var(--red)";

    const riskEl = $("#kpi-risk");
    riskEl.textContent = data.risk_level;
    riskEl.className =
      "kpi-value " +
      (data.risk_level === "DÜŞÜK" ? "risk-low" : data.risk_level === "ORTA" ? "risk-med" : "risk-high");

    $("#kpi-failed").textContent = `Kalan kontrol: ${data.failed}`;
    $("#kpi-target").textContent = data.target;
    $("#kpi-time").textContent = `Son denetim: ${data.timestamp}`;
    $("#audit-meta").textContent = `Denetim #${auditRunCount} tamamlandı (${data.passed}/${data.total} geçti · ${data.timestamp})`;

    const container = $("#audit-results");
    container.classList.remove("flash-in");
    void container.offsetWidth;
    container.classList.add("flash-in");

    container.innerHTML = data.checks
      .map((chk) => {
        const cls = chk.status === "GEÇTİ" ? "pass" : chk.status === "UYARI" ? "warn" : "fail";
        const badgeCls = cls === "pass" ? "badge-pass" : cls === "warn" ? "badge-warn" : "badge-fail";
        const rem = chk.remediation
          ? `<div class="rule-rem"><strong>Öneri:</strong> ${esc(chk.remediation)}</div>`
          : "";
        return `
          <div class="rule-card ${cls}">
            <div class="rule-top">
              <div class="rule-title"><span class="rule-id">${esc(chk.id)}</span>${esc(chk.title)}</div>
              <span class="status-tag ${badgeCls}">${esc(chk.status)}</span>
            </div>
            <div class="rule-detail">${esc(chk.detail)}</div>
            ${rem}
          </div>`;
      })
      .join("");
  }

  // LIVE TOMCAT CONTROL & DUAL IFRAME PREVIEW
  function updateTomcatBadges(st) {
    const port = st.port || 8080;
    const text = st.running ? `● Tomcat :${port} ÇALIŞIYOR` : `● Tomcat :${port} KAPALI`;
    const cls = st.running ? "status-pill online" : "status-pill offline";
    $("#tomcat-top-pill").textContent = text;
    $("#tomcat-top-pill").className = cls;
    $("#live-tomcat-badge").textContent = text;
    $("#live-tomcat-badge").className = cls;
  }

  async function refreshTomcatStatus() {
    const tDir = $("#live-tomcat-dir").value.trim() || "C:\\xampp\\tomcat";
    const port = Number($("#live-port").value) || 8080;
    const res = await fetch(`/api/tomcat/status?tomcat_dir=${encodeURIComponent(tDir)}&port=${port}`);
    const st = await res.json();
    updateTomcatBadges(st);
    return st;
  }

  async function runLiveDualProbe() {
    const btn = $("#btn-live-probe");
    btn.disabled = true;
    btn.textContent = "Test Ediliyor...";
    $("#live-status-msg").textContent = "Güvenli (127.0.0.1) ve yasaklı yerel ağ IP'si canlı test ediliyor...";

    const payload = {
      tomcat_dir: $("#live-tomcat-dir").value.trim() || "C:\\xampp\\tomcat",
      host: "127.0.0.1",
      port: Number($("#live-port").value) || 8080,
      lan_ip: $("#live-lan-ip").value.trim() || null,
      use_auth: true,
    };

    try {
      const res = await fetch("/api/live-probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (res.status === 404) {
        const msg = "Eski sunucu hâlâ 8090 portunda açık! start_web.bat dosyasını tekrar çalıştırın.";
        $("#live-status-msg").textContent = msg;
        showToast(msg);
        return;
      }
      const data = await res.json();
      if (data.error) {
        $("#live-status-msg").textContent = data.error;
        showToast(data.error);
        return;
      }
      renderDualProbe(data);
      await refreshTomcatStatus();
      showToast(`Canlı test bitti: 127.0.0.1=${data.safe_network.status}, ${data.lan_ip}=${data.blocked_network.status}`);
    } finally {
      btn.disabled = false;
      btn.textContent = "Canlı Çift Ağ Testini Yenile";
    }
  }

  function renderDualProbe(data) {
    const safe = data.safe_network;
    const blk = data.blocked_network;

    $("#safe-url-text").textContent = safe.url;
    $("#safe-open-link").href = safe.url;
    $("#safe-latency").textContent = `${safe.latency_ms} ms`;
    $("#safe-server-hdr").textContent = `Server: ${safe.server_header ? safe.server_header : "(boş)"}`;
    const safePill = $("#safe-status-pill");
    safePill.textContent = `${safe.status || "YOK"} ${safe.status_text}`;
    safePill.className = "status-tag " + (safe.passed ? "badge-pass" : "badge-fail");
    $("#iframe-safe").srcdoc = safe.body_html;

    $("#blocked-url-text").textContent = blk.url;
    $("#blocked-open-link").href = blk.url;
    $("#blocked-latency").textContent = `${blk.latency_ms} ms`;
    $("#blocked-server-hdr").textContent = `Server: ${blk.server_header ? blk.server_header : "(boş)"}`;
    const blkPill = $("#blocked-status-pill");
    blkPill.textContent = `${blk.status || "YOK"} ${blk.status_text}`;
    blkPill.className = "status-tag " + (blk.passed ? "badge-pass" : "badge-fail");
    $("#iframe-blocked").srcdoc = blk.body_html;

    $("#live-status-msg").textContent =
      `Güvenli Ağ: ${safe.status} (beklenen 200) | Yasaklı Ağ (${data.lan_ip}): ${blk.status} (beklenen 403)`;

    $("#live-extra-probes").innerHTML = (data.extra_probes || [])
      .map((p) => {
        const bcls = p.passed ? "badge-pass" : "badge-fail";
        const leakTxt =
          p.path === "/bilinmeyen-test-yolu"
            ? ` · Sızıntı: ${p.leak_detected ? "VAR" : "YOK"}`
            : "";
        return `
          <div class="extra-card">
            <div class="rule-top">
              <strong>${esc(p.label)}</strong>
              <span class="status-tag ${bcls}">HTTP ${esc(p.status)}</span>
            </div>
            <div class="meta-text">Beklenen: ${p.expected} · Server: ${esc(p.server_header || "(boş)")}${leakTxt} · ${p.latency_ms} ms</div>
          </div>`;
      })
      .join("");
  }

  $("#btn-start-and-probe").addEventListener("click", async () => {
    const btn = $("#btn-start-and-probe");
    btn.disabled = true;
    btn.textContent = "Tomcat Başlatılıyor...";
    $("#live-status-msg").textContent = "Yerel Apache Tomcat başlatılıyor (en fazla 10 sn)...";

    try {
      const res = await fetch("/api/tomcat/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          tomcat_dir: $("#live-tomcat-dir").value.trim() || "C:\\xampp\\tomcat",
          port: Number($("#live-port").value) || 8080,
        }),
      });
      const st = await res.json();
      $("#live-status-msg").textContent = st.message;
      showToast(st.message);
      await refreshTomcatStatus();
      await runLiveDualProbe();
    } finally {
      btn.disabled = false;
      btn.textContent = "Tomcat'ı Başlat & Canlı Test Et";
    }
  });

  $("#btn-live-probe").addEventListener("click", runLiveDualProbe);

  $("#btn-stop-tomcat").addEventListener("click", async () => {
    const btn = $("#btn-stop-tomcat");
    btn.disabled = true;
    btn.textContent = "Durduruluyor...";
    try {
      const res = await fetch("/api/tomcat/stop", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          tomcat_dir: $("#live-tomcat-dir").value.trim() || "C:\\xampp\\tomcat",
          port: Number($("#live-port").value) || 8080,
        }),
      });
      const st = await res.json();
      $("#live-status-msg").textContent = st.message;
      showToast(st.message);
      await refreshTomcatStatus();
    } finally {
      btn.disabled = false;
      btn.textContent = "Tomcat'ı Durdur";
    }
  });

  // Diff viewer
  async function loadDiff() {
    const res = await fetch("/api/diff");
    const data = await res.json();
    diffFiles = data.files || [];
    const tabs = $("#diff-file-tabs");
    tabs.innerHTML = diffFiles
      .map(
        (f, i) =>
          `<button class="pill ${i === 0 ? "active" : ""}" data-idx="${i}">${esc(f.name)}</button>`
      )
      .join("");

    tabs.querySelectorAll(".pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        tabs.querySelectorAll(".pill").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        showDiffFile(Number(btn.dataset.idx));
      });
    });

    if (diffFiles.length > 0) showDiffFile(0);
  }

  function showDiffFile(idx) {
    const f = diffFiles[idx];
    $("#code-before").textContent = f.before;
    $("#code-after").textContent = f.after;
  }

  $("#btn-harden-preview").addEventListener("click", async () => {
    const res = await fetch("/api/harden-preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "before" }),
    });
    const plan = await res.json();
    const out = $("#harden-output");
    if (!plan.actions.length) {
      out.innerHTML = `<div class="rule-card pass">Uygulanacak ek sıkılaştırma adımı bulunmadı.</div>`;
      return;
    }
    const header = `<div class="rule-card">
      <div class="rule-title">Yedekleme Planı (Dry-Run)</div>
      <div class="rule-detail">XML Yedek Dizini: <code>${esc(plan.backup_dir)}</code></div>
      <div class="rule-detail">Taşınacak Uygulamalar: <code>${esc(plan.disabled_webapps_dir)}</code></div>
    </div>`;
    out.innerHTML =
      header +
      plan.actions
        .map(
          (a) => `
        <div class="rule-card warn">
          <div class="rule-top">
            <div class="rule-title"><span class="rule-id">${esc(a.id)}</span>${esc(a.title)}</div>
            <span class="status-tag badge-info">${esc(a.file)}</span>
          </div>
          <div class="rule-detail">${esc(a.summary)}</div>
          <div class="rule-rem"><strong>Mevcut Bulgu:</strong> ${esc(a.current)}</div>
        </div>`
        )
        .join("");
    showToast(`Dry-Run planı üretildi: ${plan.action_count} sıkılaştırma adımı`);
  });

  // Logs & Sigma
  async function analyzeLogs(notify = false) {
    const log_text = $("#log-input").value;
    const res = await fetch("/api/logs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ log_text }),
    });
    const data = await res.json();
    $("#log-total").textContent = data.parsed_lines;
    $("#log-ips").textContent = data.unique_ips;
    const c401 = data.status_counts["401"] || 0;
    const c403 = data.status_counts["403"] || 0;
    $("#log-40x").textContent = `${c401} / ${c403}`;
    $("#log-alerts-count").textContent = data.alert_count;

    const alertsBox = $("#log-alerts");
    if (!data.alerts.length) {
      alertsBox.innerHTML = `<div class="rule-card pass">Loglarda şüpheli saldırı örüntüsü tespit edilmedi.</div>`;
    } else {
      alertsBox.innerHTML = data.alerts
        .map((a) => {
          const cls = a.severity === "KRİTİK" || a.severity === "YÜKSEK" ? "fail" : "warn";
          const bcls = cls === "fail" ? "badge-fail" : "badge-warn";
          return `
            <div class="rule-card ${cls}">
              <div class="rule-top">
                <div class="rule-title"><span class="rule-id">${esc(a.sigma_id)}</span>${esc(a.title)}</div>
                <span class="status-tag ${bcls}">${esc(a.severity)} (${a.count} olay)</span>
              </div>
              <div class="rule-detail">${esc(a.detail)}</div>
              <div class="rule-rem"><strong>Kaynak IP:</strong> <code>${esc(a.source_ip)}</code> &bull; <strong>Öneri:</strong> ${esc(a.mitigation)}</div>
            </div>`;
        })
        .join("");
    }
    renderSigmaRules(data.sigma_rules || []);
    if (notify) {
      showToast(`Log analizi tamamlandı: ${data.alert_count} Sigma uyarısı`);
    }
  }

  function renderSigmaRules(rules) {
    $("#sigma-rules-list").innerHTML = rules
      .map(
        (r) => `
        <details class="sigma-item">
          <summary><code>${esc(r.filename)}</code> — ${esc(r.title)} (${esc(r.level)})</summary>
          <pre>${esc(r.yaml)}</pre>
        </details>`
      )
      .join("");
  }

  $("#btn-analyze-logs").addEventListener("click", () => analyzeLogs(true));

  // Unit tests
  $("#btn-run-tests").addEventListener("click", async () => {
    const tbody = $("#tests-tbody");
    tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Birim testleri çalıştırılıyor...</td></tr>`;
    const res = await fetch("/api/tests", { method: "POST" });
    const data = await res.json();

    const banner = $("#tests-summary");
    banner.classList.remove("hidden");
    const ok = data.failed === 0 && data.errors === 0;
    banner.style.background = ok ? "var(--green-bg)" : "var(--red-bg)";
    banner.style.color = ok ? "var(--green)" : "var(--red)";
    banner.textContent = `${data.passed} / ${data.total} test geçti (${data.duration_ms} ms) — Hata: ${data.failed + data.errors}`;

    tbody.innerHTML = data.cases
      .map((c) => {
        const bcls = c.status === "GEÇTİ" ? "badge-pass" : "badge-fail";
        return `
          <tr>
            <td><span class="status-tag ${bcls}">${esc(c.status)}</span></td>
            <td><code>${esc(c.module)}</code></td>
            <td><code>${esc(c.name)}</code></td>
            <td>${esc(c.message)}</td>
          </tr>`;
      })
      .join("");
    showToast(`Birim testleri tamamlandı: ${data.passed}/${data.total} GEÇTİ`);
  });

  // Initial bootstrap
  async function init() {
    const res = await fetch("/api/info");
    const info = await res.json();
    const defDir = info.default_tomcat_dir || "C:\\xampp\\tomcat";
    $("#input-tomcat-dir").value = defDir;
    $("#live-tomcat-dir").value = defDir;
    $("#local-tomcat-hint").textContent = info.local_tomcat_exists
      ? `${defDir} (Algılandı)`
      : `${defDir} (Özel yol girilebilir)`;

    const ips = info.lan_ips || [];
    const primaryLan = ips[0] || "172.24.80.1";
    $("#input-lan-ip").value = primaryLan;
    $("#live-lan-ip").value = primaryLan;
    $("#lan-ip-list").innerHTML = ips.map((ip) => `<option value="${esc(ip)}"></option>`).join("");

    if (info.tomcat_status) {
      updateTomcatBadges(info.tomcat_status);
    }

    $("#log-input").value = info.sample_log || "";
    renderSigmaRules(info.sigma_rules || []);
    await Promise.all([runAudit(false), loadDiff(), analyzeLogs(false)]);
  }

  init();
})();

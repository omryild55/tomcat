(() => {
  let currentMode = "after";
  let diffFiles = [];

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Tab switching
  $$(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(".tab").forEach((b) => b.classList.remove("active"));
      $$(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`#tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // Profile selection
  $$(".profile-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(".profile-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      currentMode = btn.dataset.mode;
      $("#custom-options").classList.toggle("hidden", currentMode !== "custom");
      if (currentMode !== "custom") {
        runAudit();
      }
    });
  });

  $("#chk-http").addEventListener("change", (e) => {
    $("#http-fields").classList.toggle("hidden", !e.target.checked);
  });

  $("#btn-run-audit").addEventListener("click", runAudit);

  $("#btn-export-html").addEventListener("click", () => exportReport("html"));
  $("#btn-export-json").addEventListener("click", () => exportReport("json"));

  function exportReport(format) {
    const params = new URLSearchParams({ mode: currentMode, format });
    if (currentMode === "custom") {
      params.set("tomcat_dir", $("#input-tomcat-dir").value.trim());
    }
    window.location.href = `/api/export?${params.toString()}`;
  }

  async function runAudit() {
    $("#audit-meta").textContent = "Denetim çalışıyor...";
    const payload = { mode: currentMode };
    if (currentMode === "custom") {
      payload.tomcat_dir = $("#input-tomcat-dir").value.trim();
      payload.http_check = $("#chk-http").checked;
      payload.host = $("#input-host").value.trim() || "127.0.0.1";
      payload.port = Number($("#input-port").value) || 8080;
      payload.lan_ip = $("#input-lan-ip").value.trim() || null;
    }

    const res = await fetch("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    renderAudit(data);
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
    $("#audit-meta").textContent = `Tamamlandı (${data.passed}/${data.total} geçti)`;

    const container = $("#audit-results");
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
  });

  // Logs & Sigma
  async function analyzeLogs() {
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

  $("#btn-analyze-logs").addEventListener("click", analyzeLogs);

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
  });

  // Initial bootstrap
  async function init() {
    const res = await fetch("/api/info");
    const info = await res.json();
    $("#input-tomcat-dir").value = info.default_tomcat_dir || "C:\\xampp\\tomcat";
    $("#local-tomcat-hint").textContent = info.local_tomcat_exists
      ? `${info.default_tomcat_dir} (Algılandı)`
      : `${info.default_tomcat_dir} (Özel yol girilebilir)`;
    $("#log-input").value = info.sample_log || "";
    renderSigmaRules(info.sigma_rules || []);
    await Promise.all([runAudit(), loadDiff(), analyzeLogs()]);
  }

  init();
})();

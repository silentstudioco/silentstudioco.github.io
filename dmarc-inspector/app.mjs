import {
  auditDmarcFiles,
  exportCsv,
  exportXlsx,
  renderPrintableReportHtml,
  verifyProLicense,
  SAMPLE_DMARC_REPORTS,
  FREE_ARCHIVE_LIMIT
} from "./engines/index.mjs";

const STORAGE_KEY = "silent_dmarc_pro_key_v1";

const state = {
  isPro: false,
  licensePayload: null,
  activeTab: "domains",
  searchQuery: "",
  classFilter: "ALL",
  auditResult: null,
  totalUncompressedBytes: 0
};

const els = {
  tierBadge: document.getElementById("tier-badge"),
  btnOpenLicense: document.getElementById("btn-open-license"),
  btnLoadSample: document.getElementById("btn-load-sample"),
  dropzone: document.getElementById("dropzone"),
  fileInput: document.getElementById("file-input"),
  btnBrowse: document.getElementById("btn-browse"),
  btnClear: document.getElementById("btn-clear"),
  statusBar: document.getElementById("status-bar"),
  errorPanel: document.getElementById("error-panel"),
  resultsSection: document.getElementById("results-section"),
  kpiGrid: document.getElementById("kpi-grid"),
  exportMeta: document.getElementById("export-meta"),
  btnExportCsv: document.getElementById("btn-export-csv"),
  btnExportXlsx: document.getElementById("btn-export-xlsx"),
  btnExportPdf: document.getElementById("btn-export-pdf"),
  tabs: Array.from(document.querySelectorAll(".tab")),
  searchFilter: document.getElementById("search-filter"),
  classFilter: document.getElementById("class-filter"),
  tableHead: document.getElementById("table-head"),
  tableBody: document.getElementById("table-body"),
  licenseDialog: document.getElementById("license-dialog"),
  btnCloseLicense: document.getElementById("btn-close-license"),
  licenseInput: document.getElementById("license-input"),
  licenseFeedback: document.getElementById("license-feedback"),
  btnVerifyLicense: document.getElementById("btn-verify-license"),
  btnClearLicense: document.getElementById("btn-clear-license")
};

async function readStoredLicense() {
  try {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      const res = await new Promise((resolve) => chrome.storage.local.get([STORAGE_KEY], resolve));
      if (res && res[STORAGE_KEY]) return res[STORAGE_KEY];
    }
  } catch (_err) {
    // fallback to localStorage
  }
  try {
    return localStorage.getItem(STORAGE_KEY) || "";
  } catch (_err) {
    return "";
  }
}

async function saveStoredLicense(key) {
  try {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      await new Promise((resolve) => chrome.storage.local.set({ [STORAGE_KEY]: key }, resolve));
    }
  } catch (_err) {
    // ignore
  }
  try {
    if (key) localStorage.setItem(STORAGE_KEY, key);
    else localStorage.removeItem(STORAGE_KEY);
  } catch (_err) {
    // ignore
  }
}

function updateTierUi() {
  if (state.isPro) {
    els.tierBadge.textContent = "PRO ACTIVE";
    els.tierBadge.className = "badge badge-pro";
    els.btnExportXlsx.textContent = "Export 5-Sheet .XLSX";
    els.btnExportPdf.textContent = "Print A4 PDF Audit";
  } else {
    els.tierBadge.textContent = `FREE MODE (up to ${FREE_ARCHIVE_LIMIT} files)`;
    els.tierBadge.className = "badge badge-free";
    els.btnExportXlsx.textContent = "Export 5-Sheet .XLSX (PRO)";
    els.btnExportPdf.textContent = "Print A4 PDF Audit (PRO)";
  }
}

function showStatus(msg) {
  if (!msg) {
    els.statusBar.classList.add("hidden");
    els.statusBar.textContent = "";
    return;
  }
  els.statusBar.textContent = msg;
  els.statusBar.classList.remove("hidden");
}

function showErrors(errors) {
  if (!errors || errors.length === 0) {
    els.errorPanel.classList.add("hidden");
    els.errorPanel.textContent = "";
    return;
  }
  els.errorPanel.textContent = "";
  const heading = document.createElement("strong");
  heading.textContent = `${errors.length} file issue(s) detected:`;
  const ul = document.createElement("ul");
  for (const err of errors) {
    const li = document.createElement("li");
    li.textContent = `${err.fileName || "input"}: ${err.message || err.code}`;
    ul.appendChild(li);
  }
  els.errorPanel.appendChild(heading);
  els.errorPanel.appendChild(ul);
  els.errorPanel.classList.remove("hidden");
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function renderKpis(summary) {
  els.kpiGrid.textContent = "";
  const riskTone = summary.riskLevel === "HIGH" ? "tone-danger" : (summary.riskLevel === "MEDIUM" ? "tone-warn" : "tone-ok");
  const passTone = summary.passRatePct >= 98 ? "tone-ok" : (summary.passRatePct >= 85 ? "tone-warn" : "tone-danger");

  const cards = [
    { label: "Risk Posture", value: summary.riskLevel, sub: `${summary.domainsCount} domain(s) audited`, tone: riskTone },
    { label: "DMARC Pass Rate", value: `${summary.passRatePct}%`, sub: `${summary.passMessages} / ${summary.totalMessages} messages`, tone: passTone },
    { label: "Likely Spoofing", value: String(summary.likelySpoofingMessages), sub: "Unauthenticated senders", tone: summary.likelySpoofingMessages > 0 ? "tone-danger" : "tone-ok" },
    { label: "Misconfigured", value: String(summary.misconfiguredMessages), sub: "Unaligned DKIM/SPF", tone: summary.misconfiguredMessages > 0 ? "tone-warn" : "tone-ok" },
    { label: "Forwarded Override", value: String(summary.forwardedMessages), sub: "Policy override reason", tone: "" },
    { label: "Unique Reports", value: String(summary.uniqueReports), sub: `${summary.duplicateReportsSkipped} duplicate(s) skipped`, tone: "" }
  ];

  for (const c of cards) {
    const card = document.createElement("div");
    card.className = "kpi-card";
    const l = document.createElement("div");
    l.className = "kpi-label";
    l.textContent = c.label;
    const v = document.createElement("div");
    v.className = `kpi-value ${c.tone}`;
    v.textContent = c.value;
    const s = document.createElement("div");
    s.className = "kpi-sub";
    s.textContent = c.sub;
    card.append(l, v, s);
    els.kpiGrid.appendChild(card);
  }
}

function makeCell(text, pillClass = "") {
  const td = document.createElement("td");
  if (pillClass) {
    const span = document.createElement("span");
    span.className = `pill pill-${pillClass}`;
    span.textContent = text;
    td.appendChild(span);
  } else {
    td.textContent = text;
  }
  return td;
}

function renderTable() {
  if (!state.auditResult) return;
  const q = state.searchQuery.trim().toLowerCase();
  const cf = state.classFilter;

  els.tableHead.textContent = "";
  els.tableBody.textContent = "";

  let headers = [];
  let rows = [];

  if (state.activeTab === "domains") {
    headers = ["Domain", "Policy", "Messages", "Pass Rate", "Spoofing", "Misconfigured", "Unique IPs", "Recommendation"];
    rows = state.auditResult.domains
      .filter((d) => !q || d.domain.toLowerCase().includes(q) || d.recommendation.toLowerCase().includes(q))
      .map((d) => [
        makeCell(d.domain),
        makeCell(`p=${d.policy}; sp=${d.subdomainPolicy}`),
        makeCell(String(d.totalMessages)),
        makeCell(`${d.passRatePct}%`),
        makeCell(String(d.spoofingMessages)),
        makeCell(String(d.misconfiguredMessages)),
        makeCell(String(d.uniqueSourceIps)),
        makeCell(d.recommendation)
      ]);
  } else if (state.activeTab === "failures") {
    headers = ["Domain", "Source IP", "Messages", "Classification", "Disposition", "Detail", "Recommended Action"];
    rows = state.auditResult.failures
      .filter((f) => (cf === "ALL" || f.classification === cf))
      .filter((f) => !q || `${f.domain} ${f.sourceIp} ${f.classification} ${f.orgName} ${f.detail}`.toLowerCase().includes(q))
      .map((f) => [
        makeCell(f.domain),
        makeCell(f.sourceIp),
        makeCell(String(f.count)),
        makeCell(f.classification, f.classification),
        makeCell(f.disposition),
        makeCell(f.detail),
        makeCell(f.recommendedAction)
      ]);
  } else if (state.activeTab === "ips") {
    headers = ["Source IP", "Domain", "Messages", "Pass Rate", "DKIM Align", "SPF Align", "Classification", "Recommended Action"];
    rows = state.auditResult.sourceIps
      .filter((ip) => (cf === "ALL" || ip.classification === cf))
      .filter((ip) => !q || `${ip.sourceIp} ${ip.domain} ${ip.classification} ${ip.dkimDomains} ${ip.spfDomains}`.toLowerCase().includes(q))
      .map((ip) => [
        makeCell(ip.sourceIp),
        makeCell(ip.domain),
        makeCell(String(ip.totalMessages)),
        makeCell(`${ip.passRatePct}%`),
        makeCell(`${ip.dkimAlignedPct}%`),
        makeCell(`${ip.spfAlignedPct}%`),
        makeCell(ip.classification, ip.classification),
        makeCell(ip.recommendedAction)
      ]);
  } else {
    headers = ["Reporter", "Domain", "Source IP", "Messages", "Classification", "Disposition", "DKIM / SPF", "Header From"];
    rows = state.auditResult.rawRecords
      .filter((r) => (cf === "ALL" || r.classification === cf))
      .filter((r) => !q || `${r.orgName} ${r.domain} ${r.sourceIp} ${r.classification} ${r.headerFrom}`.toLowerCase().includes(q))
      .map((r) => [
        makeCell(r.orgName),
        makeCell(r.domain),
        makeCell(r.sourceIp),
        makeCell(String(r.count)),
        makeCell(r.classification, r.classification),
        makeCell(r.disposition),
        makeCell(`${r.evalDkim} / ${r.evalSpf}`),
        makeCell(r.headerFrom)
      ]);
  }

  const headTr = document.createElement("tr");
  for (const h of headers) {
    const th = document.createElement("th");
    th.textContent = h;
    headTr.appendChild(th);
  }
  els.tableHead.appendChild(headTr);

  if (rows.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = headers.length;
    td.textContent = "No matching records for the current filter.";
    tr.appendChild(td);
    els.tableBody.appendChild(tr);
    return;
  }

  for (const cells of rows) {
    const tr = document.createElement("tr");
    for (const cell of cells) tr.appendChild(cell);
    els.tableBody.appendChild(tr);
  }
}

async function runAudit(inputs) {
  showErrors([]);
  showStatus(`Auditing ${inputs.length} archive(s) locally in browser memory...`);
  try {
    const result = await auditDmarcFiles(inputs, { isPro: state.isPro });
    state.auditResult = result.audit;
    state.totalUncompressedBytes = result.totalUncompressedBytes;
    els.btnClear.disabled = false;
    showErrors(result.errors);

    if (result.audit.summary.uniqueReports === 0) {
      els.resultsSection.classList.add("hidden");
      showStatus("No valid RFC 7489 DMARC reports were parsed.");
      return;
    }

    renderKpis(result.audit.summary);
    els.exportMeta.textContent = `Processed ${result.audit.summary.uniqueReports} unique report(s) (${formatBytes(result.totalUncompressedBytes)} decompressed locally).`;
    els.resultsSection.classList.remove("hidden");
    renderTable();
    showStatus("Local audit complete -> ready to inspect or export.");
  } catch (err) {
    showStatus("");
    showErrors([{ fileName: "Session", code: err.code || "ERROR", message: err.message || String(err) }]);
    if (err.code === "FREE_LIMIT_EXCEEDED") {
      els.licenseDialog.showModal();
    }
  }
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function init() {
  const savedKey = await readStoredLicense();
  if (savedKey) {
    const res = await verifyProLicense(savedKey);
    if (res.valid) {
      state.isPro = true;
      state.licensePayload = res.payload;
      els.licenseInput.value = savedKey;
    }
  }
  updateTierUi();

  els.btnBrowse.addEventListener("click", (e) => {
    e.stopPropagation();
    els.fileInput.click();
  });

  els.dropzone.addEventListener("click", () => els.fileInput.click());
  els.dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      els.fileInput.click();
    }
  });

  els.dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    els.dropzone.classList.add("dragover");
  });
  els.dropzone.addEventListener("dragleave", () => els.dropzone.classList.remove("dragover"));
  els.dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    els.dropzone.classList.remove("dragover");
    const files = Array.from(e.dataTransfer?.files || []);
    if (files.length > 0) runAudit(files);
  });

  els.fileInput.addEventListener("change", () => {
    const files = Array.from(els.fileInput.files || []);
    if (files.length > 0) runAudit(files);
    els.fileInput.value = "";
  });

  els.btnLoadSample.addEventListener("click", () => {
    runAudit(SAMPLE_DMARC_REPORTS);
  });

  els.btnClear.addEventListener("click", () => {
    state.auditResult = null;
    state.totalUncompressedBytes = 0;
    els.resultsSection.classList.add("hidden");
    els.btnClear.disabled = true;
    showStatus("");
    showErrors([]);
  });

  for (const tab of els.tabs) {
    tab.addEventListener("click", () => {
      state.activeTab = tab.dataset.tab;
      for (const t of els.tabs) {
        const isActive = t === tab;
        t.classList.toggle("active", isActive);
        t.setAttribute("aria-selected", String(isActive));
      }
      renderTable();
    });
  }

  els.searchFilter.addEventListener("input", () => {
    state.searchQuery = els.searchFilter.value;
    renderTable();
  });

  els.classFilter.addEventListener("change", () => {
    state.classFilter = els.classFilter.value;
    renderTable();
  });

  els.btnExportCsv.addEventListener("click", () => {
    if (!state.auditResult) return;
    const csv = exportCsv(state.auditResult);
    downloadBlob(new Blob([csv], { type: "text/csv;charset=utf-8" }), "dmarc-audit-report.csv");
  });

  els.btnExportXlsx.addEventListener("click", async () => {
    if (!state.auditResult) return;
    if (!state.isPro) {
      els.licenseDialog.showModal();
      return;
    }
    const bytes = await exportXlsx(state.auditResult);
    downloadBlob(
      new Blob([bytes], { type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" }),
      "dmarc-audit-5-sheets.xlsx"
    );
  });

  els.btnExportPdf.addEventListener("click", () => {
    if (!state.auditResult) return;
    if (!state.isPro) {
      els.licenseDialog.showModal();
      return;
    }
    const html = renderPrintableReportHtml(state.auditResult);
    const win = window.open("", "_blank");
    if (!win) {
      showErrors([{ fileName: "PDF Export", message: "Please allow pop-ups to open the A4 print preview." }]);
      return;
    }
    win.opener = null;
    win.document.open();
    win.document.write(html);
    win.document.close();
    win.focus();
    setTimeout(() => win.print(), 250);
  });

  els.btnOpenLicense.addEventListener("click", () => {
    els.licenseFeedback.textContent = "";
    els.licenseDialog.showModal();
  });

  els.btnCloseLicense.addEventListener("click", () => els.licenseDialog.close());

  els.btnVerifyLicense.addEventListener("click", async () => {
    const key = els.licenseInput.value.trim();
    const res = await verifyProLicense(key);
    els.licenseFeedback.textContent = res.message;
    els.licenseFeedback.className = `license-feedback ${res.valid ? "tone-ok" : "tone-danger"}`;
    if (res.valid) {
      state.isPro = true;
      state.licensePayload = res.payload;
      await saveStoredLicense(key);
      updateTierUi();
    }
  });

  els.btnClearLicense.addEventListener("click", async () => {
    state.isPro = false;
    state.licensePayload = null;
    els.licenseInput.value = "";
    await saveStoredLicense("");
    updateTierUi();
    els.licenseFeedback.textContent = "Saved license key removed. Returned to Free mode.";
    els.licenseFeedback.className = "license-feedback";
  });

  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }
}

init();

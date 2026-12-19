import { createZipBytes } from "./zip-writer.mjs";

export const MAX_XLSX_CELL_CHARS = 32767;
const FORMULA_TRIGGER_RE = /^[=+\-@\t\r\n]/;

export function sanitizeCellText(value) {
  if (value === null || value === undefined) return "";
  let str = String(value);
  // Remove invalid XML 1.0 control characters except tab/LF/CR
  str = str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "");
  if (FORMULA_TRIGGER_RE.test(str)) {
    str = "'" + str;
  }
  if (str.length > MAX_XLSX_CELL_CHARS) {
    str = str.slice(0, MAX_XLSX_CELL_CHARS - 3) + "...";
  }
  return str;
}

export function formatCanonicalNumber(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return "0";
  return String(num).replace(",", ".");
}

function escapeCsvField(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return formatCanonicalNumber(value);
  }
  const safe = sanitizeCellText(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, "\"\"")}"`;
  }
  return safe;
}

export function formatUtcDate(epochSeconds) {
  if (!epochSeconds || !Number.isFinite(epochSeconds)) return "";
  return new Date(epochSeconds * 1000).toISOString().replace(".000Z", "Z");
}

export function exportCsv(auditResult) {
  const headers = [
    "Reporter Org",
    "Report ID",
    "Window Start (UTC)",
    "Window End (UTC)",
    "Domain",
    "Policy",
    "Source IP",
    "Messages",
    "DMARC Pass",
    "Classification",
    "Disposition",
    "DKIM Aligned",
    "SPF Aligned",
    "Header From",
    "Envelope From",
    "DKIM Auth Results",
    "SPF Auth Results",
    "Override Reasons",
    "Detail",
    "Recommended Action"
  ];

  const lines = [headers.map(escapeCsvField).join(",")];
  for (const r of auditResult.rawRecords) {
    lines.push([
      r.orgName,
      r.reportId,
      formatUtcDate(r.dateRangeBegin),
      formatUtcDate(r.dateRangeEnd),
      r.domain,
      r.policy,
      r.sourceIp,
      r.count,
      r.dmarcPass ? "PASS" : "FAIL",
      r.classification,
      r.disposition,
      r.evalDkim,
      r.evalSpf,
      r.headerFrom,
      r.envelopeFrom,
      r.dkimAuthDomains,
      r.spfAuthDomains,
      r.overrideReasons,
      r.detail,
      r.recommendedAction
    ].map(escapeCsvField).join(","));
  }
  return lines.join("\r\n") + "\r\n";
}

function escapeXml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function columnLetter(colIndex) {
  let n = colIndex + 1;
  let out = "";
  while (n > 0) {
    const rem = (n - 1) % 26;
    out = String.fromCharCode(65 + rem) + out;
    n = Math.floor((n - 1) / 26);
  }
  return out;
}

function buildWorksheetXml(rows, colWidths = []) {
  const colsXml = colWidths.length > 0
    ? `<cols>${colWidths.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join("")}</cols>`
    : "";

  const rowParts = [];
  for (let rIdx = 0; rIdx < rows.length; rIdx++) {
    const row = rows[rIdx];
    const isHeader = rIdx === 0;
    const cellParts = [];
    for (let cIdx = 0; cIdx < row.length; cIdx++) {
      const ref = `${columnLetter(cIdx)}${rIdx + 1}`;
      const val = row[cIdx];
      if (typeof val === "number" && Number.isFinite(val)) {
        const numText = formatCanonicalNumber(val);
        const styleAttr = isHeader ? ` s="1"` : "";
        cellParts.push(`<c r="${ref}"${styleAttr}><v>${numText}</v></c>`);
      } else {
        const safe = sanitizeCellText(val);
        const styleAttr = isHeader ? ` s="1"` : "";
        cellParts.push(`<c r="${ref}" t="inlineStr"${styleAttr}><is><t xml:space="preserve">${escapeXml(safe)}</t></is></c>`);
      }
    }
    rowParts.push(`<row r="${rIdx + 1}">${cellParts.join("")}</row>`);
  }

  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
${colsXml}
<sheetData>
${rowParts.join("\n")}
</sheetData>
</worksheet>`;
}

export async function exportXlsx(auditResult) {
  const s = auditResult.summary;
  const summaryRows = [
    ["Metric", "Value", "Notes"],
    ["Risk Level", s.riskLevel, "Overall DMARC posture across ingested reports"],
    ["Unique Reports Processed", s.uniqueReports, `Duplicates skipped: ${s.duplicateReportsSkipped}`],
    ["Total Messages", s.totalMessages, "Sum of deduplicated RFC 7489 record counts"],
    ["DMARC Pass Messages", s.passMessages, "DKIM or SPF aligned pass"],
    ["DMARC Fail Messages", s.failMessages, "Unaligned or unauthenticated messages"],
    ["DMARC Pass Rate (%)", s.passRatePct, "Percentage of messages passing DMARC"],
    ["Likely Spoofing Messages", s.likelySpoofingMessages, "Unauthenticated senders with no valid DKIM/SPF"],
    ["Misconfigured Sender Messages", s.misconfiguredMessages, "Unaligned DKIM/SPF or DNS softfail/error"],
    ["Forwarded Override Messages", s.forwardedMessages, "Policy override due to forwarding or mailing list"],
    ["Quarantined Messages", s.quarantinedMessages, "Disposition = quarantine"],
    ["Rejected Messages", s.rejectedMessages, "Disposition = reject"],
    ["Domains Audited", s.domainsCount, "Unique policy_published domains"],
    ["Unique Source IPs", s.uniqueSourceIpsCount, "Distinct (domain, source_ip) pairs"],
    ["Window Start (UTC)", formatUtcDate(s.dateRangeStart), "Earliest report begin timestamp"],
    ["Window End (UTC)", formatUtcDate(s.dateRangeEnd), "Latest report end timestamp"]
  ];

  const domainRows = [
    [
      "Domain", "Policy (p)", "Subdomain (sp)", "Pct", "ADKIM", "ASPF",
      "Total Messages", "Pass Messages", "Fail Messages", "Pass Rate (%)",
      "DKIM Pass", "SPF Pass", "Spoofing", "Misconfigured", "Forwarded",
      "Quarantined", "Rejected", "Unique IPs", "Reports", "Recommendation"
    ],
    ...auditResult.domains.map((d) => [
      d.domain, d.policy, d.subdomainPolicy, d.pct, d.adkim, d.aspf,
      d.totalMessages, d.passMessages, d.failMessages, d.passRatePct,
      d.dkimPassMessages, d.spfPassMessages, d.spoofingMessages, d.misconfiguredMessages, d.forwardedMessages,
      d.quarantinedMessages, d.rejectedMessages, d.uniqueSourceIps, d.reportsCount, d.recommendation
    ])
  ];

  const ipRows = [
    [
      "Source IP", "Domain", "Total Messages", "Pass Messages", "Fail Messages",
      "Pass Rate (%)", "DKIM Aligned (%)", "SPF Aligned (%)", "Classification",
      "Dispositions", "DKIM Domains", "SPF Domains", "Recommended Action"
    ],
    ...auditResult.sourceIps.map((ip) => [
      ip.sourceIp, ip.domain, ip.totalMessages, ip.passMessages, ip.failMessages,
      ip.passRatePct, ip.dkimAlignedPct, ip.spfAlignedPct, ip.classification,
      ip.dispositions, ip.dkimDomains, ip.spfDomains, ip.recommendedAction
    ])
  ];

  const failureRows = [
    [
      "Domain", "Source IP", "Messages", "Classification", "Severity",
      "Disposition", "Eval DKIM", "Eval SPF", "Header From", "Envelope From",
      "DKIM Auth", "SPF Auth", "Override Reasons", "Detail", "Recommended Action", "Reporter Org", "Report ID"
    ],
    ...auditResult.failures.map((f) => [
      f.domain, f.sourceIp, f.count, f.classification, f.severity,
      f.disposition, f.evalDkim, f.evalSpf, f.headerFrom, f.envelopeFrom,
      f.dkimAuthDomains, f.spfAuthDomains, f.overrideReasons, f.detail, f.recommendedAction, f.orgName, f.reportId
    ])
  ];

  const rawRows = [
    [
      "Reporter Org", "Report ID", "Window Start (UTC)", "Window End (UTC)",
      "Domain", "Policy", "Source IP", "Messages", "DMARC Pass", "Classification",
      "Disposition", "Eval DKIM", "Eval SPF", "Header From", "Envelope From",
      "DKIM Auth", "SPF Auth", "Override Reasons", "Detail", "Source File"
    ],
    ...auditResult.rawRecords.map((r) => [
      r.orgName, r.reportId, formatUtcDate(r.dateRangeBegin), formatUtcDate(r.dateRangeEnd),
      r.domain, r.policy, r.sourceIp, r.count, r.dmarcPass ? "PASS" : "FAIL", r.classification,
      r.disposition, r.evalDkim, r.evalSpf, r.headerFrom, r.envelopeFrom,
      r.dkimAuthDomains, r.spfAuthDomains, r.overrideReasons, r.detail, r.sourceFile
    ])
  ];

  const sheets = [
    { name: "Executive Summary", rows: summaryRows, widths: [30, 22, 52] },
    { name: "Domains", rows: domainRows, widths: [26, 12, 14, 8, 8, 8, 15, 15, 14, 14, 12, 12, 12, 14, 12, 12, 12, 12, 10, 52] },
    { name: "Source IPs", rows: ipRows, widths: [20, 24, 14, 14, 14, 14, 16, 16, 22, 16, 26, 26, 48] },
    { name: "Failures Only", rows: failureRows, widths: [24, 20, 12, 22, 10, 14, 10, 10, 24, 24, 28, 28, 18, 36, 48, 22, 24] },
    { name: "Raw Records", rows: rawRows, widths: [22, 24, 22, 22, 24, 10, 20, 12, 12, 22, 14, 10, 10, 24, 24, 28, 28, 18, 34, 28] }
  ];

  const contentTypesXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  ${sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join("\n  ")}
</Types>`;

  const rootRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`;

  const workbookXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    ${sheets.map((sh, i) => `<sheet name="${escapeXml(sh.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join("\n    ")}
  </sheets>
</workbook>`;

  const workbookRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  ${sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join("\n  ")}
  <Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`;

  const stylesXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="2">
    <font><sz val="11"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
  </fonts>
  <fills count="3">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF1E3A5F"/></patternFill></fill>
  </fills>
  <borders count="1">
    <border><left/><right/><top/><bottom/><diagonal/></border>
  </borders>
  <cellStyleXfs count="1">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>
  </cellStyleXfs>
  <cellXfs count="2">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
  </cellXfs>
</styleSheet>`;

  const entries = [
    { name: "[Content_Types].xml", content: contentTypesXml },
    { name: "_rels/.rels", content: rootRelsXml },
    { name: "xl/workbook.xml", content: workbookXml },
    { name: "xl/_rels/workbook.xml.rels", content: workbookRelsXml },
    { name: "xl/styles.xml", content: stylesXml },
    ...sheets.map((sh, i) => ({
      name: `xl/worksheets/sheet${i + 1}.xml`,
      content: buildWorksheetXml(sh.rows, sh.widths)
    }))
  ];

  return createZipBytes(entries, { compress: true });
}

export function renderPrintableReportHtml(auditResult, options = {}) {
  const s = auditResult.summary;
  const generatedAt = options.generatedAt || new Date().toISOString().replace(".000Z", "Z");
  const topFailures = auditResult.failures.slice(0, 25);

  const domainRowsHtml = auditResult.domains.map((d) => `
    <tr>
      <td>${escapeXml(d.domain)}</td>
      <td>p=${escapeXml(d.policy)}</td>
      <td>${d.totalMessages}</td>
      <td>${formatCanonicalNumber(d.passRatePct)}%</td>
      <td>${d.spoofingMessages}</td>
      <td>${d.misconfiguredMessages}</td>
      <td>${escapeXml(d.recommendation)}</td>
    </tr>`).join("");

  const failureRowsHtml = topFailures.length > 0
    ? topFailures.map((f) => `
      <tr>
        <td>${escapeXml(f.domain)}</td>
        <td>${escapeXml(f.sourceIp)}</td>
        <td>${f.count}</td>
        <td>${escapeXml(f.classification)}</td>
        <td>${escapeXml(f.disposition)}</td>
        <td>${escapeXml(f.recommendedAction)}</td>
      </tr>`).join("")
    : `<tr><td colspan="6">No DMARC failures recorded in this audit window.</td></tr>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>DMARC Security Audit Summary - Silent Software</title>
  <style>
    @page { size: A4; margin: 14mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; font-size: 11px; line-height: 1.45; }
    header { border-bottom: 2px solid #1e3a5f; padding-bottom: 8px; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: baseline; }
    h1 { font-size: 18px; margin: 0; color: #1e3a5f; }
    h2 { font-size: 13px; margin: 16px 0 6px; color: #1e3a5f; border-bottom: 1px solid #cbd5e1; padding-bottom: 3px; }
    .meta { color: #475569; font-size: 10px; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 12px; }
    .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px; background: #f8fafc; }
    .card .label { font-size: 9px; text-transform: uppercase; color: #475569; }
    .card .value { font-size: 16px; font-weight: 700; margin-top: 2px; }
    .risk-HIGH { color: #b91c1c; }
    .risk-MEDIUM { color: #b45309; }
    .risk-LOW { color: #15803d; }
    table { width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 10px; }
    th, td { border: 1px solid #cbd5e1; padding: 5px 6px; text-align: left; vertical-align: top; word-break: break-word; }
    th { background: #1e3a5f; color: #ffffff; }
    footer { margin-top: 16px; font-size: 9px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 6px; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>DMARC Aggregate Security Audit Summary</h1>
      <div class="meta">Prepared locally by Silent Software DMARC Inspector (100% offline in-browser audit)</div>
    </div>
    <div class="meta">Generated: ${escapeXml(generatedAt)}</div>
  </header>

  <div class="grid">
    <div class="card"><div class="label">Risk Posture</div><div class="value risk-${escapeXml(s.riskLevel)}">${escapeXml(s.riskLevel)}</div></div>
    <div class="card"><div class="label">DMARC Pass Rate</div><div class="value">${formatCanonicalNumber(s.passRatePct)}%</div></div>
    <div class="card"><div class="label">Total Messages</div><div class="value">${s.totalMessages}</div></div>
    <div class="card"><div class="label">Likely Spoofing</div><div class="value">${s.likelySpoofingMessages}</div></div>
  </div>

  <div class="meta">Reports: ${s.uniqueReports} unique (${s.duplicateReportsSkipped} duplicate skipped) | Domains: ${s.domainsCount} | Source IPs: ${s.uniqueSourceIpsCount} | Window: ${escapeXml(formatUtcDate(s.dateRangeStart))} -> ${escapeXml(formatUtcDate(s.dateRangeEnd))}</div>

  <h2>Domain Posture & Policy Recommendations</h2>
  <table>
    <thead>
      <tr><th>Domain</th><th>Policy</th><th>Messages</th><th>Pass Rate</th><th>Spoofing</th><th>Misconfigured</th><th>Recommendation</th></tr>
    </thead>
    <tbody>${domainRowsHtml}</tbody>
  </table>

  <h2>Top Unaligned & Spoofing Findings (Up to 25)</h2>
  <table>
    <thead>
      <tr><th>Domain</th><th>Source IP</th><th>Messages</th><th>Classification</th><th>Disposition</th><th>Recommended Action</th></tr>
    </thead>
    <tbody>${failureRowsHtml}</tbody>
  </table>

  <footer>Silent Software - Offline RFC 7489 DMARC Security Auditor. Zero server uploads.</footer>
</body>
</html>`;
}

const FORWARDING_REASON_TYPES = new Set([
  "forwarded",
  "mailing_list",
  "local_policy",
  "trusted_forwarder",
  "sampled_out"
]);
const INVESTIGATE_UNAUTHENTICATED = "Confirm whether this source is authorized before changing DMARC policy.";

function round2(num) {
  if (!Number.isFinite(num)) return 0;
  return Math.round(num * 100) / 100;
}

export function makeDedupeKey(report) {
  const org = String(report.metadata?.orgName || "").trim().toLowerCase();
  const domain = String(report.policyPublished?.domain || "").trim().toLowerCase();
  const reportId = String(report.metadata?.reportId || "").trim().toLowerCase();
  return `${org}|${domain}|${reportId}`;
}

export function classifyRecord(record) {
  const evalDkimPass = record.policyEvaluated.dkim === "pass";
  const evalSpfPass = record.policyEvaluated.spf === "pass";
  const dmarcPass = evalDkimPass || evalSpfPass;

  if (dmarcPass) {
    let alignmentDetail = "Both DKIM and SPF aligned";
    if (evalDkimPass && !evalSpfPass) alignmentDetail = "DKIM aligned only";
    if (!evalDkimPass && evalSpfPass) alignmentDetail = "SPF aligned only";
    return {
      dmarcPass: true,
      classification: "PASS_ALIGNED",
      severity: "OK",
      detail: alignmentDetail,
      recommendedAction: "No action needed; monitor alignment stability."
    };
  }

  const reasons = record.policyEvaluated.reasons || [];
  const hasForwardingReason = reasons.some((r) => FORWARDING_REASON_TYPES.has(r.type));
  const rawDkimPass = (record.authResults.dkim || []).some((d) => d.result === "pass");
  const rawSpfPass = (record.authResults.spf || []).some((s) => s.result === "pass");
  const rawSoftOrTemp = (record.authResults.spf || []).some((s) => s.result === "softfail" || s.result === "temperror" || s.result === "permerror")
    || (record.authResults.dkim || []).some((d) => d.result === "temperror" || d.result === "permerror");

  if (hasForwardingReason) {
    const reasonList = reasons.map((r) => r.type).filter(Boolean).join(", ");
    return {
      dmarcPass: false,
      classification: "FORWARDED_OVERRIDE",
      severity: "LOW",
      detail: `Override reason: ${reasonList || "forwarded"}`,
      recommendedAction: "Ensure outbound messages carry valid aligned DKIM signatures so forwarded mail survives SPF breaks."
    };
  }

  if (rawDkimPass || rawSpfPass) {
    const passedMechanisms = [];
    if (rawDkimPass) passedMechanisms.push("DKIM passed unaligned");
    if (rawSpfPass) passedMechanisms.push("SPF passed unaligned");
    return {
      dmarcPass: false,
      classification: "MISCONFIGURED_SENDER",
      severity: "MEDIUM",
      detail: passedMechanisms.join("; "),
      recommendedAction: "Align DKIM signing domain (d=) and Return-Path (MailFrom) with the Header From domain."
    };
  }

  if (rawSoftOrTemp && record.policyEvaluated.disposition === "none") {
    return {
      dmarcPass: false,
      classification: "MISCONFIGURED_SENDER",
      severity: "MEDIUM",
      detail: "SPF/DKIM softfail or DNS error without aligned auth",
      recommendedAction: "Verify authorized sender IPs in SPF record and check DNS lookup limits (<= 10 lookups)."
    };
  }

  return {
    dmarcPass: false,
    classification: "LIKELY_SPOOFING",
    severity: "HIGH",
    detail: `Unauthenticated sender (disposition=${record.policyEvaluated.disposition})`,
    recommendedAction: INVESTIGATE_UNAUTHENTICATED
  };
}

function domainPolicyRecommendation(domainEntry) {
  if (domainEntry.misconfiguredMessages > 0) {
    return "Fix unaligned DKIM/SPF senders before tightening DMARC enforcement.";
  }
  if (domainEntry.failMessages > 0) {
    return "Review failed mail and confirm authorized senders before tightening DMARC enforcement.";
  }
  if (domainEntry.policy === "reject") {
    return "Published policy is p=reject. Continue monitoring for new third-party senders.";
  }
  return "Monitor source IP alignment and confirm all legitimate mail streams.";
}

export function aggregateDmarcReports(parsedReports) {
  const seenKeys = new Set();
  const uniqueReports = [];
  const duplicateKeys = [];

  for (const report of parsedReports) {
    const key = makeDedupeKey(report);
    if (seenKeys.has(key)) {
      duplicateKeys.push({ key, sourceName: report.sourceName || "unknown" });
      continue;
    }
    seenKeys.add(key);
    uniqueReports.push({ ...report, dedupeKey: key });
  }

  const domainMap = new Map();
  const ipMap = new Map();
  const rawRecords = [];
  const failures = [];
  const reportSummaries = [];

  let totalMessages = 0;
  let passMessages = 0;
  let failMessages = 0;
  let quarantinedMessages = 0;
  let rejectedMessages = 0;
  let noneDispositionMessages = 0;
  let likelySpoofingMessages = 0;
  let misconfiguredMessages = 0;
  let forwardedMessages = 0;
  let dateRangeStart = null;
  let dateRangeEnd = null;

  for (const report of uniqueReports) {
    const domain = report.policyPublished.domain;
    const begin = report.metadata.dateRangeBegin;
    const end = report.metadata.dateRangeEnd;
    if (begin > 0 && (dateRangeStart === null || begin < dateRangeStart)) dateRangeStart = begin;
    if (end > 0 && (dateRangeEnd === null || end > dateRangeEnd)) dateRangeEnd = end;

    if (!domainMap.has(domain)) {
      domainMap.set(domain, {
        domain,
        policy: report.policyPublished.p,
        subdomainPolicy: report.policyPublished.sp,
        pct: report.policyPublished.pct,
        adkim: report.policyPublished.adkim,
        aspf: report.policyPublished.aspf,
        totalMessages: 0,
        passMessages: 0,
        failMessages: 0,
        dkimPassMessages: 0,
        spfPassMessages: 0,
        quarantinedMessages: 0,
        rejectedMessages: 0,
        spoofingMessages: 0,
        misconfiguredMessages: 0,
        forwardedMessages: 0,
        sourceIpSet: new Set(),
        reportsCount: 0
      });
    }
    const domAcc = domainMap.get(domain);
    domAcc.reportsCount += 1;

    let reportMessageTotal = 0;
    let reportPassTotal = 0;

    for (const rec of report.records) {
      const verdict = classifyRecord(rec);
      const count = rec.count;
      reportMessageTotal += count;
      totalMessages += count;
      domAcc.totalMessages += count;
      domAcc.sourceIpSet.add(rec.sourceIp);

      if (verdict.dmarcPass) {
        passMessages += count;
        reportPassTotal += count;
        domAcc.passMessages += count;
      } else {
        failMessages += count;
        domAcc.failMessages += count;
      }

      if (rec.policyEvaluated.dkim === "pass") domAcc.dkimPassMessages += count;
      if (rec.policyEvaluated.spf === "pass") domAcc.spfPassMessages += count;

      if (rec.policyEvaluated.disposition === "quarantine") {
        quarantinedMessages += count;
        domAcc.quarantinedMessages += count;
      } else if (rec.policyEvaluated.disposition === "reject") {
        rejectedMessages += count;
        domAcc.rejectedMessages += count;
      } else {
        noneDispositionMessages += count;
      }

      if (verdict.classification === "LIKELY_SPOOFING") {
        likelySpoofingMessages += count;
        domAcc.spoofingMessages += count;
      } else if (verdict.classification === "MISCONFIGURED_SENDER") {
        misconfiguredMessages += count;
        domAcc.misconfiguredMessages += count;
      } else if (verdict.classification === "FORWARDED_OVERRIDE") {
        forwardedMessages += count;
        domAcc.forwardedMessages += count;
      }

      const ipKey = `${domain}|${rec.sourceIp}`;
      if (!ipMap.has(ipKey)) {
        ipMap.set(ipKey, {
          sourceIp: rec.sourceIp,
          domain,
          totalMessages: 0,
          passMessages: 0,
          failMessages: 0,
          dkimAlignedMessages: 0,
          spfAlignedMessages: 0,
          dkimDomains: new Set(),
          spfDomains: new Set(),
          dispositions: new Set(),
          classCounts: {
            PASS_ALIGNED: 0,
            FORWARDED_OVERRIDE: 0,
            MISCONFIGURED_SENDER: 0,
            LIKELY_SPOOFING: 0
          },
          recommendedAction: verdict.recommendedAction
        });
      }
      const ipAcc = ipMap.get(ipKey);
      ipAcc.totalMessages += count;
      if (verdict.dmarcPass) ipAcc.passMessages += count;
      else ipAcc.failMessages += count;
      if (rec.policyEvaluated.dkim === "pass") ipAcc.dkimAlignedMessages += count;
      if (rec.policyEvaluated.spf === "pass") ipAcc.spfAlignedMessages += count;
      ipAcc.dispositions.add(rec.policyEvaluated.disposition);
      for (const d of rec.authResults.dkim) { if (d.domain) ipAcc.dkimDomains.add(d.domain); }
      for (const s of rec.authResults.spf) { if (s.domain) ipAcc.spfDomains.add(s.domain); }
      ipAcc.classCounts[verdict.classification] = (ipAcc.classCounts[verdict.classification] || 0) + count;

      const flatRecord = {
        orgName: report.metadata.orgName,
        reportId: report.metadata.reportId,
        dateRangeBegin: begin,
        dateRangeEnd: end,
        domain,
        policy: report.policyPublished.p,
        sourceIp: rec.sourceIp,
        count,
        disposition: rec.policyEvaluated.disposition,
        evalDkim: rec.policyEvaluated.dkim,
        evalSpf: rec.policyEvaluated.spf,
        dmarcPass: verdict.dmarcPass,
        classification: verdict.classification,
        severity: verdict.severity,
        detail: verdict.detail,
        headerFrom: rec.identifiers.headerFrom,
        envelopeFrom: rec.identifiers.envelopeFrom,
        dkimAuthDomains: rec.authResults.dkim.map((d) => `${d.domain}:${d.result}`).join(", "),
        spfAuthDomains: rec.authResults.spf.map((s) => `${s.domain}:${s.result}`).join(", "),
        overrideReasons: rec.policyEvaluated.reasons.map((r) => r.type).filter(Boolean).join(", "),
        recommendedAction: verdict.recommendedAction,
        sourceFile: report.sourceName || ""
      };

      rawRecords.push(flatRecord);
      if (!verdict.dmarcPass) {
        failures.push(flatRecord);
      }
    }

    reportSummaries.push({
      orgName: report.metadata.orgName,
      domain,
      reportId: report.metadata.reportId,
      dateRangeBegin: begin,
      dateRangeEnd: end,
      policy: report.policyPublished.p,
      recordCount: report.records.length,
      totalMessages: reportMessageTotal,
      passRatePct: reportMessageTotal > 0 ? round2((reportPassTotal / reportMessageTotal) * 100) : 100,
      sourceFile: report.sourceName || ""
    });
  }

  const domains = Array.from(domainMap.values()).map((d) => {
    const passRatePct = d.totalMessages > 0 ? round2((d.passMessages / d.totalMessages) * 100) : 100;
    const entry = {
      domain: d.domain,
      policy: d.policy,
      subdomainPolicy: d.subdomainPolicy,
      pct: d.pct,
      adkim: d.adkim,
      aspf: d.aspf,
      totalMessages: d.totalMessages,
      passMessages: d.passMessages,
      failMessages: d.failMessages,
      passRatePct,
      dkimPassMessages: d.dkimPassMessages,
      spfPassMessages: d.spfPassMessages,
      quarantinedMessages: d.quarantinedMessages,
      rejectedMessages: d.rejectedMessages,
      spoofingMessages: d.spoofingMessages,
      misconfiguredMessages: d.misconfiguredMessages,
      forwardedMessages: d.forwardedMessages,
      uniqueSourceIps: d.sourceIpSet.size,
      reportsCount: d.reportsCount,
      recommendation: ""
    };
    entry.recommendation = domainPolicyRecommendation(entry);
    return entry;
  }).sort((a, b) => b.totalMessages - a.totalMessages);

  const sourceIps = Array.from(ipMap.values()).map((ip) => {
    const passRatePct = ip.totalMessages > 0 ? round2((ip.passMessages / ip.totalMessages) * 100) : 100;
    let dominantClass = "PASS_ALIGNED";
    if (ip.classCounts.LIKELY_SPOOFING > 0) dominantClass = "LIKELY_SPOOFING";
    else if (ip.classCounts.MISCONFIGURED_SENDER > 0) dominantClass = "MISCONFIGURED_SENDER";
    else if (ip.classCounts.FORWARDED_OVERRIDE > 0) dominantClass = "FORWARDED_OVERRIDE";

    const actionByClass = {
      PASS_ALIGNED: "No action needed for the observed aligned traffic.",
      FORWARDED_OVERRIDE: "Verify aligned DKIM signing for forwarded messages.",
      MISCONFIGURED_SENDER: "Fix DKIM d= or SPF Return-Path alignment for this sender.",
      LIKELY_SPOOFING: INVESTIGATE_UNAUTHENTICATED
    };

    return {
      sourceIp: ip.sourceIp,
      domain: ip.domain,
      totalMessages: ip.totalMessages,
      passMessages: ip.passMessages,
      failMessages: ip.failMessages,
      passRatePct,
      dkimAlignedPct: ip.totalMessages > 0 ? round2((ip.dkimAlignedMessages / ip.totalMessages) * 100) : 0,
      spfAlignedPct: ip.totalMessages > 0 ? round2((ip.spfAlignedMessages / ip.totalMessages) * 100) : 0,
      dkimDomains: Array.from(ip.dkimDomains).join(", "),
      spfDomains: Array.from(ip.spfDomains).join(", "),
      dispositions: Array.from(ip.dispositions).join(", "),
      classification: dominantClass,
      recommendedAction: actionByClass[dominantClass]
    };
  }).sort((a, b) => b.failMessages - a.failMessages || b.totalMessages - a.totalMessages);

  failures.sort((a, b) => b.count - a.count);

  const passRatePct = totalMessages > 0 ? round2((passMessages / totalMessages) * 100) : 100;
  let riskLevel = "LOW";
  if (likelySpoofingMessages > 0 || passRatePct < 85) riskLevel = "HIGH";
  else if (failMessages > 0 || passRatePct < 98) riskLevel = "MEDIUM";

  return {
    summary: {
      totalReportsIngested: parsedReports.length,
      uniqueReports: uniqueReports.length,
      duplicateReportsSkipped: duplicateKeys.length,
      totalMessages,
      passMessages,
      failMessages,
      passRatePct,
      quarantinedMessages,
      rejectedMessages,
      noneDispositionMessages,
      likelySpoofingMessages,
      misconfiguredMessages,
      forwardedMessages,
      domainsCount: domains.length,
      uniqueSourceIpsCount: sourceIps.length,
      dateRangeStart,
      dateRangeEnd,
      riskLevel
    },
    duplicateKeys,
    reports: reportSummaries,
    domains,
    sourceIps,
    failures,
    rawRecords
  };
}

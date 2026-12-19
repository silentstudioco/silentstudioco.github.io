export class DmarcXmlError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "DmarcXmlError";
    this.code = code;
  }
}

const UNSAFE_DECL_RE = /<!\s*(DOCTYPE|ENTITY)\b/i;

export function decodeXmlEntities(text) {
  if (!text || !text.includes("&")) return text;
  return text.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g, (match, ent) => {
    if (ent === "lt") return "<";
    if (ent === "gt") return ">";
    if (ent === "amp") return "&";
    if (ent === "quot") return "\"";
    if (ent === "apos") return "'";
    if (ent.startsWith("#x") || ent.startsWith("#X")) {
      const cp = Number.parseInt(ent.slice(2), 16);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
    }
    if (ent.startsWith("#")) {
      const cp = Number.parseInt(ent.slice(1), 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
    }
    return match;
  });
}

function localName(rawTag) {
  const idx = rawTag.lastIndexOf(":");
  return (idx >= 0 ? rawTag.slice(idx + 1) : rawTag).toLowerCase();
}

function parseXmlTree(xmlText, sourceName) {
  if (typeof xmlText !== "string" || xmlText.trim().length === 0) {
    throw new DmarcXmlError("EMPTY_XML", `"${sourceName}" is empty.`);
  }

  if (UNSAFE_DECL_RE.test(xmlText)) {
    throw new DmarcXmlError(
      "UNSAFE_XML_DECLARATION",
      `Rejected "${sourceName}": <!DOCTYPE> and <!ENTITY> declarations are blocked for XXE safety.`
    );
  }

  const cleaned = xmlText
    .replace(/^\uFEFF/, "")
    .replace(/<\?[\s\S]*?\?>/g, "")
    .replace(/<!--[\s\S]*?-->/g, "");

  const root = { name: "__root__", children: [], text: "" };
  const stack = [root];
  const tokenRe = /<!\[CDATA\[([\s\S]*?)\]\]>|<(\/)?\s*([A-Za-z_][\w.:-]*)([^>]*?)(\/)?>|([^<]+)/g;

  let match;
  while ((match = tokenRe.exec(cleaned)) !== null) {
    const [full, cdata, closingSlash, rawTag, _attrs, selfClosing, textNode] = match;
    const parent = stack[stack.length - 1];

    if (cdata !== undefined) {
      parent.text += cdata;
      continue;
    }

    if (textNode !== undefined) {
      parent.text += decodeXmlEntities(textNode);
      continue;
    }

    if (rawTag !== undefined) {
      const tag = localName(rawTag);
      if (closingSlash) {
        if (stack.length <= 1 || parent.name !== tag) {
          throw new DmarcXmlError(
            "MALFORMED_XML",
            `Malformed XML in "${sourceName}": unexpected closing tag </${rawTag}>.`
          );
        }
        stack.pop();
      } else {
        const node = { name: tag, children: [], text: "" };
        parent.children.push(node);
        if (!selfClosing) {
          stack.push(node);
        }
      }
      continue;
    }

    if (full.startsWith("<!")) {
      throw new DmarcXmlError("UNSAFE_XML_DECLARATION", `Rejected unsupported XML declaration in "${sourceName}".`);
    }
  }

  if (stack.length !== 1) {
    const unclosed = stack[stack.length - 1].name;
    throw new DmarcXmlError("MALFORMED_XML", `Malformed XML in "${sourceName}": unclosed tag <${unclosed}>.`);
  }

  return root.children[0] || null;
}

function childByName(node, name) {
  if (!node || !node.children) return null;
  for (const child of node.children) {
    if (child.name === name) return child;
  }
  return null;
}

function childrenByName(node, name) {
  if (!node || !node.children) return [];
  return node.children.filter((c) => c.name === name);
}

function textOf(node, name, fallback = "") {
  const child = childByName(node, name);
  if (!child) return fallback;
  return child.text.trim();
}

function intOf(node, name, fallback = 0) {
  const raw = textOf(node, name, "");
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) ? n : fallback;
}

export function parseDmarcXml(xmlText, sourceName = "report.xml") {
  const feedback = parseXmlTree(xmlText, sourceName);
  if (!feedback || feedback.name !== "feedback") {
    throw new DmarcXmlError(
      "NOT_DMARC_FEEDBACK",
      `"${sourceName}" does not have an RFC 7489 <feedback> root element.`
    );
  }

  const metaNode = childByName(feedback, "report_metadata");
  const policyNode = childByName(feedback, "policy_published");
  if (!metaNode || !policyNode) {
    throw new DmarcXmlError(
      "MISSING_REQUIRED_SECTIONS",
      `"${sourceName}" is missing <report_metadata> or <policy_published>.`
    );
  }

  const dateRangeNode = childByName(metaNode, "date_range");
  const metadata = {
    orgName: textOf(metaNode, "org_name", "Unknown Reporter"),
    email: textOf(metaNode, "email", ""),
    extraContactInfo: textOf(metaNode, "extra_contact_info", ""),
    reportId: textOf(metaNode, "report_id", ""),
    dateRangeBegin: intOf(dateRangeNode, "begin", 0),
    dateRangeEnd: intOf(dateRangeNode, "end", 0),
    errors: childrenByName(metaNode, "error").map((n) => n.text.trim()).filter(Boolean)
  };

  const policyPublished = {
    domain: textOf(policyNode, "domain", "").toLowerCase(),
    adkim: (textOf(policyNode, "adkim", "r") || "r").toLowerCase(),
    aspf: (textOf(policyNode, "aspf", "r") || "r").toLowerCase(),
    p: (textOf(policyNode, "p", "none") || "none").toLowerCase(),
    sp: (textOf(policyNode, "sp", "") || textOf(policyNode, "p", "none") || "none").toLowerCase(),
    pct: intOf(policyNode, "pct", 100),
    fo: textOf(policyNode, "fo", "0")
  };

  if (!policyPublished.domain) {
    throw new DmarcXmlError("MISSING_DOMAIN", `"${sourceName}" has an empty <policy_published><domain>.`);
  }

  const records = childrenByName(feedback, "record").map((recNode) => {
    const rowNode = childByName(recNode, "row");
    const evalNode = childByName(rowNode, "policy_evaluated");
    const idNode = childByName(recNode, "identifiers");
    const authNode = childByName(recNode, "auth_results");

    const reasons = childrenByName(evalNode, "reason").map((r) => ({
      type: textOf(r, "type", "").toLowerCase(),
      comment: textOf(r, "comment", "")
    })).filter((r) => r.type || r.comment);

    const dkimResults = childrenByName(authNode, "dkim").map((d) => ({
      domain: textOf(d, "domain", "").toLowerCase(),
      selector: textOf(d, "selector", ""),
      result: textOf(d, "result", "none").toLowerCase(),
      humanResult: textOf(d, "human_result", "")
    }));

    const spfResults = childrenByName(authNode, "spf").map((s) => ({
      domain: textOf(s, "domain", "").toLowerCase(),
      scope: textOf(s, "scope", "mfrom").toLowerCase(),
      result: textOf(s, "result", "none").toLowerCase()
    }));

    return {
      sourceIp: textOf(rowNode, "source_ip", "unknown"),
      count: Math.max(0, intOf(rowNode, "count", 0)),
      policyEvaluated: {
        disposition: (textOf(evalNode, "disposition", "none") || "none").toLowerCase(),
        dkim: (textOf(evalNode, "dkim", "fail") || "fail").toLowerCase(),
        spf: (textOf(evalNode, "spf", "fail") || "fail").toLowerCase(),
        reasons
      },
      identifiers: {
        headerFrom: textOf(idNode, "header_from", policyPublished.domain).toLowerCase(),
        envelopeFrom: textOf(idNode, "envelope_from", "").toLowerCase(),
        envelopeTo: textOf(idNode, "envelope_to", "").toLowerCase()
      },
      authResults: {
        dkim: dkimResults,
        spf: spfResults
      }
    };
  });

  return {
    sourceName,
    metadata,
    policyPublished,
    records
  };
}

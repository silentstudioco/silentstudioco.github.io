import { readDmarcArchive, readDmarcBatch, MAX_UNCOMPRESSED_BYTES, ArchiveError } from "./archive-reader.mjs";
import { parseDmarcXml, DmarcXmlError } from "./dmarc-xml-parser.mjs";
import { aggregateDmarcReports, classifyRecord, makeDedupeKey } from "./dmarc-aggregator.mjs";
import { exportCsv, exportXlsx, renderPrintableReportHtml, sanitizeCellText, MAX_XLSX_CELL_CHARS } from "./exporters.mjs";
import { verifyProLicense, signLicensePayload, LICENSE_PREFIX, PRODUCTION_PUBLIC_KEY_JWK } from "./license-verifier.mjs";
import { SAMPLE_DMARC_REPORTS } from "./sample-data.mjs";
import { createZipBytes, crc32 } from "./zip-writer.mjs";

export const PRODUCT_SLUG = "dmarc-inspector";
export const FREE_ARCHIVE_LIMIT = 3;

export async function auditDmarcFiles(inputs, options = {}) {
  const maxBytes = Number.isFinite(options.maxBytes) ? options.maxBytes : MAX_UNCOMPRESSED_BYTES;
  const isPro = Boolean(options.isPro);
  const inputList = Array.isArray(inputs) ? inputs : [inputs];

  if (!isPro && inputList.length > FREE_ARCHIVE_LIMIT) {
    const err = new Error(
      `Free mode accepts up to ${FREE_ARCHIVE_LIMIT} input files per audit. PRO removes the file-count limit; the uncompressed data limit still applies.`
    );
    err.code = "FREE_LIMIT_EXCEEDED";
    throw err;
  }

  const batch = await readDmarcBatch(inputList, { maxBytes });
  const parsedReports = [];
  const errors = [...batch.errors];

  for (const doc of batch.documents) {
    try {
      parsedReports.push(parseDmarcXml(doc.xmlText, doc.fileName));
    } catch (err) {
      errors.push({
        fileName: doc.fileName,
        code: err.code || "XML_PARSE_ERROR",
        message: err.message || String(err)
      });
    }
  }

  const audit = aggregateDmarcReports(parsedReports);
  return {
    audit,
    errors,
    totalUncompressedBytes: batch.totalUncompressedBytes
  };
}

export {
  MAX_UNCOMPRESSED_BYTES,
  MAX_XLSX_CELL_CHARS,
  LICENSE_PREFIX,
  PRODUCTION_PUBLIC_KEY_JWK,
  SAMPLE_DMARC_REPORTS,
  ArchiveError,
  DmarcXmlError,
  readDmarcArchive,
  readDmarcBatch,
  parseDmarcXml,
  aggregateDmarcReports,
  classifyRecord,
  makeDedupeKey,
  exportCsv,
  exportXlsx,
  renderPrintableReportHtml,
  sanitizeCellText,
  verifyProLicense,
  signLicensePayload,
  createZipBytes,
  crc32
};

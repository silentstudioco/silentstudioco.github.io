export const MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024;
const MAX_NESTING_DEPTH = 2;
const MAX_ZIP_ENTRIES = 2000;

const TEXT_DECODER = new TextDecoder("utf-8", { fatal: false });

export class ArchiveError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "ArchiveError";
    this.code = code;
  }
}

function isGzipBytes(bytes) {
  return bytes.byteLength >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
}

function isZipBytes(bytes) {
  return bytes.byteLength >= 4
    && bytes[0] === 0x50
    && bytes[1] === 0x4b
    && (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07)
    && (bytes[3] === 0x04 || bytes[3] === 0x06 || bytes[3] === 0x08);
}

function stripUtf8Bom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

async function decompressStreamWithBudget(compressedBytes, format, budget, sourceName) {
  if (typeof DecompressionStream !== "function") {
    throw new ArchiveError(
      "DECOMPRESSION_UNSUPPORTED",
      "Streaming decompression (DecompressionStream) is not available in this runtime."
    );
  }

  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const writePromise = (async () => {
    try {
      const CHUNK_SIZE = 64 * 1024;
      for (let offset = 0; offset < compressedBytes.byteLength; offset += CHUNK_SIZE) {
        const slice = compressedBytes.subarray(offset, Math.min(offset + CHUNK_SIZE, compressedBytes.byteLength));
        await writer.write(slice);
      }
      await writer.close();
    } catch (err) {
      // Writer may abort when reader cancels on budget overflow
    }
  })();

  const chunks = [];
  let entryBytes = 0;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      if (budget.used + value.byteLength > budget.limit) {
        await reader.cancel("Uncompressed byte budget exceeded").catch(() => {});
        await writer.abort("Uncompressed byte budget exceeded").catch(() => {});
        throw new ArchiveError(
          "DECOMPRESSION_BUDGET_EXCEEDED",
          `Decompression halted for "${sourceName}": total uncompressed size exceeds the ${Math.round(budget.limit / (1024 * 1024))} MB safety limit.`
        );
      }

      budget.used += value.byteLength;
      entryBytes += value.byteLength;
      chunks.push(value);
    }
  } catch (err) {
    if (err instanceof ArchiveError) throw err;
    throw new ArchiveError(
      "CORRUPT_ARCHIVE",
      `Failed to decompress "${sourceName}" (${format}): ${err.message || "corrupt stream"}.`
    );
  } finally {
    await writePromise;
  }

  const out = new Uint8Array(entryBytes);
  let pos = 0;
  for (const chunk of chunks) {
    out.set(chunk, pos);
    pos += chunk.byteLength;
  }
  return out;
}

function findEocdOffset(bytes) {
  const minOffset = Math.max(0, bytes.byteLength - 65557);
  for (let i = bytes.byteLength - 22; i >= minOffset; i--) {
    if (
      bytes[i] === 0x50
      && bytes[i + 1] === 0x4b
      && bytes[i + 2] === 0x05
      && bytes[i + 3] === 0x06
    ) {
      return i;
    }
  }
  return -1;
}

function parseZipEntries(bytes, sourceName) {
  const eocdOffset = findEocdOffset(bytes);
  if (eocdOffset < 0) {
    throw new ArchiveError("INVALID_ZIP", `"${sourceName}" is missing a valid ZIP End of Central Directory record.`);
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const centralSize = view.getUint32(eocdOffset + 12, true);
  const centralOffset = view.getUint32(eocdOffset + 16, true);

  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new ArchiveError(
      "TOO_MANY_ZIP_ENTRIES",
      `"${sourceName}" contains ${totalEntries} ZIP entries, exceeding the ${MAX_ZIP_ENTRIES} entry safety limit.`
    );
  }

  if (centralOffset + centralSize > bytes.byteLength) {
    throw new ArchiveError("INVALID_ZIP", `"${sourceName}" has a truncated ZIP central directory.`);
  }

  const entries = [];
  let pos = centralOffset;
  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > bytes.byteLength || view.getUint32(pos, true) !== 0x02014b50) {
      throw new ArchiveError("INVALID_ZIP", `"${sourceName}" has a malformed ZIP central directory entry.`);
    }

    const flags = view.getUint16(pos + 8, true);
    const method = view.getUint16(pos + 10, true);
    const compressedSize = view.getUint32(pos + 20, true);
    const uncompressedSize = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const localHeaderOffset = view.getUint32(pos + 42, true);

    const nameBytes = bytes.subarray(pos + 46, pos + 46 + nameLen);
    const name = TEXT_DECODER.decode(nameBytes);
    pos += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith("/") || name.startsWith("__MACOSX/")) {
      continue;
    }

    if (flags & 0x01) {
      throw new ArchiveError("ENCRYPTED_ZIP", `"${sourceName}" contains an encrypted entry ("${name}") which is not supported.`);
    }

    if (localHeaderOffset + 30 > bytes.byteLength || view.getUint32(localHeaderOffset, true) !== 0x04034b50) {
      throw new ArchiveError("INVALID_ZIP", `"${sourceName}" has an invalid local header for "${name}".`);
    }

    const localNameLen = view.getUint16(localHeaderOffset + 26, true);
    const localExtraLen = view.getUint16(localHeaderOffset + 28, true);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;

    if (dataEnd > bytes.byteLength) {
      throw new ArchiveError("INVALID_ZIP", `"${sourceName}" has truncated compressed data for "${name}".`);
    }

    entries.push({
      name,
      method,
      compressedSize,
      uncompressedSize,
      compressedData: bytes.subarray(dataStart, dataEnd)
    });
  }

  return entries;
}

async function normalizeInput(input) {
  if (typeof File !== "undefined" && input instanceof File) {
    const ab = await input.arrayBuffer();
    return { name: input.name, bytes: new Uint8Array(ab) };
  }
  if (input && typeof input.arrayBuffer === "function" && typeof input.name === "string") {
    const ab = await input.arrayBuffer();
    return { name: input.name, bytes: new Uint8Array(ab) };
  }
  if (input && typeof input.name === "string" && input.bytes instanceof Uint8Array) {
    return { name: input.name, bytes: input.bytes };
  }
  if (input && typeof input.name === "string" && input.bytes instanceof ArrayBuffer) {
    return { name: input.name, bytes: new Uint8Array(input.bytes) };
  }
  if (input && typeof input.name === "string" && typeof input.content === "string") {
    return { name: input.name, bytes: new TextEncoder().encode(input.content) };
  }
  throw new ArchiveError("INVALID_INPUT", "Unsupported file input object.");
}

async function extractRecursive(name, bytes, budget, depth, results) {
  if (depth > MAX_NESTING_DEPTH) {
    throw new ArchiveError("MAX_DEPTH_EXCEEDED", `Archive nesting depth exceeded for "${name}".`);
  }

  const lower = name.toLowerCase();

  if (isGzipBytes(bytes) || lower.endsWith(".gz")) {
    const decompressed = await decompressStreamWithBudget(bytes, "gzip", budget, name);
    const innerName = lower.endsWith(".gz") ? name.slice(0, -3) : `${name}.xml`;
    if (isZipBytes(decompressed) || isGzipBytes(decompressed)) {
      await extractRecursive(innerName, decompressed, budget, depth + 1, results);
    } else {
      results.push({
        fileName: innerName,
        sourceArchive: name,
        xmlText: stripUtf8Bom(TEXT_DECODER.decode(decompressed)),
        uncompressedBytes: decompressed.byteLength
      });
    }
    return;
  }

  if (isZipBytes(bytes) || lower.endsWith(".zip")) {
    const entries = parseZipEntries(bytes, name);
    for (const entry of entries) {
      const entryLower = entry.name.toLowerCase();
      const isSupported = entryLower.endsWith(".xml") || entryLower.endsWith(".gz") || entryLower.endsWith(".zip");
      if (!isSupported) continue;

      if (entry.uncompressedSize > 0 && budget.used + entry.uncompressedSize > budget.limit) {
        throw new ArchiveError(
          "DECOMPRESSION_BUDGET_EXCEEDED",
          `Decompression halted for "${name}/${entry.name}": declared size exceeds the ${Math.round(budget.limit / (1024 * 1024))} MB safety limit.`
        );
      }

      let entryBytes;
      if (entry.method === 0) {
        if (budget.used + entry.compressedData.byteLength > budget.limit) {
          throw new ArchiveError(
            "DECOMPRESSION_BUDGET_EXCEEDED",
            `Decompression halted for "${name}/${entry.name}": total uncompressed size exceeds the ${Math.round(budget.limit / (1024 * 1024))} MB safety limit.`
          );
        }
        budget.used += entry.compressedData.byteLength;
        entryBytes = entry.compressedData;
      } else if (entry.method === 8) {
        entryBytes = await decompressStreamWithBudget(entry.compressedData, "deflate-raw", budget, `${name}/${entry.name}`);
      } else {
        throw new ArchiveError(
          "UNSUPPORTED_ZIP_METHOD",
          `"${name}/${entry.name}" uses unsupported ZIP compression method ${entry.method}.`
        );
      }

      if (isGzipBytes(entryBytes) || isZipBytes(entryBytes)) {
        await extractRecursive(`${name}/${entry.name}`, entryBytes, budget, depth + 1, results);
      } else {
        results.push({
          fileName: entry.name,
          sourceArchive: name,
          xmlText: stripUtf8Bom(TEXT_DECODER.decode(entryBytes)),
          uncompressedBytes: entryBytes.byteLength
        });
      }
    }
    return;
  }

  if (budget.used + bytes.byteLength > budget.limit) {
    throw new ArchiveError(
      "DECOMPRESSION_BUDGET_EXCEEDED",
      `Reading "${name}" halted: total uncompressed size exceeds the ${Math.round(budget.limit / (1024 * 1024))} MB safety limit.`
    );
  }
  budget.used += bytes.byteLength;
  results.push({
    fileName: name,
    sourceArchive: name,
    xmlText: stripUtf8Bom(TEXT_DECODER.decode(bytes)),
    uncompressedBytes: bytes.byteLength
  });
}

export async function readDmarcArchive(input, options = {}) {
  const limit = Number.isFinite(options.maxBytes) ? options.maxBytes : MAX_UNCOMPRESSED_BYTES;
  const budget = options.budget || { used: 0, limit };
  const normalized = await normalizeInput(input);
  const documents = [];
  await extractRecursive(normalized.name, normalized.bytes, budget, 0, documents);
  return {
    documents,
    totalUncompressedBytes: budget.used
  };
}

export async function readDmarcBatch(inputs, options = {}) {
  const limit = Number.isFinite(options.maxBytes) ? options.maxBytes : MAX_UNCOMPRESSED_BYTES;
  const budget = { used: 0, limit };
  const documents = [];
  const errors = [];

  for (const input of inputs) {
    try {
      const res = await readDmarcArchive(input, { budget, maxBytes: limit });
      documents.push(...res.documents);
    } catch (err) {
      if (err instanceof ArchiveError && err.code === "DECOMPRESSION_BUDGET_EXCEEDED") {
        throw err;
      }
      errors.push({
        fileName: input && input.name ? input.name : "unknown",
        code: err.code || "ARCHIVE_ERROR",
        message: err.message || String(err)
      });
    }
  }

  return {
    documents,
    errors,
    totalUncompressedBytes: budget.used
  };
}

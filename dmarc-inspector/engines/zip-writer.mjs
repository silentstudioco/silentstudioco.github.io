const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

const TEXT_ENCODER = new TextEncoder();

export function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (typeof data === "string") return TEXT_ENCODER.encode(data);
  throw new TypeError("ZIP entry content must be string, Uint8Array, or ArrayBuffer");
}

function toDosDateTime(date = new Date(Date.UTC(2026, 0, 1, 0, 0, 0))) {
  const year = Math.max(1980, date.getUTCFullYear());
  const dosTime = ((date.getUTCHours() & 0x1f) << 11)
    | ((date.getUTCMinutes() & 0x3f) << 5)
    | ((date.getUTCSeconds() >> 1) & 0x1f);
  const dosDate = (((year - 1980) & 0x7f) << 9)
    | (((date.getUTCMonth() + 1) & 0x0f) << 5)
    | (date.getUTCDate() & 0x1f);
  return { dosTime, dosDate };
}

async function deflateRaw(bytes) {
  if (typeof CompressionStream !== "function") {
    return null;
  }
  const cs = new CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  const writePromise = writer.write(bytes).then(() => writer.close());
  const reader = cs.readable.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  await writePromise;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function createZipBytes(entries, options = {}) {
  const compress = options.compress !== false;
  const { dosTime, dosDate } = toDosDateTime(options.date);
  const prepared = [];
  let localTotal = 0;
  let centralTotal = 0;

  for (const entry of entries) {
    const name = String(entry.name || "").replace(/^\/+/, "").replace(/\\/g, "/");
    if (!name) throw new Error("ZIP entry name cannot be empty");
    const nameBytes = TEXT_ENCODER.encode(name);
    const rawBytes = toUint8Array(entry.content);
    const checksum = crc32(rawBytes);

    let method = 0;
    let payload = rawBytes;
    if (compress && rawBytes.byteLength > 32) {
      const deflated = await deflateRaw(rawBytes);
      if (deflated && deflated.byteLength < rawBytes.byteLength) {
        method = 8;
        payload = deflated;
      }
    }

    const offset = localTotal;
    localTotal += 30 + nameBytes.byteLength + payload.byteLength;
    centralTotal += 46 + nameBytes.byteLength;

    prepared.push({
      nameBytes,
      rawBytes,
      payload,
      method,
      checksum,
      offset
    });
  }

  const totalSize = localTotal + centralTotal + 22;
  const out = new Uint8Array(totalSize);
  const view = new DataView(out.buffer);
  let pos = 0;

  for (const item of prepared) {
    view.setUint32(pos, 0x04034b50, true);
    view.setUint16(pos + 4, 20, true);
    view.setUint16(pos + 6, 0x0800, true);
    view.setUint16(pos + 8, item.method, true);
    view.setUint16(pos + 10, dosTime, true);
    view.setUint16(pos + 12, dosDate, true);
    view.setUint32(pos + 14, item.checksum, true);
    view.setUint32(pos + 18, item.payload.byteLength, true);
    view.setUint32(pos + 22, item.rawBytes.byteLength, true);
    view.setUint16(pos + 26, item.nameBytes.byteLength, true);
    view.setUint16(pos + 28, 0, true);
    pos += 30;
    out.set(item.nameBytes, pos);
    pos += item.nameBytes.byteLength;
    out.set(item.payload, pos);
    pos += item.payload.byteLength;
  }

  const centralOffset = pos;
  for (const item of prepared) {
    view.setUint32(pos, 0x02014b50, true);
    view.setUint16(pos + 4, 20, true);
    view.setUint16(pos + 6, 20, true);
    view.setUint16(pos + 8, 0x0800, true);
    view.setUint16(pos + 10, item.method, true);
    view.setUint16(pos + 12, dosTime, true);
    view.setUint16(pos + 14, dosDate, true);
    view.setUint32(pos + 16, item.checksum, true);
    view.setUint32(pos + 20, item.payload.byteLength, true);
    view.setUint32(pos + 24, item.rawBytes.byteLength, true);
    view.setUint16(pos + 28, item.nameBytes.byteLength, true);
    view.setUint16(pos + 30, 0, true);
    view.setUint16(pos + 32, 0, true);
    view.setUint16(pos + 34, 0, true);
    view.setUint16(pos + 36, 0, true);
    view.setUint32(pos + 38, 0, true);
    view.setUint32(pos + 42, item.offset, true);
    pos += 46;
    out.set(item.nameBytes, pos);
    pos += item.nameBytes.byteLength;
  }

  view.setUint32(pos, 0x06054b50, true);
  view.setUint16(pos + 4, 0, true);
  view.setUint16(pos + 6, 0, true);
  view.setUint16(pos + 8, prepared.length, true);
  view.setUint16(pos + 10, prepared.length, true);
  view.setUint32(pos + 12, centralTotal, true);
  view.setUint32(pos + 16, centralOffset, true);
  view.setUint16(pos + 20, 0, true);

  return out;
}

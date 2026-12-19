export const LICENSE_PREFIX = "SILENTP1";
export const EXPECTED_PRODUCT = "dmarc-inspector";

// Production ECDSA P-256 public verification key (private key stays strictly offline)
export const PRODUCTION_PUBLIC_KEY_JWK = {
  kty: "EC",
  crv: "P-256",
  x: "Cr_uGdpGYwdJN_cks7dVSOLrwZl4aFdCdCJTn1zR9fs",
  y: "SdaNxmn7kLYnDmabBhgXM69AcDPmHPmPALXU9PgcmnI",
  ext: true
};

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

export function base64UrlEncode(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  const b64 = typeof btoa === "function"
    ? btoa(binary)
    : Buffer.from(arr).toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url encoding");
  }
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  if (typeof atob === "function") {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(padded, "base64"));
}

export async function signLicensePayload(payloadObj, privateKeyJwk) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) { throw new Error("WebCrypto SubtleCrypto is unavailable"); }

  const key = await subtle.importKey(
    "jwk",
    privateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );

  const payloadJson = JSON.stringify(payloadObj);
  const payloadB64 = base64UrlEncode(TEXT_ENCODER.encode(payloadJson));
  const signingInput = `${LICENSE_PREFIX}.${payloadB64}`;
  const sigBuffer = await subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    key,
    TEXT_ENCODER.encode(signingInput)
  );
  const sigB64 = base64UrlEncode(new Uint8Array(sigBuffer));
  return `${signingInput}.${sigB64}`;
}

export async function verifyProLicense(licenseKey, options = {}) {
  const raw = String(licenseKey || "").trim();
  if (!raw) {
    return { valid: false, reason: "EMPTY_KEY", message: "Enter a SILENTP1 license key to activate PRO mode." };
  }

  const parts = raw.split(".");
  if (parts.length !== 3 || parts[0] !== LICENSE_PREFIX) {
    return {
      valid: false,
      reason: "INVALID_FORMAT",
      message: "License key must follow SILENTP1.<payload>.<signature> format."
    };
  }

  const [prefix, payloadB64, sigB64] = parts;
  let payload;
  let signatureBytes;
  try {
    const payloadBytes = base64UrlDecode(payloadB64);
    payload = JSON.parse(TEXT_DECODER.decode(payloadBytes));
    signatureBytes = base64UrlDecode(sigB64);
  } catch (_err) {
    return {
      valid: false,
      reason: "MALFORMED_ENCODING",
      message: "License key payload or signature could not be decoded."
    };
  }

  if (!payload || typeof payload !== "object") {
    return { valid: false, reason: "INVALID_PAYLOAD", message: "License payload is not a valid object." };
  }

  const expectedProduct = options.expectedProduct || EXPECTED_PRODUCT;
  if (payload.product !== expectedProduct && payload.product !== "*") {
    return {
      valid: false,
      reason: "WRONG_PRODUCT",
      message: `License key is issued for "${payload.product || "unknown"}", not "${expectedProduct}".`
    };
  }

  if (String(payload.tier || "").toLowerCase() !== "pro") {
    return { valid: false, reason: "INVALID_TIER", message: "License key does not grant PRO tier access." };
  }

  const nowSec = Number.isFinite(options.nowSec) ? options.nowSec : Math.floor(Date.now() / 1000);
  if (payload.exp !== undefined && payload.exp !== null && Number(payload.exp) > 0 && nowSec > Number(payload.exp)) {
    return { valid: false, reason: "EXPIRED", message: "This PRO license key has expired." };
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return { valid: false, reason: "WEBCRYPTO_UNAVAILABLE", message: "WebCrypto SubtleCrypto is unavailable." };
  }

  const pubJwk = options.publicKeyJwk || PRODUCTION_PUBLIC_KEY_JWK;
  try {
    const verifyKey = await subtle.importKey(
      "jwk",
      pubJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const signingInput = `${prefix}.${payloadB64}`;
    const ok = await subtle.verify(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      verifyKey,
      signatureBytes,
      TEXT_ENCODER.encode(signingInput)
    );
    if (!ok) {
      return { valid: false, reason: "INVALID_SIGNATURE", message: "Cryptographic signature verification failed." };
    }
  } catch (_err) {
    return { valid: false, reason: "VERIFY_ERROR", message: "Unable to verify cryptographic license signature." };
  }

  return {
    valid: true,
    reason: "OK",
    message: "PRO license verified locally via WebCrypto ECDSA P-256.",
    payload
  };
}

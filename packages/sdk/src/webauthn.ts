import { Buffer } from "buffer";
import { sha256 } from "./merkle.js";

export const P256_CURVE_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const P256_HALF_ORDER = P256_CURVE_ORDER >> 1n;

export function base64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function base64UrlDecode(input: string): Buffer {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + "=".repeat(padLen), "base64");
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  if (bytes.length === 0) return 0n;
  return BigInt("0x" + Buffer.from(bytes).toString("hex"));
}

function bigIntToBytes32(value: bigint): Buffer {
  if (value <= 0n || value >= P256_CURVE_ORDER) {
    throw new Error("ECDSA scalar out of P-256 curve order range");
  }
  const hex = value.toString(16).padStart(64, "0");
  return Buffer.from(hex, "hex");
}

function readCborUint(buf: Buffer, offset: number, additionalInfo: number): { value: number | bigint; nextOffset: number } {
  if (additionalInfo < 24) {
    return { value: additionalInfo, nextOffset: offset };
  }
  if (additionalInfo === 24) {
    if (offset + 1 > buf.length) throw new Error("Truncated CBOR 1-byte integer");
    return { value: buf[offset]!, nextOffset: offset + 1 };
  }
  if (additionalInfo === 25) {
    if (offset + 2 > buf.length) throw new Error("Truncated CBOR 2-byte integer");
    return { value: buf.readUInt16BE(offset), nextOffset: offset + 2 };
  }
  if (additionalInfo === 26) {
    if (offset + 4 > buf.length) throw new Error("Truncated CBOR 4-byte integer");
    return { value: buf.readUInt32BE(offset), nextOffset: offset + 4 };
  }
  if (additionalInfo === 27) {
    if (offset + 8 > buf.length) throw new Error("Truncated CBOR 8-byte integer");
    const big = buf.readBigUInt64BE(offset);
    const value = big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big;
    return { value, nextOffset: offset + 8 };
  }
  throw new Error(`Unsupported CBOR additional info: ${additionalInfo}`);
}

function decodeCborItem(buf: Buffer, startOffset: number): { value: unknown; nextOffset: number } {
  if (startOffset >= buf.length) {
    throw new Error("Truncated CBOR data");
  }
  const initialByte = buf[startOffset]!;
  const majorType = initialByte >> 5;
  const additionalInfo = initialByte & 0x1f;
  let offset = startOffset + 1;

  if (additionalInfo === 31) {
    throw new Error("Indefinite-length CBOR items are not supported");
  }

  if (majorType === 0) {
    return readCborUint(buf, offset, additionalInfo);
  }

  if (majorType === 1) {
    const { value: n, nextOffset } = readCborUint(buf, offset, additionalInfo);
    const neg = typeof n === "bigint" ? -1n - n : -1 - n;
    return { value: neg, nextOffset };
  }

  if (majorType === 2 || majorType === 3) {
    const { value: lenRaw, nextOffset } = readCborUint(buf, offset, additionalInfo);
    const len = Number(lenRaw);
    offset = nextOffset;
    if (!Number.isSafeInteger(len) || len < 0 || offset + len > buf.length) {
      throw new Error("Truncated CBOR byte/text string");
    }
    const slice = buf.subarray(offset, offset + len);
    return {
      value: majorType === 2 ? Buffer.from(slice) : slice.toString("utf8"),
      nextOffset: offset + len,
    };
  }

  if (majorType === 4) {
    const { value: lenRaw, nextOffset } = readCborUint(buf, offset, additionalInfo);
    const len = Number(lenRaw);
    offset = nextOffset;
    const arr: unknown[] = [];
    for (let i = 0; i < len; i++) {
      const item = decodeCborItem(buf, offset);
      arr.push(item.value);
      offset = item.nextOffset;
    }
    return { value: arr, nextOffset: offset };
  }

  if (majorType === 5) {
    const { value: lenRaw, nextOffset } = readCborUint(buf, offset, additionalInfo);
    const len = Number(lenRaw);
    offset = nextOffset;
    const map = new Map<unknown, unknown>();
    for (let i = 0; i < len; i++) {
      const k = decodeCborItem(buf, offset);
      const v = decodeCborItem(buf, k.nextOffset);
      map.set(k.value, v.value);
      offset = v.nextOffset;
    }
    return { value: map, nextOffset: offset };
  }

  if (majorType === 6) {
    const { nextOffset } = readCborUint(buf, offset, additionalInfo);
    return decodeCborItem(buf, nextOffset);
  }

  if (majorType === 7) {
    if (additionalInfo === 20) return { value: false, nextOffset: offset };
    if (additionalInfo === 21) return { value: true, nextOffset: offset };
    if (additionalInfo === 22) return { value: null, nextOffset: offset };
    if (additionalInfo === 23) return { value: undefined, nextOffset: offset };
  }

  throw new Error(`Unsupported CBOR major type ${majorType}`);
}

/**
 * Extracts a 65-byte uncompressed SEC1 P-256 public key (0x04 || X || Y)
 * from a WebAuthn SPKI DER buffer, COSE_Key CBOR buffer, 64-byte raw XY, or 65-byte SEC1 key.
 */
export function extractP256UncompressedPublicKey(input: Uint8Array): Buffer {
  const buf = Buffer.from(input);

  // 1. Already 65-byte uncompressed SEC1 key (0x04 || X || Y)
  if (buf.length === 65 && buf[0] === 0x04) {
    return Buffer.from(buf);
  }

  // 2. Raw 64-byte X || Y coordinates
  if (buf.length === 64) {
    return Buffer.concat([Buffer.from([0x04]), buf]);
  }

  // 3. SubjectPublicKeyInfo (SPKI) DER: ends with BIT STRING header 0x03 0x42 0x00 0x04 <64-bytes>
  if (buf.length >= 68) {
    const tailOffset = buf.length - 65;
    if (
      buf[tailOffset] === 0x04 &&
      buf[tailOffset - 1] === 0x00 &&
      buf[tailOffset - 2] === 0x42 &&
      buf[tailOffset - 3] === 0x03
    ) {
      return Buffer.from(buf.subarray(tailOffset, tailOffset + 65));
    }
  }

  // 4. COSE_Key CBOR map: validate kty=2 (EC2), crv=1 (P-256), and 32-byte x (-2) and y (-3)
  if (buf.length > 0 && (buf[0]! >> 5) === 5) {
    const { value } = decodeCborItem(buf, 0);
    if (!(value instanceof Map)) {
      throw new Error("Invalid COSE_Key: expected CBOR map");
    }
    if (value.get(1) !== 2) {
      throw new Error(`Invalid COSE_Key kty: expected 2 (EC2), got ${String(value.get(1))}`);
    }
    if (value.get(-1) !== 1) {
      throw new Error(`Invalid COSE_Key crv: expected 1 (P-256), got ${String(value.get(-1))}`);
    }
    const xCoord = value.get(-2);
    const yCoord = value.get(-3);
    if (!(xCoord instanceof Uint8Array) || xCoord.length !== 32) {
      throw new Error("Invalid COSE_Key x coordinate: expected 32-byte buffer");
    }
    if (!(yCoord instanceof Uint8Array) || yCoord.length !== 32) {
      throw new Error("Invalid COSE_Key y coordinate: expected 32-byte buffer");
    }
    return Buffer.concat([Buffer.from([0x04]), Buffer.from(xCoord), Buffer.from(yCoord)]);
  }

  throw new Error(
    `Unable to extract 65-byte uncompressed P-256 public key (received ${buf.length} bytes)`
  );
}

function readDerInteger(buf: Buffer, offset: number, seqEnd: number, label: string): { value: bigint; nextOffset: number } {
  if (offset >= seqEnd || buf[offset] !== 0x02) {
    throw new Error(`Expected ASN.1 INTEGER tag for ${label}`);
  }
  offset++;
  if (offset >= seqEnd) {
    throw new Error(`ASN.1 DER signature truncated at ${label} length`);
  }
  const len = buf[offset++]!;
  if (len === 0 || len > 33 || offset + len > seqEnd) {
    throw new Error(`Invalid ASN.1 DER ${label} integer length: ${len}`);
  }
  const slice = buf.subarray(offset, offset + len);
  if ((slice[0]! & 0x80) !== 0) {
    throw new Error(`ASN.1 DER ${label} integer must be non-negative`);
  }
  if (len === 33 && slice[0] !== 0x00) {
    throw new Error(`ASN.1 DER ${label} integer exceeds 32 bytes`);
  }
  return {
    value: bytesToBigInt(slice),
    nextOffset: offset + len,
  };
}

/**
 * Converts an ASN.1 DER-encoded ECDSA signature (or 64-byte raw r||s) into a
 * 64-byte compact P-256 signature with low-S normalization required by Soroban secp256r1_verify.
 */
export function derSignatureToCompactLowS(sigInput: Uint8Array): Buffer {
  const buf = Buffer.from(sigInput);
  let r: bigint;
  let s: bigint;

  if (buf.length === 64 && buf[0] !== 0x30) {
    r = bytesToBigInt(buf.subarray(0, 32));
    s = bytesToBigInt(buf.subarray(32, 64));
  } else {
    if (buf.length < 8 || buf[0] !== 0x30) {
      throw new Error("Invalid ASN.1 DER ECDSA signature header");
    }
    let offset = 1;
    let seqLen = buf[offset++]!;
    if (seqLen & 0x80) {
      const lenBytes = seqLen & 0x7f;
      if (lenBytes !== 1 || offset >= buf.length) {
        throw new Error("Invalid ASN.1 DER sequence length");
      }
      seqLen = buf[offset++]!;
    }
    const seqEnd = offset + seqLen;
    if (seqEnd > buf.length) {
      throw new Error("ASN.1 DER signature truncated");
    }
    if (seqEnd !== buf.length) {
      throw new Error("ASN.1 DER signature has trailing bytes");
    }

    const rParsed = readDerInteger(buf, offset, seqEnd, "r");
    const sParsed = readDerInteger(buf, rParsed.nextOffset, seqEnd, "s");
    if (sParsed.nextOffset !== seqEnd) {
      throw new Error("ASN.1 DER signature has trailing bytes inside sequence");
    }

    r = rParsed.value;
    s = sParsed.value;
  }

  if (s > P256_HALF_ORDER) {
    s = P256_CURVE_ORDER - s;
  }

  return Buffer.concat([bigIntToBytes32(r), bigIntToBytes32(s)]);
}

/**
 * Derives a deterministic 32-byte salt from a WebAuthn credential ID for AccountFactoryContract.
 */
export function derivePasskeySalt(credentialId: Uint8Array | string): Buffer {
  const idBytes =
    typeof credentialId === "string" ? Buffer.from(credentialId, "utf8") : Buffer.from(credentialId);
  return sha256(Buffer.concat([Buffer.from("VERITAG_PASSKEY_SALT_V1:", "utf8"), idBytes]));
}

/**
 * Parsed WebAuthn authenticatorData flags byte (byte index 32 per W3C WebAuthn spec).
 */
export interface AuthenticatorFlags {
  /** Bit 0 (0x01): User Present (UP) */
  up: boolean;
  /** Bit 2 (0x04): User Verified (UV) */
  uv: boolean;
  /** Bit 3 (0x08): Backup Eligibility (BE) */
  be: boolean;
  /** Bit 4 (0x10): Backup State (BS) */
  bs: boolean;
  /** Bit 6 (0x40): Attested Credential Data included (AT) */
  at: boolean;
  /** Bit 7 (0x80): Extension Data included (ED) */
  ed: boolean;
  /** Raw flags byte value */
  raw: number;
}

/**
 * Parses the flags bitmask from a WebAuthn authenticatorData buffer (minimum 37 bytes).
 */
export function parseAuthenticatorDataFlags(authData: Uint8Array): AuthenticatorFlags {
  if (authData.length < 37) {
    throw new Error(
      `Invalid WebAuthn authenticatorData length: expected at least 37 bytes, received ${authData.length}`,
    );
  }
  const flags = authData[32] ?? 0;
  return {
    up: (flags & 0x01) !== 0,
    uv: (flags & 0x04) !== 0,
    be: (flags & 0x08) !== 0,
    bs: (flags & 0x10) !== 0,
    at: (flags & 0x40) !== 0,
    ed: (flags & 0x80) !== 0,
    raw: flags,
  };
}

/**
 * Computes the WebAuthn challenge expected by PasskeyAccountContract:
 * `SHA256(signaturePayload || nonce.to_be_bytes())` where `nonce` is an unsigned 64-bit integer.
 */
export function computePasskeyChallenge(signaturePayload: Uint8Array, nonce: bigint | number): Buffer {
  if (typeof nonce === "number" && (!Number.isInteger(nonce) || nonce < 0)) {
    throw new Error("Passkey nonce must be a non-negative integer");
  }
  const n = typeof nonce === "number" ? BigInt(nonce) : nonce;
  if (n < 0n || n > 0xffffffffffffffffn) {
    throw new Error("Passkey nonce must be a valid u64 (0..2^64-1)");
  }
  const nonceBuf = Buffer.alloc(8);
  nonceBuf.writeBigUInt64BE(n, 0);
  return sha256(Buffer.concat([Buffer.from(signaturePayload), nonceBuf]));
}

export interface ParsedAuthenticatorData {
  rpIdHash: Buffer;
  flags: AuthenticatorFlags;
  signCount: number;
  aaguid?: Buffer;
  credentialId?: Buffer;
  cosePublicKey?: Buffer;
}

/**
 * Parses a WebAuthn authenticatorData buffer into its structured fields:
 * `rpIdHash`, `flags`, `signCount`, and (when AT flag is set) `aaguid`, `credentialId`, and `cosePublicKey`.
 */
export function parseAuthenticatorData(authData: Uint8Array): ParsedAuthenticatorData {
  const flags = parseAuthenticatorDataFlags(authData);
  const buf = Buffer.from(authData);
  const rpIdHash = Buffer.from(buf.subarray(0, 32));
  const signCount = buf.readUInt32BE(33);

  const result: ParsedAuthenticatorData = {
    rpIdHash,
    flags,
    signCount,
  };

  if (flags.at) {
    if (buf.length < 55) {
      throw new Error(
        `Truncated WebAuthn attestedCredentialData: expected at least 55 bytes, received ${buf.length}`,
      );
    }
    result.aaguid = Buffer.from(buf.subarray(37, 53));
    const credIdLen = buf.readUInt16BE(53);
    const credEnd = 55 + credIdLen;
    if (credEnd > buf.length) {
      throw new Error(
        `Truncated WebAuthn credentialId: expected ${credEnd} bytes, received ${buf.length}`,
      );
    }
    result.credentialId = Buffer.from(buf.subarray(55, credEnd));
    if (credEnd < buf.length) {
      const { nextOffset } = decodeCborItem(buf, credEnd);
      result.cosePublicKey = Buffer.from(buf.subarray(credEnd, nextOffset));
    }
  }

  return result;
}

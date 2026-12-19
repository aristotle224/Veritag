import { Buffer } from "buffer";
import { describe, expect, it } from "vitest";
import {
  P256_CURVE_ORDER,
  P256_HALF_ORDER,
  VeritagError,
  buildGs1DigitalLink,
  computePasskeyChallenge,
  derSignatureToCompactLowS,
  detectDelimiter,
  extractP256UncompressedPublicKey,
  generateQrLabelSheetSvg,
  generateQrSvg,
  generateQrZpl,
  parseAuthenticatorData,
  parseBatchIngestion,
  parseGs1DigitalLink,
  parseVerifyPath,
  sha256,
  validateBatchIngestion,
  validateGtinCheckDigit,
} from "../src/index.js";

describe("#283 batch ingestion hardening", () => {
  it("parses RFC 4180 quoted CSV fields with embedded commas, newlines, and escaped quotes", () => {
    const csv = [
      'serial,secret,metadata',
      '"SN-001","SEC-001","Line 1, ""quoted""\nLine 2"',
      '"SN-002","SEC-002","Plain, value"',
    ].join("\r\n");

    const units = parseBatchIngestion(csv);
    expect(units).toEqual([
      { serial: "SN-001", secret: "SEC-001", metadata: 'Line 1, "quoted"\nLine 2' },
      { serial: "SN-002", secret: "SEC-002", metadata: "Plain, value" },
    ]);
  });

  it("detects semicolon delimiters and parses semicolon-delimited CSVs", () => {
    expect(detectDelimiter("serial;secret;metadata")).toBe(";");
    const csv = "serial;secret;metadata\nSN-10;SEC-10;lot-A\nSN-11;SEC-11;lot-B";
    const units = parseBatchIngestion(csv);
    expect(units).toEqual([
      { serial: "SN-10", secret: "SEC-10", metadata: "lot-A" },
      { serial: "SN-11", secret: "SEC-11", metadata: "lot-B" },
    ]);
  });

  it("throws VeritagError on malformed JSON and preserves valid JSON object/array parsing", () => {
    expect(() => parseBatchIngestion("{bad json")).toThrow(VeritagError);
    expect(() => parseBatchIngestion("[1, 2,")).toThrow(VeritagError);

    expect(
      parseBatchIngestion(JSON.stringify({ units: [{ serial: "S1", secret: "P1" }] })),
    ).toEqual([{ serial: "S1", secret: "P1", metadata: undefined }]);
  });

  it("validates non-empty serial/secret, duplicate serials, and maxBatchSize", () => {
    const res = validateBatchIngestion(
      [
        { serial: "SN-1", secret: "SEC-1" },
        { serial: "", secret: "SEC-2" },
        { serial: "SN-1", secret: "" },
      ],
      { maxBatchSize: 2 },
    );

    expect(res.valid).toBe(false);
    expect(res.errors.some((e) => e.field === "batch")).toBe(true);
    expect(res.errors.some((e) => e.index === 1 && e.field === "serial")).toBe(true);
    expect(res.errors.some((e) => e.index === 2 && e.field === "serial")).toBe(true);
    expect(res.errors.some((e) => e.index === 2 && e.field === "secret")).toBe(true);

    expect(
      validateBatchIngestion(
        [
          { serial: "SN-1", secret: "SEC-1" },
          { serial: "SN-2", secret: "SEC-2" },
        ],
        { maxBatchSize: 2 },
      ),
    ).toEqual({ valid: true, errors: [] });
  });
});

describe("#285 QR SVG, ZPL, and label sheet generation", () => {
  it("escapes darkColor, lightColor, and caption attributes and validates margin/size", () => {
    const svg = generateQrSvg("https://veritag.app/v/B/1/S", {
      darkColor: '#000" onclick="alert(1)',
      lightColor: '#fff" onload="alert(2)',
      caption: 'SN <001> & "A"',
      rounded: true,
    });

    expect(svg).not.toContain('" onclick="');
    expect(svg).not.toContain('" onload="');
    expect(svg).toContain("&quot; onclick=&quot;");
    expect(svg).toContain("&lt;001&gt; &amp; &quot;A&quot;");
    expect(svg).toContain("<text ");

    expect(() => generateQrSvg("test", { margin: -1 })).toThrow(VeritagError);
    expect(() => generateQrSvg("test", { size: 0 })).toThrow(VeritagError);
    expect(() => generateQrSvg("test", { size: -10 })).toThrow(VeritagError);
  });

  it("generates valid Zebra ZPL commands", () => {
    const zpl = generateQrZpl("https://veritag.app/v/B/1/S", {
      magnification: 4,
      errorCorrection: "H",
      caption: "SN-001",
      labelWidth: 400,
      labelLength: 300,
    });

    expect(zpl.startsWith("^XA")).toBe(true);
    expect(zpl).toContain("^PW400");
    expect(zpl).toContain("^LL300");
    expect(zpl).toContain("^BQN,2,4");
    expect(zpl).toContain("^FDHA,https://veritag.app/v/B/1/S^FS");
    expect(zpl).toContain("^FDSN-001^FS");
    expect(zpl.endsWith("^XZ")).toBe(true);
  });

  it("generates a multi-label printable SVG sheet", () => {
    const sheet = generateQrLabelSheetSvg(
      [
        { payload: "https://veritag.app/v/B/1/S1", caption: "S1", label: "Unit 1" },
        { payload: "https://veritag.app/v/B/1/S2", caption: "S2", label: "Unit 2" },
        { payload: "https://veritag.app/v/B/1/S3", caption: "S3", label: "Unit 3" },
      ],
      { columns: 2, cellWidth: 160, cellHeight: 180, gap: 10, padding: 15 },
    );

    expect(sheet).toContain('viewBox="0 0 360 400"');
    expect(sheet).toContain('data-label-index="0"');
    expect(sheet).toContain('data-label-index="1"');
    expect(sheet).toContain('data-label-index="2"');
  });
});

describe("#286 WebAuthn DER/COSE hardening & PasskeyAccountContract helpers", () => {
  function buildDerSig(rBytes: Buffer, sBytes: Buffer): Buffer {
    const body = Buffer.concat([
      Buffer.from([0x02, rBytes.length]),
      rBytes,
      Buffer.from([0x02, sBytes.length]),
      sBytes,
    ]);
    return Buffer.concat([Buffer.from([0x30, body.length]), body]);
  }

  it("rejects truncated and trailing-byte DER signatures and accepts 31-byte scalars", () => {
    const r31 = Buffer.alloc(31, 0x11);
    const s31 = Buffer.alloc(31, 0x22);
    const valid31 = buildDerSig(r31, s31);

    const compact = derSignatureToCompactLowS(valid31);
    expect(compact.length).toBe(64);
    expect(compact[0]).toBe(0x00);
    expect(compact[32]).toBe(0x00);

    // Truncated DER
    expect(() => derSignatureToCompactLowS(valid31.subarray(0, valid31.length - 1))).toThrow();
    // Trailing byte DER
    expect(() =>
      derSignatureToCompactLowS(Buffer.concat([valid31, Buffer.from([0x00])])),
    ).toThrow();

    // High-S normalization check
    const highS = P256_HALF_ORDER + 5n;
    const highSBytes = Buffer.concat([
      Buffer.from([0x00]),
      Buffer.from(highS.toString(16).padStart(64, "0"), "hex"),
    ]);
    const normalized = derSignatureToCompactLowS(buildDerSig(r31, highSBytes));
    const parsedS = BigInt("0x" + normalized.subarray(32, 64).toString("hex"));
    expect(parsedS).toBe(P256_CURVE_ORDER - highS);
  });

  function buildCoseKey(kty: number, crv: number, x: Buffer, y: Buffer): Buffer {
    const encodeNeg = (n: number) => Buffer.from([0x20 | (-1 - n)]);
    const encodeBytes = (b: Buffer) => Buffer.concat([Buffer.from([0x58, b.length]), b]);
    return Buffer.concat([
      Buffer.from([0xa5]), // map of 5 pairs
      Buffer.from([0x01, kty]), // 1 (kty): kty
      Buffer.from([0x03, 0x26]), // 3 (alg): -7 (ES256)
      encodeNeg(-1),
      Buffer.from([crv]), // -1 (crv): crv
      encodeNeg(-2),
      encodeBytes(x), // -2 (x)
      encodeNeg(-3),
      encodeBytes(y), // -3 (y)
    ]);
  }

  it("decodes valid COSE_Key CBOR maps and rejects invalid kty, crv, or coordinate lengths", () => {
    const x = Buffer.alloc(32, 0xaa);
    const y = Buffer.alloc(32, 0xbb);
    const validCose = buildCoseKey(2, 1, x, y);

    const sec1 = extractP256UncompressedPublicKey(validCose);
    expect(sec1.length).toBe(65);
    expect(sec1[0]).toBe(0x04);
    expect(sec1.subarray(1, 33).equals(x)).toBe(true);
    expect(sec1.subarray(33, 65).equals(y)).toBe(true);

    expect(() => extractP256UncompressedPublicKey(buildCoseKey(3, 1, x, y))).toThrow();
    expect(() => extractP256UncompressedPublicKey(buildCoseKey(2, 2, x, y))).toThrow();
    expect(() =>
      extractP256UncompressedPublicKey(buildCoseKey(2, 1, Buffer.alloc(31, 0xaa), y)),
    ).toThrow();
  });

  it("computes PasskeyAccountContract challenge and parses authenticatorData", () => {
    const payload = Buffer.from("soroban-tx-payload");
    const nonce = 42n;
    const expectedNonce = Buffer.alloc(8);
    expectedNonce.writeBigUInt64BE(nonce, 0);
    expect(computePasskeyChallenge(payload, nonce).equals(sha256(Buffer.concat([payload, expectedNonce])))).toBe(
      true,
    );

    const rpIdHash = sha256("veritag.app");
    const flagsByte = 0x45; // UP | UV | AT
    const signCountBuf = Buffer.alloc(4);
    signCountBuf.writeUInt32BE(7, 0);
    const aaguid = Buffer.alloc(16, 0x12);
    const credId = Buffer.from("cred-abc-123");
    const credLenBuf = Buffer.alloc(2);
    credLenBuf.writeUInt16BE(credId.length, 0);
    const cose = buildCoseKey(2, 1, Buffer.alloc(32, 0x1a), Buffer.alloc(32, 0x2b));

    const authData = Buffer.concat([
      rpIdHash,
      Buffer.from([flagsByte]),
      signCountBuf,
      aaguid,
      credLenBuf,
      credId,
      cose,
    ]);

    const parsed = parseAuthenticatorData(authData);
    expect(parsed.rpIdHash.equals(rpIdHash)).toBe(true);
    expect(parsed.flags.up).toBe(true);
    expect(parsed.flags.uv).toBe(true);
    expect(parsed.flags.at).toBe(true);
    expect(parsed.signCount).toBe(7);
    expect(parsed.aaguid?.equals(aaguid)).toBe(true);
    expect(parsed.credentialId?.equals(credId)).toBe(true);
    expect(parsed.cosePublicKey?.equals(cose)).toBe(true);
  });
});

describe("#280 GS1 Digital Link & parseVerifyPath hardening", () => {
  it("returns null on malformed percent-encoding in parseVerifyPath", () => {
    expect(parseVerifyPath("/v/BRAND/BATCH/%E0%A4%A")).toBeNull();
    expect(parseVerifyPath("/v/%ZZ/BATCH/SN-1")).toBeNull();
  });

  it("validates GTIN-8, GTIN-12, GTIN-13, and GTIN-14 check digits", () => {
    expect(validateGtinCheckDigit("96385074")).toBe(true); // GTIN-8
    expect(validateGtinCheckDigit("036000291452")).toBe(true); // GTIN-12
    expect(validateGtinCheckDigit("4006381333931")).toBe(true); // GTIN-13
    expect(validateGtinCheckDigit("04006381333931")).toBe(true); // GTIN-14

    expect(validateGtinCheckDigit("4006381333932")).toBe(false); // bad check digit
    expect(validateGtinCheckDigit("1234567")).toBe(false); // invalid length
    expect(validateGtinCheckDigit("400638133393A")).toBe(false); // non-numeric
  });

  it("builds and parses GS1 Digital Link URIs in path and query formats", () => {
    const uri = buildGs1DigitalLink("https://id.veritag.app/", {
      gtin: "04006381333931",
      lot: "LOT-2026",
      serial: "SN/001",
    });
    expect(uri).toBe("https://id.veritag.app/01/04006381333931/10/LOT-2026/21/SN%2F001");

    expect(parseGs1DigitalLink(uri)).toEqual({
      gtin: "04006381333931",
      lot: "LOT-2026",
      serial: "SN/001",
    });

    // Query string AIs
    expect(
      parseGs1DigitalLink("https://id.veritag.app/01/04006381333931?10=LOT-Q&21=SER-Q"),
    ).toEqual({
      gtin: "04006381333931",
      lot: "LOT-Q",
      serial: "SER-Q",
    });

    // Without lot
    expect(parseGs1DigitalLink("https://id.veritag.app/01/04006381333931/21/SER-ONLY")).toEqual({
      gtin: "04006381333931",
      serial: "SER-ONLY",
    });

    // Invalid GTIN or malformed percent-encoding
    expect(parseGs1DigitalLink("https://id.veritag.app/01/04006381333939/21/SER-1")).toBeNull();
    expect(parseGs1DigitalLink("https://id.veritag.app/01/04006381333931/21/%E0%A4%A")).toBeNull();
  });
});

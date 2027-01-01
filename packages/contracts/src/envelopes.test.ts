import { describe, expect, test } from "vitest";
import envelopeVectors from "../../../vectors/v1/envelopes.json";
import negativeVectors from "../../../vectors/v1/negative.json";
import v2Vectors from "../../../vectors/v2/request.json";
import { parseKxe1Envelope, parseResponseEnvelope } from "./envelopes.js";
import { ALLOWED_KXE1_LENGTHS, ALLOWED_KXR1_LENGTHS, ALLOWED_KXR2_LENGTHS, MAX_KXR2_LENGTH } from "./protocol.js";

function decodeBase64Url(encoded: string): Uint8Array {
  const padding = "=".repeat((4 - (encoded.length % 4)) % 4);
  const binary = atob(encoded.replaceAll("-", "+").replaceAll("_", "/") + padding);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function encodeBase64Url(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.byteLength; offset += 32768) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + 32768)));
  }
  return btoa(chunks.join("")).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function resizeKxe1(encoded: string, length: number): string {
  const source = decodeBase64Url(encoded);
  const resized = new Uint8Array(length);
  resized.set(source.subarray(0, 62));
  return encodeBase64Url(resized);
}

function resizeKxr1(encoded: string, length: number): string {
  const source = decodeBase64Url(encoded);
  const resized = new Uint8Array(length);
  resized.set(source.subarray(0, 86));
  new DataView(resized.buffer).setUint32(50, length - 86);
  return encodeBase64Url(resized);
}

function resizeKxr2(encoded: string, length: number): string {
  const source = decodeBase64Url(encoded);
  const resized = new Uint8Array(length);
  resized.set(source.subarray(0, 1174));
  new DataView(resized.buffer).setUint32(50, length - 1174);
  return encodeBase64Url(resized);
}

describe("version 2 envelope headers", () => {
  test("parses every form as content mode 3", () => {
    for (const vector of v2Vectors.kxe1) {
      expect(parseKxe1Envelope(vector.envelopeBase64url)).toMatchObject({ contentMode: 3, factorMode: vector.factorMode, maxRetrievals: 0 });
    }
  });

  test("parses KXR2 at every allowed length and reports its version", () => {
    for (const length of ALLOWED_KXR2_LENGTHS) {
      const header = parseResponseEnvelope(resizeKxr2(v2Vectors.kxr2.envelopeBase64url, length));
      expect(header.bytes.byteLength).toBe(length);
      expect(header.enc.byteLength).toBe(1120);
      expect(header.version).toBe(2);
    }
    expect(Math.max(...ALLOWED_KXR2_LENGTHS)).toBe(MAX_KXR2_LENGTH);
  });

  test("never accepts a length of the other version", () => {
    for (const length of ALLOWED_KXR1_LENGTHS) expect(() => parseResponseEnvelope(resizeKxr2(v2Vectors.kxr2.envelopeBase64url, length))).toThrow();
    for (const length of ALLOWED_KXR2_LENGTHS) expect(() => parseResponseEnvelope(resizeKxr1(envelopeVectors.kxr1.envelopeBase64url, length))).toThrow();
  });

  test("rejects every malformed envelope", () => {
    for (const vector of v2Vectors.malformedContainers) {
      if (vector.container === "KXE1") expect(() => parseKxe1Envelope(vector.valueBase64url), vector.id).toThrow();
      if (vector.container === "KXR2") expect(() => parseResponseEnvelope(vector.valueBase64url), vector.id).toThrow();
    }
  });
});

describe("clear envelope headers", () => {
  test("parses every valid KXE1 vector", () => {
    for (const vector of envelopeVectors.kxe1) {
      const header = parseKxe1Envelope(vector.envelopeBase64url);
      expect(header.bytes.byteLength).toBe(vector.envelopeLength);
      expect(header.clientNotAfter).toBe(vector.clientNotAfter);
      expect(header.contentMode).toBe(vector.contentMode);
      expect(header.factorMode).toBe(vector.factorMode);
      expect(header.maxRetrievals).toBe(vector.maxRetrievals);
    }
  });

  test("parses the valid KXR1 vector", () => {
    const vector = envelopeVectors.kxr1;
    const header = parseResponseEnvelope(vector.envelopeBase64url);
    expect(header.bytes.byteLength).toBe(vector.envelopeLength);
    expect(header.ciphertextLength).toBe(vector.ciphertextLength);
    expect(header.clientNotAfter).toBe(vector.clientNotAfter);
    expect(header.version).toBe(1);
  });

  test("accepts every allowed boundary length", () => {
    const send = envelopeVectors.kxe1[0];
    if (send === undefined) {
      throw new Error("missing KXE1 fixture");
    }
    for (const length of ALLOWED_KXE1_LENGTHS) {
      expect(parseKxe1Envelope(resizeKxe1(send.envelopeBase64url, length)).bytes.byteLength).toBe(length);
    }
    for (const length of ALLOWED_KXR1_LENGTHS) {
      expect(parseResponseEnvelope(resizeKxr1(envelopeVectors.kxr1.envelopeBase64url, length)).bytes.byteLength).toBe(length);
    }
  });

  test("rejects all clear-header KXE1 negative vectors", () => {
    const rejectedIds = new Set([
      "kxe-bad-magic",
      "kxe-bad-suite",
      "kxe-unsupported-content-mode",
      "kxe-unsupported-factor",
      "kxe-nonzero-flags",
      "kxe-unsafe-timestamp",
      "kxe-send-zero-retrievals",
      "kxe-send-too-many-retrievals",
      "kxe-send-nonzero-schema-digest",
      "kxe-schema-nonzero-retrievals",
      "kxe-truncated"
    ]);
    const vectors = negativeVectors.malformedContainers.filter((vector) => rejectedIds.has(vector.id));
    expect(vectors).toHaveLength(rejectedIds.size);
    for (const vector of vectors) {
      expect(() => parseKxe1Envelope(vector.valueBase64url), vector.id).toThrow();
    }
  });

  test("rejects every clear-header KXR1 negative vector", () => {
    const vectors = negativeVectors.malformedContainers.filter((vector) => vector.container === "KXR1");
    expect(vectors.length).toBeGreaterThan(0);
    for (const vector of vectors) {
      expect(() => parseResponseEnvelope(vector.valueBase64url), vector.id).toThrow();
    }
  });

  test("rejects cross-container envelope confusion", () => {
    expect(() => parseKxe1Envelope(envelopeVectors.kxr1.envelopeBase64url)).toThrow();
    expect(() => parseResponseEnvelope(envelopeVectors.kxe1[0]?.envelopeBase64url)).toThrow();
  });
});

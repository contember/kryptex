import { describe, expect, it } from "vitest";
import { MAX_FIELDS, MAX_VALUE_UTF8_BYTES } from "@kryptex/contracts/protocol";
import type { RequestSchemaPayload } from "@kryptex/contracts/payloads";
import { encodeBase64Url, encodePayload, selectBucketLength } from "@kryptex/crypto";

import { isValidCrockfordFactor, normalizeCrockfordFactor, requiredArtifactsWording, requestResponse, requiredReceiptSaved, utf8ByteLength, validatePassphrase, validateRequestAnswers, validateRequestDraft, validateSendDraft } from "./validation";

describe("passphrase validation", () => {
  it("counts UTF-8 bytes rather than JavaScript characters", () => {
    expect(utf8ByteLength("příliš krátké")).toBe(18);
    expect(validatePassphrase("příliš krátké", "příliš krátké").valid).toBe(true);
  });

  it("requires 8 through 256 bytes and an exact confirmation", () => {
    expect(validatePassphrase("1234567", "1234567").valid).toBe(false);
    expect(validatePassphrase("12345678", "12345678").valid).toBe(true);
    expect(validatePassphrase("123456789012", "123456789012").valid).toBe(true);
    expect(validatePassphrase("123456789012", "123456789013").valid).toBe(false);
    expect(validatePassphrase("x".repeat(257), "x".repeat(257)).valid).toBe(false);
  });

  it("accepts a short passphrase but never calls it strong", () => {
    const short = validatePassphrase("12345678", "12345678");
    expect(short.strength).toBe("weak");
    expect(short.message).toContain("can be guessed");
    expect(validatePassphrase("1234567", "1234567").strength).toBe("short");
    expect(validatePassphrase("123456789012", "123456789012").strength).toBe("fair");
  });
});

describe("receipt custody state", () => {
  it("requires the primary artifact and a separate generated factor when configured", () => {
    expect(requiredReceiptSaved(false, "second-key", true)).toBe(false);
    expect(requiredReceiptSaved(true, "second-key", false)).toBe(false);
    expect(requiredReceiptSaved(true, "second-key", true)).toBe(true);
    expect(requiredReceiptSaved(true, "passphrase", false)).toBe(true);
    expect(requiredReceiptSaved(true, "link-only", false)).toBe(true);
  });

  it("also requires a private pickup link when one is issued", () => {
    expect(requiredReceiptSaved(true, "second-key", true, false)).toBe(false);
    expect(requiredReceiptSaved(true, "second-key", true, true)).toBe(true);
    expect(requiredReceiptSaved(true, "passphrase", false, false)).toBe(false);
    expect(requiredReceiptSaved(true, "passphrase", false, true)).toBe(true);
  });

  it("describes one, two, and three required artifacts clearly", () => {
    expect(requiredArtifactsWording(1)).toBe("the required part");
    expect(requiredArtifactsWording(2)).toBe("both required parts");
    expect(requiredArtifactsWording(3)).toBe("all three required parts");
  });
});

describe("Crockford second-key validation", () => {
  const zeroFactor = "0".repeat(26);

  it("accepts ungrouped input and returns the canonical grouped display", () => {
    expect(normalizeCrockfordFactor(zeroFactor)).toBe("00000-00000-00000-00000-000000");
  });

  it("accepts aliases and canonical hyphen positions", () => {
    expect(isValidCrockfordFactor("OOOOO-OOOOO-OOOOO-OOOOO-OOOOOO")).toBe(true);
  });

  it("rejects short, misplaced, whitespace, U, and nonzero padding-bit input", () => {
    expect(isValidCrockfordFactor("0".repeat(12))).toBe(false);
    expect(isValidCrockfordFactor(`0-${"0".repeat(25)}`)).toBe(false);
    expect(isValidCrockfordFactor(`${"0".repeat(25)} `)).toBe(false);
    expect(isValidCrockfordFactor(`${"0".repeat(25)}U`)).toBe(false);
    expect(isValidCrockfordFactor(`${"0".repeat(25)}1`)).toBe(false);
  });
});

function requestSchema(count: number): RequestSchemaPayload {
  return {
    fields: Array.from({ length: count }, (_, index) => ({ help: "", id: `item000${index + 1}`, label: `Item ${index + 1}`, required: true, type: "long-text" })),
    kind: "request-schema-v2",
    recipientPublicKey: encodeBase64Url(new Uint8Array(1216)),
    title: "Request"
  };
}

describe("local payload limits", () => {
  it("validates send text and structured fields in UTF-8 bytes", () => {
    expect(validateSendDraft("text", "x".repeat(262_144), []).valid).toBe(true);
    expect(validateSendDraft("text", `${"x".repeat(262_143)}€`, []).message).toContain("262144");
    expect(validateSendDraft("fields", "", [{ label: "x".repeat(120), type: "secret", value: "secret" }]).valid).toBe(true);
    expect(validateSendDraft("fields", "", [{ label: `${"x".repeat(119)}€`, type: "secret", value: "secret" }]).message).toContain("labels");
  });

  it("counts optional instructions inside the 32-item request schema", () => {
    const fields = Array.from({ length: 31 }, (_, index) => ({ help: "", label: `Field ${index + 1}` }));
    expect(validateRequestDraft("Title", "Instructions", fields).valid).toBe(true);
    expect(validateRequestDraft("Title", "Instructions", [...fields, { help: "", label: "Overflow" }]).message).toContain("including instructions");
    expect(validateRequestDraft(`${"x".repeat(119)}€`, "", fields).message).toContain("title");
  });

  it("blocks missing and oversized request answers before sealing", () => {
    const schema = requestSchema(1);
    expect(validateRequestAnswers(schema, {}).message).toContain("Item 1");
    expect(validateRequestAnswers(schema, { item0001: "x".repeat(262_144) }).valid).toBe(true);
    expect(validateRequestAnswers(schema, { item0001: `${"x".repeat(262_143)}€` }).message).toContain("262144");
  });

  it("blocks answers that fit one by one but not together, and says by how much", () => {
    const schema = requestSchema(MAX_FIELDS);
    const answers: Record<string, string> = Object.fromEntries(schema.fields.map((field) => [field.id, "x"]));
    for (const id of ["item0001", "item0002", "item0003"]) answers[id] = "é\n\"".repeat(50_000);
    const used = encodePayload(requestResponse(schema, answers)).byteLength;
    answers["item0004"] = "x".repeat(1 + 1_048_572 - used);
    expect(answers["item0004"].length).toBeLessThan(MAX_VALUE_UTF8_BYTES);
    expect(validateRequestAnswers(schema, answers).valid).toBe(true);
    expect(selectBucketLength(encodePayload(requestResponse(schema, answers)).byteLength)).toBe(1_048_576);

    const tooLong = { ...answers, item0004: `${answers["item0004"]}123` };
    expect(validateRequestAnswers(schema, tooLong)).toEqual({ message: "The answers are too long together. Shorten them by 3 bytes.", valid: false });
    expect(() => selectBucketLength(encodePayload(requestResponse(schema, tooLong)).byteLength)).toThrow();
  });
});

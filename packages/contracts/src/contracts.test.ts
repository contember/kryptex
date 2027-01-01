import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import v2Vectors from "../../../vectors/v2/request.json";
import jcsVectors from "../../../vectors/v1/jcs.json";
import {
  parseCreatePermitRequestJson,
  parseRequestSubmitResponse,
  parseSendRetrieveRequest
} from "./api.js";
import { ALLOWED_TTL_SECONDS, isTtlSeconds } from "./protocol.js";
import {
  parseRequestResponsePayload,
  parseRequestSchemaPayload,
  parseSendPayload,
  serializeCanonicalPayload
} from "./payloads.js";

function vectorObject(id: string): unknown {
  return jcsVectors.payloads.find((candidate) => candidate.id === id)?.object;
}

function vectorCanonicalJson(id: string): string | undefined {
  return jcsVectors.payloads.find((candidate) => candidate.id === id)?.jcs;
}

describe("canonical payload contracts", () => {
  test("matches every JCS payload vector", () => {
    const sendText = parseSendPayload(vectorObject("send-text"));
    const sendFields = parseSendPayload(vectorObject("send-fields"));
    const schema = parseRequestSchemaPayload(vectorObject("request-schema"));
    const response = parseRequestResponsePayload(vectorObject("request-response"), schema);

    expect(serializeCanonicalPayload(sendText)).toBe(vectorCanonicalJson("send-text"));
    expect(serializeCanonicalPayload(sendFields)).toBe(vectorCanonicalJson("send-fields"));
    expect(serializeCanonicalPayload(schema)).toBe(vectorCanonicalJson("request-schema"));
    expect(serializeCanonicalPayload(response)).toBe(vectorCanonicalJson("request-response"));
  });

  test("parses the version 2 schema and ties the key length to its kind", () => {
    const schema = parseRequestSchemaPayload(JSON.parse(v2Vectors.schemaJcs));
    expect(schema.kind).toBe("request-schema-v2");
    expect(serializeCanonicalPayload(schema)).toBe(v2Vectors.schemaJcs);
    expect(serializeCanonicalPayload(parseRequestResponsePayload(JSON.parse(v2Vectors.responseJcs), schema))).toBe(v2Vectors.responseJcs);

    const v1Schema = parseRequestSchemaPayload(vectorObject("request-schema"));
    expect(() => parseRequestSchemaPayload({ ...schema, kind: "request-schema" })).toThrow();
    expect(() => parseRequestSchemaPayload({ ...v1Schema, kind: "request-schema-v2" })).toThrow();
    expect(() => parseRequestSchemaPayload({ ...schema, kind: "request-schema-v3" })).toThrow();
    expect(() => parseRequestResponsePayload(JSON.parse(v2Vectors.responseJcs), v1Schema)).toThrow();
  });

  test("rejects extra fields and invalid answer ordering", () => {
    expect(() => parseSendPayload({ extra: true, kind: "text", text: "secret" })).toThrow();
    expect(() =>
      parseRequestResponsePayload({
        answers: [
          { id: "context1", value: "second" },
          { id: "apitoken", value: "first" }
        ],
        kind: "request-response",
        schema: vectorObject("request-schema")
      })
    ).toThrow();
  });

  test("rejects invalid nested schema and payload invariants", () => {
    expect(() =>
      parseRequestSchemaPayload({
        fields: [
          { help: "", id: "duplicate", label: "First", required: false, type: "text" },
          { help: "", id: "duplicate", label: "Second", required: false, type: "secret" }
        ],
        kind: "request-schema",
        recipientPublicKey: "jwp2f1_qwgefetCrLPDupxPHHk-nBnS2K1nuNMmYgSY",
        title: "Duplicate IDs"
      })
    ).toThrow();
    expect(() =>
      parseRequestSchemaPayload({
        fields: [{ help: "", id: "notice001", label: "Notice", required: true, type: "instruction" }],
        kind: "request-schema",
        recipientPublicKey: "jwp2f1_qwgefetCrLPDupxPHHk-nBnS2K1nuNMmYgSY",
        title: "Required instruction"
      })
    ).toThrow();
    expect(() => parseSendPayload({ kind: "text", text: "\ud800" })).toThrow();
    expect(() =>
      parseSendPayload({ fields: [{ extra: false, label: "Key", type: "secret", value: "secret" }], kind: "fields" })
    ).toThrow();
    expect(() =>
      parseSendPayload({ fields: [{ label: "Key", type: "instruction", value: "secret" }], kind: "fields" })
    ).toThrow();
  });

  test("rejects empty required answers and a substituted trusted schema", () => {
    const schema = parseRequestSchemaPayload(vectorObject("request-schema"));
    const response = vectorObject("request-response");
    expect(() =>
      parseRequestResponsePayload(
        {
          answers: [
            { id: "apitoken", value: "" },
            { id: "context1", value: "" }
          ],
          kind: "request-response",
          schema
        },
        schema
      )
    ).toThrow();
    const substituted = parseRequestSchemaPayload({
      fields: schema.fields,
      kind: "request-schema",
      recipientPublicKey: schema.recipientPublicKey,
      title: "Substituted title"
    });
    expect(() => parseRequestResponsePayload(response, substituted)).toThrow();
  });
});

describe("HTTP API contracts", () => {
  test("rejects duplicate JSON keys before object parsing", () => {
    expect(() =>
      parseCreatePermitRequestJson(
        '{"requestId":"550e8400-e29b-41d4-a716-446655440000","requestId":"550e8400-e29b-41d4-a716-446655440000","turnstileResponse":"token"}'
      )
    ).toThrow(/duplicate/u);
  });

  test("accepts canonical locator and token lengths", () => {
    expect(
      parseSendRetrieveRequest({
        locator: "cHFyc3R1dnd4eXp7fH1-fw",
        retrieveToken: "XjRiA1HoeeUaoQOPidcGWU_2lcqoMPhmtt3-exx8hPo"
      })
    ).toEqual({
      locator: "cHFyc3R1dnd4eXp7fH1-fw",
      retrieveToken: "XjRiA1HoeeUaoQOPidcGWU_2lcqoMPhmtt3-exx8hPo"
    });
  });

  test("rejects non-canonical base64url and extra response fields", () => {
    expect(() =>
      parseSendRetrieveRequest({
        locator: "cHFyc3R1dnd4eXp7fH1-fw=",
        retrieveToken: "XjRiA1HoeeUaoQOPidcGWU_2lcqoMPhmtt3-exx8hPo"
      })
    ).toThrow();
    expect(() =>
      parseRequestSubmitResponse({
        extra: true,
        receipt: "XjRiA1HoeeUaoQOPidcGWU_2lcqoMPhmtt3-exx8hPo"
      })
    ).toThrow();
  });
});

describe("resource lifetimes", () => {
  test("accepts only the published ladder from 15 minutes to 30 days", () => {
    expect(ALLOWED_TTL_SECONDS).toEqual([900, 3600, 28800, 86400, 259200, 604800, 1209600, 2592000]);
    for (const ttl of ALLOWED_TTL_SECONDS) expect(isTtlSeconds(ttl)).toBe(true);
    for (const rejected of [0, -900, 899, 1800, 2592001, 5184000, 900.5, Number.NaN]) {
      expect(isTtlSeconds(rejected), String(rejected)).toBe(false);
    }
  });

  test("keeps the R2 orphan backstop above the longest lifetime", () => {
    // The rule is set by hand; its documented value is the one operators apply, so a lifetime change must raise it here.
    const lifecycle = readFileSync(fileURLToPath(new URL("../../../docs/reference/r2-lifecycle.md", import.meta.url)), "utf8");
    const expireDays = Number(/^\| `kryptex-v1-candidate-backstop` \| `v1\/candidates\/` \| (\d+) days \|$/mu.exec(lifecycle)?.[1]);
    const commandDays = [...lifecycle.matchAll(/^npx wrangler r2 bucket lifecycle add kryptex-ciphertext kryptex-v1-candidate-backstop v1\/candidates\/ --expire-days (\d+)$/gmu)].map((match) => Number(match[1]));
    const maximumTtlDays = Math.max(...ALLOWED_TTL_SECONDS) / 86_400;
    // Committed ciphertext keeps its v1/candidates/ key, so a shorter rule would delete live objects.
    expect(expireDays).toBeGreaterThan(maximumTtlDays);
    expect(commandDays.length).toBeGreaterThan(0);
    for (const days of commandDays) expect(days).toBe(expireDays);
  });
});

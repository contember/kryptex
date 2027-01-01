import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import type { RequestResponsePayload, RequestSchemaPayload } from "@kryptex/contracts/payloads";
import type { FactorMode } from "@kryptex/contracts/protocol";
import { describe, expect, test } from "vitest";
import v1Bundles from "../../../vectors/v1/bundles.json";
import v1Envelopes from "../../../vectors/v1/envelopes.json";
import v1Keys from "../../../vectors/v1/key-schedules.json";
import fixtures from "../../../vectors/v2/request.json";
import upstream from "../../../vectors/v2/upstream.json";
import {
  decodeBase64Url,
  decodeBundle,
  decodeRequestResponsePayload,
  decodeRequestSchemaPayload,
  decryptRequestSchemaEnvelope,
  decryptSendEnvelope,
  deriveRecipientKeyPair,
  deriveRequestOwnerKeys,
  deriveRequestWriteKeys,
  encodeBase64Url,
  encodeBundle,
  encodePayload,
  encryptRequestSchemaEnvelope,
  openRequestResponse,
  parseKxe1Header,
  parseResponseHeader,
  receiptBase64Url,
  sealRequestResponse,
  sha256,
  utf8,
  type OpenResponseOptions,
  type RequestWriteBundle
} from "./index.js";
import { encryptRequestSchemaEnvelopeWithTestNonce } from "./kxe1.js";
import { encodePaddedPlaintext } from "./plaintext.js";

const NOW = 1_800_000_000;

function fromHex(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length: value.length / 2 }, (_, index) => Number.parseInt(value.slice(index * 2, index * 2 + 2), 16));
}

function hex(value: Uint8Array): string {
  return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function pattern(offset: number, length: number): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length }, (_, index) => (offset + index) & 0xff);
}

function flip(source: Uint8Array, offset: number): Uint8Array<ArrayBuffer> {
  const output = Uint8Array.from(source);
  output[offset] = (output[offset] ?? 0) ^ 1;
  return output;
}

function factorMode(value: number): FactorMode {
  if (value !== 0 && value !== 1 && value !== 2) throw new Error("bad vector mode");
  return value;
}

function writeBundle(source: readonly { readonly base64url: string; readonly id: string }[], id: string): RequestWriteBundle {
  const bundle = decodeBundle(source.find((candidate) => candidate.id === id)?.base64url ?? "");
  if (bundle.kind !== 3) throw new Error("wrong write bundle fixture");
  return bundle;
}

const linkV2 = writeBundle(fixtures.bundles, "request-write-none");
const linkV1 = writeBundle(v1Bundles.bundles, "request-write-none");
const schemaKey = fromHex(fixtures.write[0]?.schemaKeyHex ?? "");
const answerEnvelope = decodeBase64Url(fixtures.kxr2.envelopeBase64url);
const openOptions: OpenResponseOptions = {
  envelope: answerEnvelope,
  expectedClientNotAfter: fixtures.clientNotAfter,
  nowSeconds: NOW,
  recipientSeed: fromHex(fixtures.owner.recipientPrivateKeyHex),
  requestLocator: fromHex(fixtures.requestLocatorHex),
  serverExpiresAt: fixtures.serverExpiresAt,
  version: 2
};

describe("published X-Wing vectors", () => {
  test("matches key generation, encapsulation, and decapsulation of the X-Wing draft", async () => {
    const kem = new XWing();
    expect(upstream.xWing.cases).toHaveLength(3);
    for (const fixture of upstream.xWing.cases) {
      const pair = await deriveRecipientKeyPair(2, fromHex(fixture.skHex));
      expect(hex(pair.publicKey)).toBe(fixture.pkHex);
      expect(hex(pair.privateKey)).toBe(fixture.skHex);
      const sent = await kem.encap({ ekm: fromHex(fixture.eseedHex), recipientPublicKey: await kem.deserializePublicKey(pair.publicKey) });
      expect(hex(new Uint8Array(sent.enc))).toBe(fixture.ctHex);
      expect(hex(new Uint8Array(sent.sharedSecret))).toBe(fixture.ssHex);
      const received = await kem.decap({ enc: fromHex(fixture.ctHex), recipientKey: await kem.deserializePrivateKey(pair.privateKey) });
      expect(hex(new Uint8Array(received))).toBe(fixture.ssHex);
    }
  });

  test("matches the shared secret of the HPKE draft", async () => {
    const kem = new XWing();
    const pair = await deriveRecipientKeyPair(2, fromHex(upstream.hpke.skHex));
    expect(hex(pair.publicKey)).toBe(upstream.hpke.pkHex);
    const secret = await kem.decap({ enc: fromHex(upstream.hpke.encHex), recipientKey: await kem.deserializePrivateKey(pair.privateKey) });
    expect(hex(new Uint8Array(secret))).toBe(upstream.hpke.sharedSecretHex);
  });
});

describe("version 2 request fixtures", () => {
  test("matches every key schedule", async () => {
    for (const fixture of fixtures.write) {
      const keys = await deriveRequestWriteKeys(2, fromHex(fixtures.writeSeedHex), factorMode(fixture.factorMode), fromHex(fixture.factorHex));
      expect(hex(keys.schemaKey), fixture.factorModeName).toBe(fixture.schemaKeyHex);
      expect(encodeBase64Url(keys.writeToken), fixture.factorModeName).toBe(fixture.writeTokenBase64url);
    }
    const owner = await deriveRequestOwnerKeys(2, fromHex(fixtures.ownerSeedHex));
    expect(encodeBase64Url(owner.ownerToken)).toBe(fixtures.owner.ownerTokenBase64url);
    expect(hex(owner.recipientSeed)).toBe(fixtures.owner.recipientPrivateKeyHex);
    const pair = await deriveRecipientKeyPair(2, owner.recipientSeed);
    expect(encodeBase64Url(pair.publicKey)).toBe(fixtures.owner.recipientPublicKeyBase64url);
  });

  test("round-trips every bundle and binds the form by its digest", () => {
    for (const fixture of fixtures.bundles) {
      const bundle = decodeBundle(fixture.base64url);
      expect(bundle, fixture.id).toMatchObject({ kind: fixture.kind, version: 2 });
      expect(encodeBundle(bundle), fixture.id).toBe(fixture.base64url);
      if (bundle.kind === 3) {
        if (bundle.version !== 2) throw new Error("wrong bundle version");
        expect(hex(bundle.schemaDigest)).toBe(fixtures.schemaDigestHex);
      }
    }
  });

  test("opens and rebuilds every form", async () => {
    for (const fixture of fixtures.kxe1) {
      const key = fromHex(fixtures.write[fixture.factorMode]?.schemaKeyHex ?? "");
      const bundle = writeBundle(fixtures.bundles, fixture.id.replace("request-schema-", "request-write-"));
      const opened = await decryptRequestSchemaEnvelope(decodeBase64Url(fixture.envelopeBase64url), key, bundle, fixtures.serverExpiresAt, NOW);
      expect(opened.header.contentMode).toBe(3);
      expect(new TextDecoder().decode(encodePayload(opened.payload))).toBe(fixtures.schemaJcs);
      const rebuilt = await encryptRequestSchemaEnvelopeWithTestNonce(
        { clientNotAfter: fixtures.clientNotAfter, factorMode: factorMode(fixture.factorMode), payload: opened.payload, schemaKey: key },
        fromHex(fixture.nonceHex),
        (length) => pattern(fixture.paddingOffset, length)
      );
      expect(encodeBase64Url(rebuilt), fixture.id).toBe(fixture.envelopeBase64url);
    }
  });

  test("opens the answer sealed by the Go standard library", async () => {
    const opened = await openRequestResponse(openOptions);
    expect(new TextDecoder().decode(encodePayload(opened.payload))).toBe(fixtures.responseJcs);
    expect(opened.header.version).toBe(2);
    expect(await receiptBase64Url(answerEnvelope)).toBe(fixtures.kxr2.receiptBase64url);
  });

  test("seals answers that open, with a fresh encapsulation in both halves each time", async () => {
    const payload = decodeRequestResponsePayload(utf8(fixtures.responseJcs));
    const options = { bundle: linkV2, expectedClientNotAfter: fixtures.clientNotAfter, payload, schemaDigest: fromHex(fixtures.schemaDigestHex) };
    const first = await sealRequestResponse(options);
    const second = await sealRequestResponse(options);
    expect(first).toHaveLength(5286);
    expect(parseResponseHeader(first).enc).toHaveLength(1120);
    for (const [start, end] of [[0, 1088], [1088, 1120]] as const) {
      expect(parseResponseHeader(first).enc.slice(start, end), String(start)).not.toEqual(parseResponseHeader(second).enc.slice(start, end));
    }
    expect((await openRequestResponse({ ...openOptions, envelope: first })).payload).toEqual(payload);
  });

  test("rejects every malformed container", () => {
    for (const fixture of fixtures.malformedContainers) {
      const parse = { KXB1: () => decodeBundle(fixture.valueBase64url), KXE1: () => parseKxe1Header(decodeBase64Url(fixture.valueBase64url)), KXR2: () => parseResponseHeader(decodeBase64Url(fixture.valueBase64url)) }[fixture.container];
      if (parse === undefined) throw new Error("unknown container");
      expect(parse, fixture.id).toThrow();
    }
  });
});

/** Seals to the fixture owner without the checks of the production writer. */
async function forgeAnswer(payload: RequestResponsePayload, schemaDigest: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const suite = new CipherSuite({ aead: new Aes256Gcm(), kdf: new HkdfSha256(), kem: new XWing() });
  const pair = await deriveRecipientKeyPair(2, openOptions.recipientSeed);
  const sender = await suite.createSenderContext({
    info: Uint8Array.from([...utf8("kryptex/v2/request/response"), ...openOptions.requestLocator, ...schemaDigest]),
    recipientPublicKey: await suite.kem.deserializePublicKey(pair.publicKey)
  });
  const header = answerEnvelope.slice(0, 54 + 1120);
  header.set(schemaDigest, 16);
  header.set(new Uint8Array(sender.enc), 54);
  const ciphertext = new Uint8Array(await sender.seal(encodePaddedPlaintext(encodePayload(payload)), header));
  return Uint8Array.from([...header, ...ciphertext]);
}

describe("version 2 answer integrity", () => {
  test("rejects an answer whose embedded form differs from the digest in its header", async () => {
    const genuine = decodeRequestResponsePayload(utf8(fixtures.responseJcs));
    const digest = fromHex(fixtures.schemaDigestHex);
    expect((await openRequestResponse({ ...openOptions, envelope: await forgeAnswer(genuine, digest) })).payload).toEqual(genuine);
    const relabelled = await forgeAnswer({ ...genuine, schema: { ...genuine.schema, title: "Another form" } }, digest);
    await expect(openRequestResponse({ ...openOptions, envelope: relabelled })).rejects.toMatchObject({ code: "context_mismatch" });
  });

  test("rejects an answer whose form names the key of another owner", async () => {
    const genuine = decodeRequestResponsePayload(utf8(fixtures.responseJcs));
    const other = await deriveRecipientKeyPair(2, pattern(9, 32));
    const schema: RequestSchemaPayload = { ...genuine.schema, recipientPublicKey: encodeBase64Url(other.publicKey) };
    const envelope = await forgeAnswer({ ...genuine, schema }, await sha256(encodePayload(schema)));
    await expect(openRequestResponse({ ...openOptions, envelope })).rejects.toMatchObject({ code: "context_mismatch" });
  });

  test("never seals to an ML-KEM key with a coefficient out of range", async () => {
    const genuine = decodeRequestResponsePayload(utf8(fixtures.responseJcs));
    const publicKey = decodeBase64Url(genuine.schema.recipientPublicKey);
    // Two 12-bit coefficients of 4095; FIPS 203 allows at most 3328.
    publicKey.set([0xff, 0xff, 0xff], 0);
    const schema: RequestSchemaPayload = { ...genuine.schema, recipientPublicKey: encodeBase64Url(publicKey) };
    const schemaDigest = await sha256(encodePayload(schema));
    if (linkV2.version !== 2) throw new Error("wrong bundle version");
    await expect(sealRequestResponse({ bundle: { ...linkV2, schemaDigest }, expectedClientNotAfter: fixtures.clientNotAfter, payload: { ...genuine, schema }, schemaDigest })).rejects.toMatchObject({ code: "crypto_failed" });
  });

  test("rejects a change in the ML-KEM half, the X25519 half, the header, or the ciphertext", async () => {
    for (const offset of [16, 54, 54 + 1087, 54 + 1088, 54 + 1119, 54 + 1120, answerEnvelope.length - 1]) {
      await expect(openRequestResponse({ ...openOptions, envelope: flip(answerEnvelope, offset) }), String(offset)).rejects.toThrow();
    }
  });

  test("rejects a wrong private key and a wrong request locator", async () => {
    await expect(openRequestResponse({ ...openOptions, recipientSeed: flip(openOptions.recipientSeed, 0) })).rejects.toMatchObject({ code: "decryption_failed" });
    await expect(openRequestResponse({ ...openOptions, requestLocator: flip(openOptions.requestLocator, 0) })).rejects.toMatchObject({ code: "decryption_failed" });
  });
});

describe("no downgrade between versions", () => {
  test("gives the two versions unrelated keys from the same seeds", async () => {
    const seed = fromHex(fixtures.writeSeedHex);
    const [write1, write2, owner1, owner2] = await Promise.all([
      deriveRequestWriteKeys(1, seed, 0), deriveRequestWriteKeys(2, seed, 0), deriveRequestOwnerKeys(1, seed), deriveRequestOwnerKeys(2, seed)
    ]);
    const values = [write1.schemaKey, write1.writeToken, write2.schemaKey, write2.writeToken, owner1.ownerToken, owner1.recipientSeed, owner2.ownerToken, owner2.recipientSeed].map(hex);
    expect(new Set(values).size).toBe(values.length);
  });

  test("never opens an answer of the other version", async () => {
    const v1Answer = decodeBase64Url(v1Envelopes.kxr1.envelopeBase64url);
    await expect(openRequestResponse({ ...openOptions, envelope: v1Answer })).rejects.toMatchObject({ code: "context_mismatch" });
    await expect(openRequestResponse({ ...openOptions, recipientSeed: fromHex(v1Keys.request[0]?.hpkeIkmHex ?? ""), version: 1 })).rejects.toMatchObject({ code: "context_mismatch" });
  });

  test("never opens a form of the other version or as a send", async () => {
    const formV2 = decodeBase64Url(fixtures.kxe1[0]?.envelopeBase64url ?? "");
    const formV1 = decodeBase64Url(v1Envelopes.kxe1.find((candidate) => candidate.id === "request-schema-none")?.envelopeBase64url ?? "");
    await expect(decryptRequestSchemaEnvelope(formV2, schemaKey, linkV1, fixtures.serverExpiresAt, NOW)).rejects.toMatchObject({ code: "context_mismatch" });
    await expect(decryptRequestSchemaEnvelope(formV1, fromHex(v1Keys.request[0]?.schemaKeyHex ?? ""), linkV2, fixtures.serverExpiresAt, NOW)).rejects.toMatchObject({ code: "context_mismatch" });
    await expect(decryptSendEnvelope(formV2, schemaKey, 0, fixtures.serverExpiresAt, NOW)).rejects.toMatchObject({ code: "context_mismatch" });
  });

  test("rejects a form whose key or text the write link does not vouch for", async () => {
    const other = await deriveRecipientKeyPair(2, pattern(9, 32));
    const genuine = decodeRequestSchemaPayload(utf8(fixtures.schemaJcs));
    for (const altered of [{ ...genuine, recipientPublicKey: encodeBase64Url(other.publicKey) }, { ...genuine, title: "Root password" }]) {
      const form = await encryptRequestSchemaEnvelope({ clientNotAfter: fixtures.clientNotAfter, factorMode: 0, payload: altered, schemaKey });
      await expect(decryptRequestSchemaEnvelope(form, schemaKey, linkV2, fixtures.serverExpiresAt, NOW), altered.title).rejects.toMatchObject({ code: "context_mismatch" });

      const response: RequestResponsePayload = { ...decodeRequestResponsePayload(utf8(fixtures.responseJcs)), schema: altered };
      const schemaDigest = await sha256(encodePayload(altered));
      await expect(sealRequestResponse({ bundle: linkV2, expectedClientNotAfter: fixtures.clientNotAfter, payload: response, schemaDigest }), altered.title).rejects.toMatchObject({ code: "context_mismatch" });
    }
  });

  test("never seals a version 2 form for a version 1 link", async () => {
    const payload = decodeRequestResponsePayload(utf8(fixtures.responseJcs));
    await expect(sealRequestResponse({ bundle: linkV1, expectedClientNotAfter: fixtures.clientNotAfter, payload, schemaDigest: fromHex(fixtures.schemaDigestHex) })).rejects.toMatchObject({ code: "context_mismatch" });
  });
});

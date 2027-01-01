import { equal, rejects } from "node:assert/strict";
import { createPrivateKey, createPublicKey, diffieHellman } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

const vectorDirectory = resolve(dirname(fileURLToPath(import.meta.url)), "../../vectors");
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const bucketLengths = [4096, 16384, 65536, 262144, 1048576];
const factorNames = ["none", "passphrase", "random-factor"];
const kemId = 0x647a;
const hkdfSha256 = 1;
const aes256Gcm = 2;
const mlKemPublicLength = 1184;
const mlKemCiphertextLength = 1088;
const answerHeaderLength = 54 + 1120;

function fail(code) {
  throw new Error(code);
}

const fromHex = (value) => new Uint8Array(Buffer.from(value, "hex"));
const hex = (value) => Buffer.from(value).toString("hex");
const base64url = (value) => Buffer.from(value).toString("base64url");
const ascii = (value) => encoder.encode(value);
const concatenate = (...values) => new Uint8Array(Buffer.concat(values));
const pattern = (offset, length) => Uint8Array.from({ length }, (_, index) => (offset + index) & 0xff);

function fromBase64url(value) {
  const bytes = new Uint8Array(Buffer.from(value, "base64url"));
  if (base64url(bytes) !== value) fail("non_canonical_base64url");
  return bytes;
}

function integer(value, length) {
  const output = new Uint8Array(length);
  let rest = BigInt(value);
  for (let index = length - 1; index >= 0; index -= 1) {
    output[index] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return output;
}

const viewOf = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

function safeTimestamp(bytes, offset) {
  const value = viewOf(bytes).getBigUint64(offset);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) fail("unsafe_timestamp");
  return Number(value);
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", value));
}

async function hmac(key, value) {
  const imported = await crypto.subtle.importKey("raw", key.length === 0 ? new Uint8Array(32) : key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", imported, value));
}

async function hkdfExpand(prk, info, length) {
  let block = new Uint8Array();
  let output = new Uint8Array();
  for (let counter = 1; output.length < length; counter += 1) {
    block = await hmac(prk, concatenate(block, info, Uint8Array.of(counter)));
    output = concatenate(output, block);
  }
  return output.slice(0, length);
}

const extract = async (label, ikm) => hmac(await sha256(ascii(label)), ikm);
const expand = (prk, label) => hkdfExpand(prk, ascii(label), 32);

async function aesKey(key, usage) {
  return crypto.subtle.importKey("raw", key, "AES-GCM", false, [usage]);
}

async function seal(key, iv, additionalData, plaintext) {
  return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, await aesKey(key, "encrypt"), plaintext));
}

async function open(key, iv, additionalData, ciphertext) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData }, await aesKey(key, "decrypt"), ciphertext));
}

/** RFC 9180 KeySchedule for base mode at sequence number zero. */
async function hpkeKeySchedule(sharedSecret, info, aeadId) {
  const suiteId = concatenate(ascii("HPKE"), integer(kemId, 2), integer(hkdfSha256, 2), integer(aeadId, 2));
  const labeled = (label, value) => concatenate(ascii("HPKE-v1"), suiteId, ascii(label), value);
  const empty = new Uint8Array();
  const context = concatenate(
    Uint8Array.of(0),
    await hmac(empty, labeled("psk_id_hash", empty)),
    await hmac(empty, labeled("info_hash", info)),
  );
  const secret = await hmac(sharedSecret, labeled("secret", empty));
  return {
    key: await hkdfExpand(secret, concatenate(integer(32, 2), labeled("key", context)), 32),
    nonce: await hkdfExpand(secret, concatenate(integer(12, 2), labeled("base_nonce", context)), 12),
  };
}

const x25519Pkcs8 = fromHex("302e020100300506032b656e04220420");
const x25519Spki = fromHex("302a300506032b656e032100");

function x25519(privateBytes, publicBytes) {
  const privateKey = createPrivateKey({ key: Buffer.from(concatenate(x25519Pkcs8, privateBytes)), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey({ key: Buffer.from(concatenate(x25519Spki, publicBytes)), format: "der", type: "spki" });
  return new Uint8Array(diffieHellman({ privateKey, publicKey }));
}

/** The X-Wing combiner of draft-connolly-cfrg-xwing-kem-11 section 5.3. */
function combine(mlKemSecret, x25519Secret, x25519Ciphertext, x25519Public) {
  return sha3_256(concatenate(mlKemSecret, x25519Secret, x25519Ciphertext, x25519Public, fromHex("5c2e2f2f5e5c")));
}

/** Decapsulates both halves separately, so that one of them can be replaced. */
function decapsulateHalves(seed, enc) {
  const expanded = shake256(seed, { dkLen: 96 });
  const pair = ml_kem768.keygen(expanded.slice(0, 64));
  const basePoint = new Uint8Array(32);
  basePoint[0] = 9;
  const x25519Private = expanded.slice(64);
  const x25519Ciphertext = enc.slice(mlKemCiphertextLength);
  return {
    mlKemSecret: ml_kem768.decapsulate(enc.slice(0, mlKemCiphertextLength), pair.secretKey),
    publicKey: concatenate(pair.publicKey, x25519(x25519Private, basePoint)),
    x25519Ciphertext,
    x25519Secret: x25519(x25519Private, x25519Ciphertext),
  };
}

function pad(payload, offset) {
  const length = bucketLengths.find((candidate) => payload.length + 4 <= candidate) ?? fail("payload_too_large");
  return concatenate(integer(payload.length, 4), payload, pattern(offset, length - payload.length - 4));
}

function sortedJson(value) {
  if (Array.isArray(value)) return `[${value.map(sortedJson).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${sortedJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function validateContainer(container, bytes) {
  if (decoder.decode(bytes.slice(0, 4)) !== container) fail("bad_magic");
  const view = viewOf(bytes);
  if (container === "KXB1") {
    const length = { 3: 105, 4: 56 }[bytes[4]] ?? fail("unsupported_kind");
    if (bytes[5] !== 2) fail("unsupported_version");
    if (view.getUint16(6) !== length || bytes.length !== length + 8) fail("invalid_length");
    safeTimestamp(bytes, bytes.length - 8);
  } else if (container === "KXE1") {
    if (bytes[4] !== 1 || bytes[5] !== 3 || bytes[6] > 2 || bytes[7] !== 0) fail("unsupported_header");
    safeTimestamp(bytes, 8);
    if (view.getUint16(16) !== 0) fail("invalid_retrievals");
    if (!bucketLengths.includes(bytes.length - 62 - 16)) fail("invalid_length");
  } else {
    if (bytes[4] !== 1 || bytes[5] !== 0 || bytes[6] !== 0 || bytes[7] !== 0) fail("unsupported_header");
    safeTimestamp(bytes, 8);
    if (view.getUint16(48) !== 1120 || view.getUint32(50) !== bytes.length - answerHeaderLength) fail("invalid_length");
    if (!bucketLengths.includes(view.getUint32(50) - 16)) fail("invalid_bucket");
  }
}

async function checkUpstream(upstream) {
  for (const fixture of upstream.xWing.cases) {
    const seed = fromHex(fixture.skHex);
    const enc = fromHex(fixture.ctHex);
    equal(hex(ml_kem768_x25519.keygen(seed).publicKey), fixture.pkHex);
    const encapsulated = ml_kem768_x25519.encapsulate(fromHex(fixture.pkHex), fromHex(fixture.eseedHex));
    equal(hex(encapsulated.cipherText), fixture.ctHex);
    equal(hex(encapsulated.sharedSecret), fixture.ssHex);
    equal(hex(ml_kem768_x25519.decapsulate(enc, seed)), fixture.ssHex);
    const halves = decapsulateHalves(seed, enc);
    equal(hex(halves.publicKey), fixture.pkHex);
    equal(hex(combine(halves.mlKemSecret, halves.x25519Secret, halves.x25519Ciphertext, halves.publicKey.slice(mlKemPublicLength))), fixture.ssHex);
  }
  const fixture = upstream.hpke;
  const sharedSecret = ml_kem768_x25519.decapsulate(fromHex(fixture.encHex), fromHex(fixture.skHex));
  equal(hex(sharedSecret), fixture.sharedSecretHex);
  const context = await hpkeKeySchedule(sharedSecret, fromHex(fixture.infoHex), fixture.aeadId);
  equal(hex(context.key), fixture.keyHex);
  equal(hex(context.nonce), fixture.baseNonceHex);
}

async function checkRequest(request, factors) {
  const locator = fromHex(request.requestLocatorHex);
  const writeSeed = fromHex(request.writeSeedHex);
  const ownerSeed = fromHex(request.ownerSeedHex);
  const ownerPrk = await extract("kryptex/v2/request/owner-token", ownerSeed);
  const privateSeed = await expand(ownerPrk, "kryptex/v2/request/xwing-private-key");
  const publicKey = ml_kem768_x25519.keygen(privateSeed).publicKey;
  const publicKeyDigest = await sha256(publicKey);
  equal(base64url(await expand(ownerPrk, "kryptex/v2/request/owner-token")), request.owner.ownerTokenBase64url);
  equal(hex(privateSeed), request.owner.recipientPrivateKeyHex);
  equal(base64url(publicKey), request.owner.recipientPublicKeyBase64url);
  equal(hex(publicKeyDigest), request.owner.recipientPublicKeyDigestHex);

  const schema = JSON.parse(request.schemaJcs);
  const response = JSON.parse(request.responseJcs);
  equal(sortedJson(schema), request.schemaJcs);
  equal(sortedJson(response), request.responseJcs);
  equal(schema.kind, "request-schema-v2");
  equal(schema.recipientPublicKey, base64url(publicKey));
  equal(sortedJson(response.schema), request.schemaJcs);
  const schemaBytes = ascii(request.schemaJcs);
  const schemaDigest = await sha256(schemaBytes);
  equal(hex(schemaDigest), request.schemaDigestHex);

  equal(request.write.length, 3);
  for (const [mode, fixture] of request.write.entries()) {
    equal(fixture.factorHex, factors[mode]);
    const prk = await extract(`kryptex/v2/request/write-master/${factorNames[mode]}`, concatenate(writeSeed, fromHex(factors[mode])));
    const schemaKey = await expand(prk, "kryptex/v2/request/schema-key");
    equal(hex(schemaKey), fixture.schemaKeyHex);
    equal(base64url(await expand(prk, "kryptex/v2/request/write-token")), fixture.writeTokenBase64url);

    const salt = mode === 1 ? fromHex(request.passphraseSaltHex) : new Uint8Array(16);
    const bundle = concatenate(ascii("KXB1"), Uint8Array.of(3, 2), integer(105, 2), locator, writeSeed, Uint8Array.of(mode), salt, publicKeyDigest, integer(request.serverExpiresAt, 8));
    equal(request.bundles[mode].base64url, base64url(bundle));
    validateContainer("KXB1", bundle);

    const form = request.kxe1[mode];
    const nonce = fromHex(form.nonceHex);
    const header = concatenate(ascii("KXE1"), Uint8Array.of(1, 3, mode, 0), integer(request.clientNotAfter, 8), integer(0, 2), schemaDigest, nonce);
    const envelope = concatenate(header, await seal(schemaKey, nonce, header, pad(schemaBytes, form.paddingOffset)));
    equal(form.envelopeBase64url, base64url(envelope));
    validateContainer("KXE1", envelope);
  }
  const pickup = concatenate(ascii("KXB1"), Uint8Array.of(4, 2), integer(56, 2), locator, ownerSeed, integer(request.serverExpiresAt, 8));
  equal(request.bundles[3].base64url, base64url(pickup));
  validateContainer("KXB1", pickup);

  await checkAnswer(request, { info: concatenate(ascii("kryptex/v2/request/response"), locator, schemaDigest), privateSeed, schemaDigest });
}

async function checkAnswer(request, { info, privateSeed, schemaDigest }) {
  const envelope = fromBase64url(request.kxr2.envelopeBase64url);
  validateContainer("KXR2", envelope);
  equal(hex(info), request.kxr2.infoHex);
  equal(safeTimestamp(envelope, 8), request.clientNotAfter);
  equal(hex(envelope.slice(16, 48)), hex(schemaDigest));
  equal(base64url(await sha256(envelope)), request.kxr2.receiptBase64url);

  const header = envelope.slice(0, answerHeaderLength);
  const halves = decapsulateHalves(privateSeed, envelope.slice(54, answerHeaderLength));
  const x25519Public = halves.publicKey.slice(mlKemPublicLength);
  const openWith = async (mlKemSecret, x25519Secret) => {
    const context = await hpkeKeySchedule(combine(mlKemSecret, x25519Secret, halves.x25519Ciphertext, x25519Public), info, aes256Gcm);
    return open(context.key, context.nonce, header, envelope.slice(answerHeaderLength));
  };
  const plaintext = await openWith(halves.mlKemSecret, halves.x25519Secret);
  equal(hex(plaintext), hex(pad(ascii(request.responseJcs), request.kxr2.paddingOffset)));

  // An attacker who broke one algorithm holds its secret, but not the other one.
  const unknown = new Uint8Array(32);
  await rejects(openWith(unknown, halves.x25519Secret), "X25519 alone must not open an answer");
  await rejects(openWith(halves.mlKemSecret, unknown), "ML-KEM alone must not open an answer");
}

const readJson = async (path) => JSON.parse(await readFile(resolve(vectorDirectory, path), "utf8"));
const request = await readJson("v2/request.json");
const factors = (await readJson("v1/key-schedules.json")).request.map((entry) => entry.factorHex);
await checkUpstream(await readJson("v2/upstream.json"));
await checkRequest(request, factors);
for (const fixture of request.malformedContainers) {
  await rejects(async () => { validateContainer(fixture.container, fromBase64url(fixture.valueBase64url)); }, fixture.id);
}
console.log(`Checked version 2 vectors, including ${request.malformedContainers.length} malformed containers`);

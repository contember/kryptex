import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { XWing } from "@hpke/hybridkem-x-wing";
import { REQUEST_SCHEMA_KIND, type RequestResponsePayload } from "@kryptex/contracts/payloads";
import {
  ALLOWED_KXR1_LENGTHS,
  ALLOWED_KXR2_LENGTHS,
  X25519_ENC_BYTE_LENGTH,
  XWING_ENC_BYTE_LENGTH,
  type RequestVersion
} from "@kryptex/contracts/protocol";
import { linkedRecipientKey, type RequestWriteBundle } from "./bundles.js";
import { concat, decodeBase64Url, encodeBase64Url, equalBytes, owned, readU16, readU32, readU64, requireLength, requireTimestamp, sha256, utf8, writeU16, writeU32, writeU64 } from "./bytes.js";
import { fail, opaqueFailure } from "./errors.js";
import { decodeRequestResponsePayload, encodePayload } from "./payloads.js";
import { decodePaddedPlaintext, encodePaddedPlaintext } from "./plaintext.js";

const encOffset = 54;
const x25519 = new DhkemX25519HkdfSha256();
const xWing = new XWing();

interface AnswerProfile {
  readonly deriveKeyPair: (seed: Uint8Array<ArrayBuffer>) => Promise<CryptoKeyPair>;
  readonly encLength: number;
  readonly envelopeLengths: readonly number[];
  readonly infoLabel: string;
  readonly magic: readonly [number, number, number, number];
  readonly suite: CipherSuite;
}

const profiles: Readonly<Record<RequestVersion, AnswerProfile>> = {
  1: {
    deriveKeyPair: (seed) => x25519.deriveKeyPair(seed),
    encLength: X25519_ENC_BYTE_LENGTH,
    envelopeLengths: ALLOWED_KXR1_LENGTHS,
    infoLabel: "kryptex/v1/request/response",
    magic: [0x4b, 0x58, 0x52, 0x31],
    suite: new CipherSuite({ aead: new Aes256Gcm(), kdf: new HkdfSha256(), kem: x25519 })
  },
  2: {
    // Not `deriveKeyPair`: the X-Wing and the HPKE drafts define it differently, but agree that the private key is a 32-byte seed.
    deriveKeyPair: (seed) => xWing.generateKeyPairDerand(seed),
    encLength: XWING_ENC_BYTE_LENGTH,
    envelopeLengths: ALLOWED_KXR2_LENGTHS,
    infoLabel: "kryptex/v2/request/response",
    magic: [0x4b, 0x58, 0x52, 0x32],
    suite: new CipherSuite({ aead: new Aes256Gcm(), kdf: new HkdfSha256(), kem: xWing })
  }
};

export interface RecipientKeyPairBytes {
  readonly privateKey: Uint8Array<ArrayBuffer>;
  readonly publicKey: Uint8Array<ArrayBuffer>;
}

/** The clear header of a `KXR1` or `KXR2` envelope. */
export interface ResponseHeader {
  readonly ciphertextLength: number;
  readonly clientNotAfter: number;
  readonly enc: Uint8Array<ArrayBuffer>;
  readonly schemaDigest: Uint8Array<ArrayBuffer>;
  readonly version: RequestVersion;
}

export async function deriveRecipientKeyPair(version: RequestVersion, recipientSeed: Uint8Array): Promise<RecipientKeyPairBytes> {
  requireLength(recipientSeed, 32, "invalid_hpke_seed");
  const { deriveKeyPair, suite } = profiles[version];
  return opaqueFailure(async () => {
    const pair = await deriveKeyPair(owned(recipientSeed));
    return {
      privateKey: new Uint8Array(await suite.kem.serializePrivateKey(pair.privateKey)),
      publicKey: new Uint8Array(await suite.kem.serializePublicKey(pair.publicKey))
    };
  });
}

function hpkeInfo(version: RequestVersion, requestLocator: Uint8Array, schemaDigest: Uint8Array): Uint8Array<ArrayBuffer> {
  requireLength(requestLocator, 16, "context_mismatch");
  requireLength(schemaDigest, 32, "context_mismatch");
  return concat(utf8(profiles[version].infoLabel), requestLocator, schemaDigest);
}

function makeHeader(
  version: RequestVersion,
  clientNotAfter: number,
  schemaDigest: Uint8Array,
  ciphertextLength: number,
  enc: Uint8Array
): Uint8Array<ArrayBuffer> {
  requireLength(schemaDigest, 32, "invalid_envelope");
  const { encLength, magic } = profiles[version];
  requireLength(enc, encLength, "invalid_envelope");
  const header = new Uint8Array(encOffset + encLength);
  header.set([...magic, 1, 0, 0, 0], 0);
  writeU64(header, 8, clientNotAfter);
  header.set(schemaDigest, 16);
  writeU16(header, 48, encLength);
  writeU32(header, 50, ciphertextLength);
  header.set(enc, encOffset);
  return header;
}

function envelopeVersion(envelope: Uint8Array): RequestVersion {
  const magic = envelope.slice(0, 4);
  if (equalBytes(magic, Uint8Array.from(profiles[1].magic))) return 1;
  if (equalBytes(magic, Uint8Array.from(profiles[2].magic))) return 2;
  return fail("invalid_envelope");
}

export function parseResponseHeader(envelope: Uint8Array): ResponseHeader {
  const version = envelopeVersion(envelope);
  const { encLength, envelopeLengths } = profiles[version];
  if (!envelopeLengths.includes(envelope.byteLength)) fail("invalid_envelope");
  if (envelope[4] !== 1 || envelope[5] !== 0 || envelope[6] !== 0 || envelope[7] !== 0) fail("invalid_envelope");
  const ciphertextLength = readU32(envelope, 50);
  const ciphertextOffset = encOffset + encLength;
  if (readU16(envelope, 48) !== encLength || ciphertextLength !== envelope.byteLength - ciphertextOffset) fail("invalid_envelope");
  return {
    ciphertextLength,
    clientNotAfter: readU64(envelope, 8),
    enc: envelope.slice(encOffset, ciphertextOffset),
    schemaDigest: envelope.slice(16, 48),
    version
  };
}

export interface SealResponseOptions {
  /** The write link decides the version and vouches for the recipient key in the form. */
  readonly bundle: RequestWriteBundle;
  readonly expectedClientNotAfter: number;
  readonly payload: RequestResponsePayload;
  readonly schemaDigest: Uint8Array;
}

async function sealRequestResponseWithEntropy(
  options: SealResponseOptions,
  paddingSource: ((length: number) => Uint8Array) | undefined,
  testEkm: Uint8Array | undefined
): Promise<Uint8Array<ArrayBuffer>> {
  requireTimestamp(options.expectedClientNotAfter);
  const { version } = options.bundle;
  const { suite } = profiles[version];
  const schemaBytes = encodePayload(options.payload.schema);
  if (!equalBytes(await sha256(schemaBytes), options.schemaDigest)) fail("context_mismatch");
  const recipientPublicKey = await linkedRecipientKey(options.bundle, options.payload.schema);
  const plaintext = encodePaddedPlaintext(encodePayload(options.payload), paddingSource);
  return opaqueFailure(async () => {
    const publicKey = await suite.kem.deserializePublicKey(recipientPublicKey);
    const sender = await suite.createSenderContext({
      ...(testEkm === undefined ? {} : { ekm: owned(testEkm) }),
      info: hpkeInfo(version, options.bundle.requestLocator, options.schemaDigest),
      recipientPublicKey: publicKey
    });
    const enc = new Uint8Array(sender.enc);
    const header = makeHeader(version, options.expectedClientNotAfter, options.schemaDigest, plaintext.byteLength + 16, enc);
    const ciphertext = new Uint8Array(await sender.seal(plaintext, header));
    if (ciphertext.byteLength !== plaintext.byteLength + 16) fail("crypto_failed");
    return concat(header, ciphertext);
  });
}

export function sealRequestResponse(options: SealResponseOptions): Promise<Uint8Array<ArrayBuffer>> {
  return sealRequestResponseWithEntropy(options, undefined, undefined);
}

export function sealRequestResponseWithTestEntropy(
  options: SealResponseOptions,
  testEkm: Uint8Array,
  paddingSource: (length: number) => Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  requireLength(testEkm, 32, "invalid_test_entropy");
  return sealRequestResponseWithEntropy(options, paddingSource, testEkm);
}

export interface OpenResponseOptions {
  readonly envelope: Uint8Array;
  readonly expectedClientNotAfter: number;
  readonly nowSeconds: number;
  readonly recipientSeed: Uint8Array;
  readonly requestLocator: Uint8Array;
  readonly serverExpiresAt: number;
  /** From the pickup link or the local record, never from the service. */
  readonly version: RequestVersion;
}

export async function openRequestResponse(
  options: OpenResponseOptions
): Promise<{ readonly header: ResponseHeader; readonly payload: RequestResponsePayload; readonly receipt: Uint8Array<ArrayBuffer> }> {
  const envelope = owned(options.envelope);
  const header = parseResponseHeader(envelope);
  requireTimestamp(options.expectedClientNotAfter);
  requireTimestamp(options.nowSeconds);
  requireTimestamp(options.serverExpiresAt);
  if (header.version !== options.version || header.clientNotAfter !== options.expectedClientNotAfter) fail("context_mismatch");
  if (options.nowSeconds >= Math.min(header.clientNotAfter, options.serverExpiresAt)) fail("expired");
  const keyPair = await deriveRecipientKeyPair(options.version, options.recipientSeed);
  const { encLength, suite } = profiles[options.version];
  const headerLength = encOffset + encLength;
  const plaintext = await opaqueFailure(async () => {
    const privateKey = await suite.kem.deserializePrivateKey(keyPair.privateKey);
    const recipient = await suite.createRecipientContext({
      enc: header.enc,
      info: hpkeInfo(options.version, options.requestLocator, header.schemaDigest),
      recipientKey: privateKey
    });
    return new Uint8Array(await recipient.open(envelope.slice(headerLength), envelope.slice(0, headerLength)));
  }, "decryption_failed");
  const payload = decodeRequestResponsePayload(decodePaddedPlaintext(plaintext));
  if (payload.schema.kind !== REQUEST_SCHEMA_KIND[options.version]) fail("context_mismatch");
  if (!equalBytes(await sha256(encodePayload(payload.schema)), header.schemaDigest)) fail("context_mismatch");
  if (!equalBytes(decodeBase64Url(payload.schema.recipientPublicKey), keyPair.publicKey)) fail("context_mismatch");
  return { header, payload, receipt: await sha256(envelope) };
}

export async function receiptBase64Url(envelope: Uint8Array): Promise<string> {
  return encodeBase64Url(await sha256(envelope));
}

export async function receiptDisplay(envelope: Uint8Array): Promise<string> {
  const digest = await sha256(envelope);
  const compact = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
  return compact.match(/.{8}/gu)?.join(" ") ?? fail("receipt_failed");
}

import type { FactorMode } from "@kryptex/contracts/protocol";
import { decodeDeviceLink, type DeviceLink } from "@kryptex/contracts/device-link";
import type { RequestStatusResponse } from "@kryptex/contracts/api";
import { ApiFailure } from "@kryptex/client";
import {
  decodeBundle,
  decodeRandomFactor,
  deriveConfirmedPassphraseFactor,
  derivePassphraseFactor,
  deriveRandomFactor,
  encodeBundle,
  encodeRandomFactor,
  randomBytes,
  strictUtf8,
  type KryptexBundle
} from "@kryptex/crypto";
import type { FragmentCapture } from "./fragment";
import type { OperationState, Protection } from "./ui";

export interface FactorMaterial {
  readonly factor: Uint8Array<ArrayBuffer> | undefined;
  readonly mode: FactorMode;
  readonly salt: Uint8Array<ArrayBuffer>;
  readonly secondKey: string | null;
}

export async function createFactor(
  protection: Protection,
  passphrase: string,
  confirmation: string
): Promise<FactorMaterial> {
  if (protection === "link-only") {
    return { factor: undefined, mode: 0, salt: new Uint8Array(16), secondKey: null };
  }
  if (protection === "second-key") {
    const secret = randomBytes(16);
    return { factor: await deriveRandomFactor(secret), mode: 2, salt: new Uint8Array(16), secondKey: encodeRandomFactor(secret) };
  }
  const salt = randomBytes(16);
  return {
    factor: await deriveConfirmedPassphraseFactor(passphrase, confirmation, salt),
    mode: 1,
    salt,
    secondKey: null
  };
}

export async function factorFromInput(mode: FactorMode, salt: Uint8Array, value: string): Promise<Uint8Array<ArrayBuffer> | undefined> {
  if (mode === 0) return undefined;
  return mode === 1 ? derivePassphraseFactor(value, salt) : deriveRandomFactor(decodeRandomFactor(value));
}

const bundleCache = new WeakMap<FragmentCapture, KryptexBundle | null>();

export function consumeBundle(capture: FragmentCapture, expectedKind: 1 | 2 | 3 | 4): KryptexBundle | null {
  const cached = bundleCache.get(capture);
  if (cached !== undefined) return cached?.kind === expectedKind ? cached : null;
  const fragment = capture.fragmentBytes;
  if (fragment === null) {
    bundleCache.set(capture, null);
    return null;
  }
  try {
    const bundle = decodeBundle(strictUtf8(fragment));
    bundleCache.set(capture, bundle);
    return bundle.kind === expectedKind ? bundle : null;
  } catch {
    bundleCache.set(capture, null);
    return null;
  } finally {
    fragment.fill(0);
  }
}

const deviceLinkCache = new WeakMap<FragmentCapture, DeviceLink | null>();

/** Reads the `/d` fragment once, wipes the copied bytes, and survives a StrictMode second read. */
export function consumeDeviceLink(capture: FragmentCapture): DeviceLink | null {
  const cached = deviceLinkCache.get(capture);
  if (cached !== undefined) return cached;
  const fragment = capture.fragmentBytes;
  if (fragment === null) {
    deviceLinkCache.set(capture, null);
    return null;
  }
  try {
    const link = decodeDeviceLink(strictUtf8(fragment));
    deviceLinkCache.set(capture, link);
    return link;
  } catch {
    deviceLinkCache.set(capture, null);
    return null;
  } finally {
    fragment.fill(0);
  }
}

export function artifactUrl(path: "/s" | "/m" | "/r" | "/i", bundle: KryptexBundle, origin = window.location.origin): string {
  return `${new URL(path, origin).href}#${encodeBundle(bundle)}`;
}

export function requestFieldId(index: number): string {
  return `field${String(index + 1).padStart(3, "0")}`;
}

export function checkedResponseExpiry(bundleExpiresAt: number, responseExpiresAt: number): number {
  if (!Number.isSafeInteger(bundleExpiresAt) || bundleExpiresAt < 0 || !Number.isSafeInteger(responseExpiresAt) || responseExpiresAt < 0 || responseExpiresAt > bundleExpiresAt) {
    throw new Error("Response expiry exceeds the link bound");
  }
  return responseExpiresAt;
}

export function shortenedExpiryRequest(currentExpiresAt: number, nowSeconds: number): number | null {
  if (!Number.isSafeInteger(currentExpiresAt) || !Number.isSafeInteger(nowSeconds) || currentExpiresAt <= nowSeconds + 1) return null;
  return Math.min(currentExpiresAt - 1, nowSeconds + 900);
}

export function classifyConsumingFailure(error: unknown, responseReleased: boolean): "unknown" | "unavailable" | "rate_limited" {
  if (responseReleased || error instanceof ApiFailure && error.ambiguous) return "unknown";
  return classifyReadFailure(error);
}

export function classifyReadFailure(error: unknown): "unavailable" | "rate_limited" {
  return error instanceof ApiFailure && error.code === "rate_limited" ? "rate_limited" : "unavailable";
}

/** An earlier submission of the same answer may have been stored, so a later refusal does not settle an unknown outcome. */
export function classifySubmitFailure(error: unknown, previous: OperationState): "unknown" | "unavailable" {
  if (previous === "unknown") return "unknown";
  if (error instanceof ApiFailure && (error.ambiguous || error.code === "unavailable")) return "unknown";
  return "unavailable";
}

/** The sealed answer cannot be edited any more, and sending the same bytes twice is safe, so every failure offers it again. */
export function canResendAnswer(state: OperationState): boolean {
  return state === "unknown" || state === "unavailable";
}

/**
 * Status reads never release the answer, so the pickup page may repeat them while it waits.
 * Polling stops as soon as anything needs a decision from the owner.
 */
export function shouldPollRequestStatus(
  settled: boolean,
  recovering: boolean,
  state: RequestStatusResponse["state"] | null
): boolean {
  return settled && !recovering && state === "waiting";
}

export async function exactEnvelopeForRetry(existing: string | null, create: () => Promise<string>): Promise<string> {
  if (existing !== null) return existing;
  return create();
}

import { afterEach, describe, expect, it, vi } from "vitest";
import { API_ROUTES } from "@kryptex/contracts/protocol";
import { ApiFailure, KryptexClient } from "./api-client.js";

const locator = "AAAAAAAAAAAAAAAAAAAAAA";
const token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const attemptId = locator;
const now = 1_800_000_000;
const expiresAt = 1_800_003_600;

function headers(extra?: HeadersInit): Headers {
  const output = new Headers(extra);
  output.set("Kryptex-Server-Time", String(now));
  return output;
}

function inputUrl(input: RequestInfo | URL): URL {
  if (input instanceof Request) return new URL(input.url);
  if (input instanceof URL) return input;
  return new URL(input);
}

async function apiFailure(operation: Promise<unknown>): Promise<ApiFailure> {
  try {
    await operation;
  } catch (error) {
    if (error instanceof ApiFailure) return error;
    throw error;
  }
  throw new Error("Expected API operation to fail");
}

function successResponse(pathname: string): Response {
  if (pathname === API_ROUTES.createPermit) return new Response(`{"permitExpiresAt":${now + 1800},"serverTime":${now}}`, { headers: headers() });
  if (pathname === API_ROUTES.createPermitStatus) return new Response(`{"permitExpiresAt":${now + 1800},"serverTime":${now},"state":"unused"}`, { headers: headers() });
  if (pathname === API_ROUTES.pairingStart) return new Response(`{"pairingExpiresAt":${now + 600},"serverTime":${now},"userCode":"ABCD-EFGH"}`, { headers: headers() });
  if (pathname === API_ROUTES.pairingApprove) return new Response('{"state":"approved"}', { headers: headers() });
  if (pathname === API_ROUTES.pairingRedeem) return new Response(`{"permit":"v2.${token}","permitExpiresAt":${now + 1800},"serverTime":${now},"state":"approved"}`, { headers: headers() });
  if (pathname === API_ROUTES.devicePairingStart) return new Response(`{"pairingExpiresAt":${now + 600},"serverTime":${now},"userCode":"ABCD-EFGH"}`, { headers: headers() });
  if (pathname === API_ROUTES.devicePairingApprove) return new Response('{"state":"approved"}', { headers: headers() });
  if (pathname === API_ROUTES.devicePairingClaimStatus) return new Response(`{"maxDays":30,"pairingExpiresAt":${now + 600}}`, { headers: headers() });
  if (pathname === API_ROUTES.devicePairingClaim) return new Response(`{"deviceExpiresAt":${now + 2_592_000},"deviceLocator":"${locator}","scope":"device"}`, { headers: headers() });
  if (pathname === API_ROUTES.devicePairingRedeem) return new Response(`{"deviceExpiresAt":${now + 2_592_000},"state":"device"}`, { headers: headers() });
  if (pathname === API_ROUTES.devicePermit) return new Response(`{"permit":"v3.${token}","permitExpiresAt":${now + 120},"serverTime":${now}}`, { headers: headers() });
  if (pathname === API_ROUTES.deviceStatus) return new Response(`{"expiresAt":${now + 2_592_000},"hourlyMints":[${Array.from({ length: 24 }, () => 0).join(",")}],"quotaRemaining":50,"state":"active"}`, { headers: headers() });
  if (pathname === API_ROUTES.deviceRevoke) return new Response('{"state":"revoked"}', { headers: headers() });
  if (pathname === API_ROUTES.sendCreate || pathname === API_ROUTES.requestCreate) return new Response(`{"serverExpiresAt":${expiresAt}}`, { headers: headers() });
  if (pathname === API_ROUTES.sendRetrieve) return new Response(Uint8Array.of(1, 2, 3), { headers: headers({ "Content-Type": "application/octet-stream", "Kryptex-Remaining-Releases": "2", "Kryptex-Server-Expires-At": String(expiresAt) }) });
  if (pathname === API_ROUTES.sendStatus) return new Response(`{"failedAccessAttempts":0,"releasedAt":[],"remainingRetrievals":2,"serverExpiresAt":${expiresAt},"state":"active"}`, { headers: headers({ "Kryptex-State-Checked-At": String(now + 1) }) });
  if (pathname === API_ROUTES.sendShorten || pathname === API_ROUTES.requestShorten) return new Response(`{"serverExpiresAt":${now + 900}}`, { headers: headers() });
  if (pathname === API_ROUTES.sendRevoke || pathname === API_ROUTES.requestRevoke) return new Response('{"state":"revoked"}', { headers: headers() });
  if (pathname === API_ROUTES.requestSchema) return new Response(Uint8Array.of(4, 5), { headers: headers({ "Content-Type": "application/octet-stream", "Kryptex-Server-Expires-At": String(expiresAt) }) });
  if (pathname === API_ROUTES.requestSubmit) return new Response(`{"receipt":"${token}"}`, { headers: headers() });
  if (pathname === API_ROUTES.requestStatus) return new Response(`{"serverExpiresAt":${expiresAt},"state":"submitted"}`, { headers: headers({ "Kryptex-State-Checked-At": String(now + 1) }) });
  if (pathname === API_ROUTES.requestPickup) return new Response(Uint8Array.of(6, 7), { headers: headers({ "Content-Type": "application/octet-stream", "Kryptex-Receipt": token, "Kryptex-Server-Expires-At": String(expiresAt) }) });
  return new Response('{"error":"invalid_request"}', { headers: headers(), status: 404 });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("same-origin API adapter", () => {
  it("uses receiver-independent default fetch invocation", async () => {
    const fetchProbe: typeof fetch = function (this: unknown, input) {
      expect(this).toBeUndefined();
      return Promise.resolve(successResponse(inputUrl(input).pathname));
    };
    vi.stubGlobal("fetch", fetchProbe);
    await new KryptexClient().permitStatus();
  });

  it("posts and parses every public operation", async () => {
    const calls: string[] = [];
    const fetchStub: typeof fetch = (input, init) => {
      const pathname = inputUrl(input).pathname;
      calls.push(pathname);
      expect(init?.method).toBe("POST");
      expect(init?.credentials).toBe("include");
      expect(init?.redirect).toBe("error");
      expect(new Headers(init?.headers).get("Content-Type")).toBe("application/json");
      return Promise.resolve(successResponse(pathname));
    };
    const client = new KryptexClient(fetchStub, "https://secrets.example");
    await expect(client.createPermit({ requestId: "00000000-0000-4000-8000-000000000001", turnstileResponse: "token" })).resolves.toEqual({ permitExpiresAt: now + 1800, serverTime: now });
    await expect(client.permitStatus()).resolves.toEqual({ permitExpiresAt: now + 1800, serverTime: now, state: "unused" });
    await expect(client.startPairing({ pollToken: token })).resolves.toEqual({ pairingExpiresAt: now + 600, serverTime: now, userCode: "ABCD-EFGH" });
    await expect(client.approvePairing({ requestId: "00000000-0000-4000-8000-000000000001", turnstileResponse: "token", userCode: "ABCD-EFGH" })).resolves.toEqual({ state: "approved" });
    await expect(client.redeemPairing({ pollToken: token, userCode: "ABCD-EFGH" })).resolves.toMatchObject({ permit: `v2.${token}`, state: "approved" });
    await expect(client.startDevicePairing({ deviceLocator: locator, deviceToken: token, maxDays: 30 })).resolves.toMatchObject({ userCode: "ABCD-EFGH" });
    await expect(client.approveDevicePairing({ requestId: "00000000-0000-4000-8000-000000000001", turnstileResponse: "token", userCode: "ABCD-EFGH" })).resolves.toEqual({ state: "approved" });
    await expect(client.devicePairingClaimStatus()).resolves.toEqual({ maxDays: 30, pairingExpiresAt: now + 600 });
    await expect(client.claimDevicePairing({ days: 30, manageToken: token, scope: "device" })).resolves.toEqual({ deviceExpiresAt: now + 2_592_000, deviceLocator: locator, scope: "device" });
    await expect(client.redeemDevicePairing({ deviceToken: token, userCode: "ABCD-EFGH" })).resolves.toEqual({ deviceExpiresAt: now + 2_592_000, state: "device" });
    await expect(client.mintDevicePermit({ deviceLocator: locator, deviceToken: token, requestId: "00000000-0000-4000-8000-000000000002" })).resolves.toEqual({ permit: `v3.${token}`, permitExpiresAt: now + 120, serverTime: now });
    await expect(client.deviceStatus({ deviceLocator: locator, manageToken: token })).resolves.toMatchObject({ quotaRemaining: 50, state: "active" });
    await expect(client.revokeDevice({ deviceLocator: locator, deviceToken: token })).resolves.toEqual({ state: "revoked" });
    await expect(client.createSend({ attemptId, clientNotAfter: expiresAt, envelope: "send-envelope", locator, manageToken: token, maxRetrievals: 2, retrieveToken: token, settleNotAfter: now + 60, ttlSeconds: 3600 })).resolves.toEqual({ serverExpiresAt: expiresAt });
    await expect(client.retrieveSend({ locator, retrieveToken: token })).resolves.toMatchObject({ metadata: { remainingReleases: 2, serverExpiresAt: expiresAt } });
    await expect(client.sendStatus({ locator, manageToken: token })).resolves.toEqual({ failedAccessAttempts: 0, releasedAt: [], remainingRetrievals: 2, serverExpiresAt: expiresAt, state: "active", stateCheckedAt: now + 1 });
    await expect(client.shortenSend({ locator, manageToken: token, serverExpiresAt: now + 900 })).resolves.toEqual({ serverExpiresAt: now + 900 });
    await expect(client.revokeSend({ locator, manageToken: token })).resolves.toEqual({ state: "revoked" });
    await expect(client.createRequest({ attemptId, clientNotAfter: expiresAt, envelope: "schema-envelope", locator, ownerToken: token, settleNotAfter: now + 60, ttlSeconds: 3600, writeToken: token })).resolves.toEqual({ serverExpiresAt: expiresAt });
    await expect(client.requestSchema({ locator, writeToken: token })).resolves.toMatchObject({ metadata: { serverExpiresAt: expiresAt } });
    await expect(client.submitRequest({ envelope: "response-envelope", locator, writeToken: token })).resolves.toEqual({ receipt: token });
    await expect(client.requestStatus({ locator, ownerToken: token })).resolves.toEqual({ serverExpiresAt: expiresAt, state: "submitted", stateCheckedAt: now + 1 });
    await expect(client.pickupRequest({ locator, ownerToken: token })).resolves.toMatchObject({ metadata: { receipt: token, serverExpiresAt: expiresAt } });
    await expect(client.shortenRequest({ locator, ownerToken: token, serverExpiresAt: now + 900 })).resolves.toEqual({ serverExpiresAt: now + 900 });
    await expect(client.revokeRequest({ locator, ownerToken: token })).resolves.toEqual({ state: "revoked" });
    expect(calls).toHaveLength(Object.values(API_ROUTES).length);
    expect(new Set(calls)).toEqual(new Set(Object.values(API_ROUTES)));
  });

  it("distinguishes network ambiguity by operation phase", async () => {
    const failedFetch: typeof fetch = () => Promise.reject(new Error("network"));
    const client = new KryptexClient(failedFetch, "https://secrets.example");
    const mutating = await apiFailure(client.createPermit({ requestId: "00000000-0000-4000-8000-000000000001", turnstileResponse: "token" }));
    const status = await apiFailure(client.permitStatus());
    const schema = await apiFailure(client.requestSchema({ locator, writeToken: token }));
    expect(mutating).toMatchObject({ ambiguous: true, code: "network" });
    expect(status).toMatchObject({ ambiguous: false, code: "network" });
    expect(schema).toMatchObject({ ambiguous: false, code: "network" });
  });

  it("keeps malformed post-dispatch responses ambiguous only for mutating operations", async () => {
    const invalidSuccess: typeof fetch = () => Promise.resolve(new Response("{}", { headers: headers() }));
    const mutating = await apiFailure(new KryptexClient(invalidSuccess, "https://secrets.example").createSend({ attemptId, clientNotAfter: expiresAt, envelope: "send-envelope", locator, manageToken: token, maxRetrievals: 1, retrieveToken: token, settleNotAfter: now + 60, ttlSeconds: 3600 }));
    const nonConsuming = await apiFailure(new KryptexClient(invalidSuccess, "https://secrets.example").permitStatus());
    expect(mutating).toMatchObject({ ambiguous: true, code: "invalid_response" });
    expect(nonConsuming).toMatchObject({ ambiguous: false, code: "invalid_response" });

    const invalidError: typeof fetch = () => Promise.resolve(new Response("not-json", { headers: headers(), status: 503 }));
    const invalidMutatingError = await apiFailure(new KryptexClient(invalidError, "https://secrets.example").shortenSend({ locator, manageToken: token, serverExpiresAt: now + 1 }));
    const invalidSchemaError = await apiFailure(new KryptexClient(invalidError, "https://secrets.example").requestSchema({ locator, writeToken: token }));
    expect(invalidMutatingError).toMatchObject({ ambiguous: true, code: "invalid_response" });
    expect(invalidSchemaError).toMatchObject({ ambiguous: false, code: "invalid_response" });
  });

  it("classifies valid server errors and binary metadata failures", async () => {
    const unavailable: typeof fetch = () => Promise.resolve(new Response('{"error":"unavailable"}', { headers: headers(), status: 503 }));
    const mutatingServerError = await apiFailure(new KryptexClient(unavailable, "https://secrets.example").revokeRequest({ locator, ownerToken: token }));
    const nonConsumingServerError = await apiFailure(new KryptexClient(unavailable, "https://secrets.example").requestSchema({ locator, writeToken: token }));
    expect(mutatingServerError).toMatchObject({ ambiguous: true, code: "unavailable" });
    expect(nonConsumingServerError).toMatchObject({ ambiguous: false, code: "unavailable" });

    const badBinary: typeof fetch = () => Promise.resolve(new Response(Uint8Array.of(1), { headers: headers({ "Content-Type": "application/octet-stream" }) }));
    const retrieve = await apiFailure(new KryptexClient(badBinary, "https://secrets.example").retrieveSend({ locator, retrieveToken: token }));
    const schema = await apiFailure(new KryptexClient(badBinary, "https://secrets.example").requestSchema({ locator, writeToken: token }));
    expect(retrieve).toMatchObject({ ambiguous: true, code: "invalid_response" });
    expect(schema).toMatchObject({ ambiguous: false, code: "invalid_response" });
  });

  it("accepts the largest version 2 answer and nothing much larger", async () => {
    const answer = (length: number): typeof fetch => () => Promise.resolve(new Response(new Uint8Array(length), {
      headers: headers({ "Content-Type": "application/octet-stream", "Kryptex-Receipt": token, "Kryptex-Server-Expires-At": String(expiresAt) })
    }));
    const largest = new KryptexClient(answer(1_049_766), "https://secrets.example");
    expect((await largest.pickupRequest({ locator, ownerToken: token })).bytes).toHaveLength(1_049_766);
    const oversized = new KryptexClient(answer(1_060_000), "https://secrets.example");
    expect(await apiFailure(oversized.pickupRequest({ locator, ownerToken: token }))).toMatchObject({ code: "invalid_response" });
  });

  it("retries gate_unavailable with the caller-owned request identity", async () => {
    const bodies: string[] = [];
    let call = 0;
    const fetchStub: typeof fetch = (_input, init) => {
      if (typeof init?.body === "string") bodies.push(init.body);
      call += 1;
      return Promise.resolve(call === 1
        ? new Response('{"error":"gate_unavailable"}', { headers: headers(), status: 503 })
        : new Response(`{"permitExpiresAt":${now + 1800},"serverTime":${now}}`, { headers: headers() }));
    };
    const client = new KryptexClient(fetchStub, "https://secrets.example");
    const input = { requestId: "00000000-0000-4000-8000-000000000001", turnstileResponse: "same-token" };
    expect(await apiFailure(client.createPermit(input))).toMatchObject({ ambiguous: true, code: "gate_unavailable" });
    await expect(client.createPermit(input)).resolves.toBeDefined();
    expect(bodies).toEqual([JSON.stringify(input), JSON.stringify(input)]);
  });
});

describe("native API adapter", () => {
  it("sends no ambient credential and presents a permit only in its header", async () => {
    const seen: { readonly credentials: RequestCredentials | undefined; readonly permit: string | null; readonly signal: boolean }[] = [];
    const fetchStub: typeof fetch = (input, init) => {
      seen.push({ credentials: init?.credentials, permit: new Headers(init?.headers).get("Kryptex-Create-Permit"), signal: init?.signal instanceof AbortSignal });
      return Promise.resolve(successResponse(inputUrl(input).pathname));
    };
    const client = new KryptexClient(fetchStub, "https://secrets.example", "native");
    await client.permitStatus(`v2.${token}`);
    await client.createRequest({ attemptId, clientNotAfter: expiresAt, envelope: "schema-envelope", locator, ownerToken: token, settleNotAfter: now + 60, ttlSeconds: 3600, writeToken: token }, `v2.${token}`);
    await client.requestStatus({ locator, ownerToken: token });
    expect(seen).toEqual([
      { credentials: "omit", permit: `v2.${token}`, signal: true },
      { credentials: "omit", permit: `v2.${token}`, signal: true },
      { credentials: "omit", permit: null, signal: true }
    ]);
  });

  it("refuses a header permit in browser mode", async () => {
    const client = new KryptexClient(() => Promise.resolve(successResponse(API_ROUTES.createPermitStatus)), "https://secrets.example");
    expect(await apiFailure(client.permitStatus(`v2.${token}`))).toMatchObject({ code: "invalid_response" });
  });

  it("rejects oversized responses before parsing them", async () => {
    const oversized: typeof fetch = () => Promise.resolve(new Response("x".repeat(70_000), { headers: headers() }));
    const client = new KryptexClient(oversized, "https://secrets.example", "native");
    expect(await apiFailure(client.redeemPairing({ pollToken: token, userCode: "ABCD-EFGH" }))).toMatchObject({ code: "invalid_response" });
  });
});

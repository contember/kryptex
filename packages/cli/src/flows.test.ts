import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { ApiFailure } from "@kryptex/client";
import type {
  CreatePermitStatusResponse,
  CreateResourceResponse,
  DeviceAccessRequest,
  DevicePairingRedeemRequest,
  DevicePairingRedeemResponse,
  DevicePairingStartRequest,
  DevicePairingStartResponse,
  DevicePermitRequest,
  DevicePermitResponse,
  DeviceStatusResponse,
  PairingRedeemRequest,
  PairingRedeemResponse,
  PairingStartRequest,
  PairingStartResponse,
  RequestCreateRequest,
  RequestOwnerRequest,
  RequestPickupMetadata,
  RequestState,
  RequestStatusResponse,
  RevokeResponse,
  SendCreateRequest,
  SendManageRequest,
  SendState,
  SendStatusResponse,
  StateCheckedMetadata
} from "@kryptex/contracts/api";
import type { RequestAnswer } from "@kryptex/contracts/payloads";
import {
  decodeBase64Url,
  decodeBundle,
  decodeRandomFactor,
  decryptRequestSchemaEnvelope,
  decryptSendEnvelope,
  deriveRandomFactor,
  deriveRecipientKeyPair,
  deriveRequestOwnerKeys,
  deriveRequestWriteKeys,
  deriveSendRecipientKeys,
  encodeBase64Url,
  encryptRequestSchemaEnvelope,
  parseKxe1Header,
  parseResponseHeader,
  randomBytes,
  sealRequestResponse
} from "@kryptex/crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { run, type CommandResult, type Runtime } from "./cli.js";
import type { NativeClient } from "./flow.js";

const START_SECONDS = 1_800_000_000;
const SECRET = "sk-live-0123456789abcdef";

interface StoredRequest {
  readonly envelope: Uint8Array;
  readonly ownerToken: string;
  readonly serverExpiresAt: number;
  response: Uint8Array | null;
  state: RequestState;
}

interface StoredSend {
  readonly envelope: Uint8Array;
  readonly manageToken: string;
  readonly serverExpiresAt: number;
  state: SendState;
}

type Fault = "commit-then-lose-response" | "lose-response" | null;
/** `spend-then-fail` plays a rollout in which a new Worker spends the permit and a resource object of the old version refuses the form. */
type CreateFault = Fault | "spend-then-fail";

interface StoredGrant {
  readonly expiresAt: number;
  readonly mints: Map<string, { readonly mintedAt: number; readonly permit: string }>;
  minted: number;
  revoked: boolean;
  readonly token: string;
}

type StoredPairing = { readonly expiresAt: number; readonly userCode: string } & (
  | { readonly deviceLocator: string; readonly deviceToken: string; readonly kind: "device"; readonly maxDays: number }
  | { readonly kind: "legacy"; readonly pollToken: string }
);

/** An in-memory service that follows the API contract closely enough to drive the CLI state machines. */
class FakeService implements NativeClient {
  clock = START_SECONDS * 1_000;
  approved = false;
  /** What the person picks on the confirmation page of a device pairing. */
  approvalScope: "device" | "transfer" = "transfer";
  /** False plays a service that predates device grants. */
  deviceRoutes = true;
  devicePairingsStarted = 0;
  mintFault: Fault = null;
  rejectNextMint = false;
  rejectNextPermitStatus = false;
  permitUsed = false;
  createFault: CreateFault = null;
  /** Time a create spends on the way, which can make its `settleNotAfter` too close. */
  createDelaySeconds = 0;
  /** False plays a service that predates protocol version 2 and rejects its form before it spends the permit. */
  protocolV2 = true;
  pickupFault: Fault = null;
  readonly grants = new Map<string, StoredGrant>();
  readonly requests = new Map<string, StoredRequest>();
  readonly sends = new Map<string, StoredSend>();
  readonly #mintedPermits = new Map<string, { readonly expiresAt: number; used: boolean }>();
  #permit = `v2.${encodeBase64Url(randomBytes(32))}`;
  /** Keyed by the poll credential: the poll token, or the device token of a device pairing. */
  readonly #pairings = new Map<string, StoredPairing>();

  get seconds(): number {
    return Math.floor(this.clock / 1_000);
  }

  #newPairing(credential: string, pairing: StoredPairing): PairingStartResponse {
    this.#pairings.set(credential, pairing);
    this.#permit = `v2.${encodeBase64Url(randomBytes(32))}`;
    this.approved = false;
    this.permitUsed = false;
    return { pairingExpiresAt: pairing.expiresAt, serverTime: this.seconds, userCode: pairing.userCode };
  }

  /** An unapproved pairing ends at its expiry; an approved one stays redeemable, as the service retains it past expiry. */
  #pairing(credential: string, userCode: string): StoredPairing {
    const pairing = this.#pairings.get(credential);
    if (pairing?.userCode !== userCode || (!this.approved && this.seconds >= pairing.expiresAt)) throw new ApiFailure("unavailable", false);
    return pairing;
  }

  startPairing(input: PairingStartRequest): Promise<PairingStartResponse> {
    return Promise.resolve(this.#newPairing(input.pollToken, { expiresAt: this.seconds + 600, kind: "legacy", pollToken: input.pollToken, userCode: "ABCD-EFGH" }));
  }

  redeemPairing(input: PairingRedeemRequest): Promise<PairingRedeemResponse> {
    if (this.#pairing(input.pollToken, input.userCode).kind !== "legacy") throw new ApiFailure("unavailable", false);
    if (!this.approved) return Promise.resolve({ pairingExpiresAt: this.seconds + 600, state: "pending" });
    return Promise.resolve({ permit: this.#permit, permitExpiresAt: this.seconds + 600, serverTime: this.seconds, state: "approved" });
  }

  startDevicePairing(input: DevicePairingStartRequest): Promise<DevicePairingStartResponse> {
    if (!this.deviceRoutes) return Promise.reject(new ApiFailure("invalid_request", false));
    this.devicePairingsStarted += 1;
    return Promise.resolve(this.#newPairing(input.deviceToken, { ...input, expiresAt: this.seconds + 600, kind: "device", userCode: "WXYZ-2345" }));
  }

  redeemDevicePairing(input: DevicePairingRedeemRequest): Promise<DevicePairingRedeemResponse> {
    const pairing = this.#pairing(input.deviceToken, input.userCode);
    if (pairing.kind !== "device") throw new ApiFailure("unavailable", false);
    if (!this.approved) return Promise.resolve({ pairingExpiresAt: pairing.expiresAt, state: "pending" });
    if (this.approvalScope === "transfer") {
      return Promise.resolve({ permit: this.#permit, permitExpiresAt: this.seconds + 600, serverTime: this.seconds, state: "transfer" });
    }
    const grant = this.grants.get(pairing.deviceLocator) ?? { expiresAt: this.seconds + pairing.maxDays * 86400, mints: new Map(), minted: 0, revoked: false, token: pairing.deviceToken };
    this.grants.set(pairing.deviceLocator, grant);
    return Promise.resolve({ deviceExpiresAt: grant.expiresAt, state: "device" });
  }

  #grant(input: DeviceAccessRequest): StoredGrant {
    const grant = this.grants.get(input.deviceLocator);
    if (grant === undefined || !("deviceToken" in input) || grant.token !== input.deviceToken || this.seconds >= grant.expiresAt) {
      throw new ApiFailure("unavailable", false);
    }
    return grant;
  }

  mintDevicePermit(input: DevicePermitRequest): Promise<DevicePermitResponse> {
    const grant = this.#grant(input);
    if (grant.revoked) throw new ApiFailure("unavailable", false);
    if (this.rejectNextMint) {
      this.rejectNextMint = false;
      throw new ApiFailure("creation_permit_required", false);
    }
    const known = grant.mints.get(input.requestId);
    if (known !== undefined) {
      if (this.seconds - known.mintedAt > 120) throw new ApiFailure("creation_permit_required", false);
      if (this.#mintedPermits.get(known.permit)?.used === true) throw new ApiFailure("creation_permit_required", false);
      return Promise.resolve({ permit: known.permit, permitExpiresAt: known.mintedAt + 120, serverTime: this.seconds });
    }
    if (grant.minted >= 50) throw new ApiFailure("quota_exhausted", false);
    const permit = `v3.${encodeBase64Url(randomBytes(32))}`;
    grant.mints.set(input.requestId, { mintedAt: this.seconds, permit });
    grant.minted += 1;
    this.#mintedPermits.set(permit, { expiresAt: this.seconds + 120, used: false });
    if (this.mintFault === "commit-then-lose-response") {
      this.mintFault = null;
      return Promise.reject(new ApiFailure("network", true));
    }
    return Promise.resolve({ permit, permitExpiresAt: this.seconds + 120, serverTime: this.seconds });
  }

  deviceStatus(input: DeviceAccessRequest): Promise<DeviceStatusResponse> {
    const grant = this.#grant(input);
    const hourlyMints = Array.from({ length: 24 }, (_, index) => index === 23 ? grant.minted : 0);
    return Promise.resolve({ expiresAt: grant.expiresAt, hourlyMints, quotaRemaining: 50 - grant.minted, state: grant.revoked ? "revoked" : "active" });
  }

  revokeDevice(input: DeviceAccessRequest): Promise<RevokeResponse> {
    this.#grant(input).revoked = true;
    return Promise.resolve({ state: "revoked" });
  }

  #permitUsable(permit: string | undefined): boolean {
    if (permit === this.#permit) return !this.permitUsed;
    const minted = permit === undefined ? undefined : this.#mintedPermits.get(permit);
    return minted !== undefined && !minted.used && this.seconds < minted.expiresAt;
  }

  permitStatus(permit?: string): Promise<CreatePermitStatusResponse> {
    if (this.rejectNextPermitStatus || !this.#permitUsable(permit)) {
      this.rejectNextPermitStatus = false;
      return Promise.reject(new ApiFailure("creation_permit_required", false));
    }
    return Promise.resolve({ permitExpiresAt: this.seconds + 120, serverTime: this.seconds, state: "unused" });
  }

  #consumePermit(permit: string | undefined): void {
    if (!this.#permitUsable(permit)) throw new ApiFailure("creation_permit_required", false);
    if (permit === this.#permit) {
      this.permitUsed = true;
      return;
    }
    const minted = permit === undefined ? undefined : this.#mintedPermits.get(permit);
    if (minted !== undefined) minted.used = true;
  }

  createRequest(input: RequestCreateRequest, permit?: string): Promise<CreateResourceResponse> {
    this.clock += this.createDelaySeconds * 1_000;
    this.createDelaySeconds = 0;
    if (input.settleNotAfter < this.seconds + 15) return Promise.reject(new ApiFailure("invalid_request", false));
    if (!this.protocolV2 && parseKxe1Header(decodeBase64Url(input.envelope)).contentMode === 3) {
      return Promise.reject(new ApiFailure("invalid_request", false));
    }
    this.#consumePermit(permit);
    if (this.createFault === "spend-then-fail") {
      this.createFault = null;
      return Promise.reject(new ApiFailure("internal_error", true));
    }
    const serverExpiresAt = this.seconds + input.ttlSeconds;
    this.requests.set(input.locator, { envelope: decodeBase64Url(input.envelope), ownerToken: input.ownerToken, response: null, serverExpiresAt, state: "waiting" });
    if (this.createFault === "commit-then-lose-response") {
      this.createFault = null;
      return Promise.reject(new ApiFailure("network", true));
    }
    return Promise.resolve({ serverExpiresAt });
  }

  #request(input: RequestOwnerRequest): StoredRequest {
    const stored = this.requests.get(input.locator);
    if (stored?.ownerToken !== input.ownerToken) throw new ApiFailure("unavailable", false, this.seconds);
    return stored;
  }

  requestStatus(input: RequestOwnerRequest): Promise<RequestStatusResponse & StateCheckedMetadata> {
    const stored = this.#request(input);
    return Promise.resolve({ serverExpiresAt: stored.serverExpiresAt, state: stored.state, stateCheckedAt: this.seconds });
  }

  pickupRequest(input: RequestOwnerRequest): Promise<{ readonly bytes: Uint8Array<ArrayBuffer>; readonly metadata: RequestPickupMetadata }> {
    const stored = this.#request(input);
    if (stored.state !== "submitted" || stored.response === null) throw new ApiFailure("unavailable", false);
    stored.state = "picked_up";
    if (this.pickupFault === "lose-response") return Promise.reject(new ApiFailure("network", true));
    return Promise.resolve({ bytes: new Uint8Array(stored.response), metadata: { receipt: "r", serverExpiresAt: stored.serverExpiresAt } });
  }

  revokeRequest(input: RequestOwnerRequest): Promise<RevokeResponse> {
    this.#request(input).state = "revoked";
    return Promise.resolve({ state: "revoked" });
  }

  createSend(input: SendCreateRequest, permit?: string): Promise<CreateResourceResponse> {
    this.#consumePermit(permit);
    const serverExpiresAt = this.seconds + input.ttlSeconds;
    this.sends.set(input.locator, { envelope: decodeBase64Url(input.envelope), manageToken: input.manageToken, serverExpiresAt, state: "active" });
    return Promise.resolve({ serverExpiresAt });
  }

  #send(input: SendManageRequest): StoredSend {
    const stored = this.sends.get(input.locator);
    if (stored?.manageToken !== input.manageToken) throw new ApiFailure("unavailable", false, this.seconds);
    return stored;
  }

  sendStatus(input: SendManageRequest): Promise<SendStatusResponse & StateCheckedMetadata> {
    const stored = this.#send(input);
    return Promise.resolve({ failedAccessAttempts: 0, releasedAt: [], remainingRetrievals: 1, serverExpiresAt: stored.serverExpiresAt, state: stored.state, stateCheckedAt: this.seconds });
  }

  revokeSend(input: SendManageRequest): Promise<RevokeResponse> {
    this.#send(input).state = "revoked";
    return Promise.resolve({ state: "revoked" });
  }

  /** Plays the person who opens the write link: decrypts the form and seals an answer to the owner key. */
  async submit(writeUrl: string, answer: (fieldId: string) => string): Promise<void> {
    const bundle = decodeBundle(writeUrl.slice(writeUrl.indexOf("#") + 1));
    if (bundle.kind !== 3) throw new Error("not a write link");
    const stored = this.requests.get(encodeBase64Url(bundle.requestLocator));
    if (stored === undefined) throw new Error("unknown request");
    const keys = await deriveRequestWriteKeys(bundle.version, bundle.writeSeed, 0);
    const schema = await decryptRequestSchemaEnvelope(stored.envelope, keys.schemaKey, bundle, stored.serverExpiresAt, this.seconds);
    const answers: RequestAnswer[] = schema.payload.fields.filter((entry) => entry.type !== "instruction").map((entry) => ({ id: entry.id, value: answer(entry.id) }));
    stored.response = await sealRequestResponse({
      bundle,
      expectedClientNotAfter: schema.header.clientNotAfter,
      payload: { answers, kind: "request-response", schema: schema.payload },
      schemaDigest: schema.header.schemaDigest
    });
    stored.state = "submitted";
  }
}

let project: string;
let cwd: string;
let state: string;
let service: FakeService;
let stderr: Buffer[];
let printed: string[];

beforeEach(() => {
  project = realpathSync(mkdtempSync(join(tmpdir(), "kryptex-flow-")));
  cwd = project;
  state = join(project, ".state");
  execFileSync("git", ["init", "-q"], { cwd: project });
  writeFileSync(join(project, ".gitignore"), ".env\n.state/\nhandoff.txt\n");
  writeFileSync(join(project, "form.json"), JSON.stringify({
    fields: [
      { help: "", label: "Read me", required: false, type: "instruction" },
      { help: "Starts with sk-", label: "API key", required: true, target: "API_KEY", type: "secret" },
      { help: "", label: "Region", required: false, target: "REGION", type: "text" }
    ],
    title: "Deploy credentials"
  }));
  service = new FakeService();
  stderr = [];
  printed = [];
});

afterEach(() => {
  rmSync(project, { force: true, recursive: true });
});

function runtime(): Runtime {
  return {
    clientFor: () => service,
    cwd,
    environment: { KRYPTEX_ORIGIN: "https://kryptex.example", KRYPTEX_STATE_DIR: state },
    now: () => service.clock,
    sleep: (milliseconds) => {
      service.clock += milliseconds;
      return Promise.resolve();
    },
    stderr: (chunk) => {
      stderr.push(chunk);
    }
  };
}

async function kryptex(...argv: string[]): Promise<{ readonly exitCode: number; readonly output: Readonly<Record<string, unknown>> }> {
  const result: CommandResult = await run(argv, runtime());
  if ("text" in result) throw new Error("unexpected text output");
  printed.push(JSON.stringify(result.output));
  return result;
}

function text(output: Readonly<Record<string, unknown>>, key: string): string {
  const value = output[key];
  if (typeof value !== "string") throw new Error(`missing ${key}`);
  return value;
}

async function createRequest(...sink: string[]): Promise<string> {
  const created = await kryptex("request", "create", "--spec", "form.json", ...sink);
  expect(created.exitCode).toBe(3);
  expect(created.output).toMatchObject({ action: "pair", pairUrl: "https://kryptex.example/pair/device", state: "pairing", userCode: "WXYZ-2345" });
  return text(created.output, "handle");
}

async function pairAndCreate(handle: string): Promise<string> {
  service.approved = true;
  const created = await kryptex("wait", handle);
  expect(created).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link", handle, state: "waiting" } });
  return text(created.output, "writeUrl");
}

function answers(fieldId: string): string {
  return fieldId === "field002" ? SECRET : "";
}

describe("request", () => {
  it("delivers an answer into an ignored dotenv file without printing it", async () => {
    writeFileSync(join(project, ".env"), "# kept\nREGION=eu\n");
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "literal");
    expect((await kryptex("wait", handle, "--timeout", "5")).output).toMatchObject({ action: "pair", state: "pairing" });
    const writeUrl = await pairAndCreate(handle);
    expect(writeUrl).toMatch(/^https:\/\/kryptex\.example\/r#/u);
    expect(await kryptex("wait", handle, "--timeout", "5")).toMatchObject({ exitCode: 4, output: { state: "waiting", writeUrl } });

    await service.submit(writeUrl, answers);
    const delivered = await kryptex("wait", handle);
    expect(delivered).toMatchObject({ exitCode: 0, output: { delivered: { keys: ["API_KEY"], path: ".env" }, state: "delivered" } });
    expect(readFileSync(join(project, ".env"), "utf8")).toBe(`# kept\nREGION=eu\nAPI_KEY='${SECRET}'\n`);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { state: "delivered" } });

    expect(printed.join("\n")).not.toContain(SECRET);
    expect(readFileSync(join(state, `${handle}.json`), "utf8")).not.toContain(SECRET);
  });

  it("runs the recorded command with the values and redacts its output", async () => {
    const handle = await createRequest("--exec", "--", "sh", "-c", "echo \"key=$API_KEY region=[$REGION]\"");
    await service.submit(await pairAndCreate(handle), answers);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { delivered: { command: "sh", exitCode: 0, keys: ["API_KEY", "REGION"] } } });
    expect(Buffer.concat(stderr).toString("utf8")).toBe("key=[redacted:API_KEY] region=[]\n");
    expect(printed.join("\n")).not.toContain(SECRET);
  });

  it("runs a command outside a Git work tree, where an env file is refused", async () => {
    const outside = realpathSync(mkdtempSync(join(tmpdir(), "kryptex-outside-")));
    vi.stubEnv("GIT_CEILING_DIRECTORIES", dirname(outside));
    try {
      writeFileSync(join(outside, "form.json"), readFileSync(join(project, "form.json")));
      cwd = outside;
      const refused = await kryptex("request", "create", "--spec", "form.json", "--env-file", ".env", "--env-dialect", "literal");
      expect(refused).toMatchObject({ exitCode: 1, output: { error: "target_invalid" } });

      const handle = await createRequest("--exec", "--", "sh", "-c", `test "$(pwd -P)" = '${outside}'`);
      await service.submit(await pairAndCreate(handle), answers);
      expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { delivered: { command: "sh", exitCode: 0 }, state: "delivered" } });
    } finally {
      vi.unstubAllEnvs();
      rmSync(outside, { force: true, recursive: true });
    }
  });

  it("runs an exec request recorded with a project root by an earlier version", async () => {
    const handle = await createRequest("--exec", "--", "true");
    const path = join(state, `${handle}.json`);
    const recorded = readFileSync(path, "utf8");
    const legacy = recorded.replace("\"projectRoot\":null", `"projectRoot":${JSON.stringify(project)}`);
    expect(legacy).not.toBe(recorded);
    writeFileSync(path, legacy);
    await service.submit(await pairAndCreate(handle), answers);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { delivered: { command: "true" }, state: "delivered" } });
  });

  it("never acts on an env request recorded without a project root", async () => {
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "literal");
    const path = join(state, `${handle}.json`);
    const recorded = readFileSync(path, "utf8");
    const rootless = recorded.replace(/"projectRoot":"[^"]*"/u, "\"projectRoot\":null");
    expect(rootless).not.toBe(recorded);
    writeFileSync(path, rootless);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "state_invalid" } });
  });

  it("keeps the answer and retries the command after a failed run", async () => {
    const marker = join(project, "marker");
    const handle = await createRequest("--exec", "--", "sh", "-c", `test -f '${marker}'`);
    await service.submit(await pairAndCreate(handle), answers);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "exec_failed", retryable: true } });
    writeFileSync(marker, "");
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { state: "delivered" } });
  });

  it("reconciles a create whose response was lost after the service committed it", async () => {
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "expand");
    service.createFault = "commit-then-lose-response";
    const writeUrl = await pairAndCreate(handle);
    expect(service.requests.size).toBe(1);
    await service.submit(writeUrl, answers);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0 });
  });

  it("reports pickup_lost when the service released the answer but the response never arrived", async () => {
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "literal");
    await service.submit(await pairAndCreate(handle), answers);
    service.pickupFault = "lose-response";
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "pickup_lost", retryable: false } });
    expect(existsSync(join(project, ".env"))).toBe(false);
  });

  it("refuses to pick up while the dotenv file would conflict", async () => {
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "literal");
    await service.submit(await pairAndCreate(handle), answers);
    writeFileSync(join(project, ".env"), "API_KEY=a\nAPI_KEY=b\n");
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "env_file_conflict" } });
    expect([...service.requests.values()][0]?.state).toBe("submitted");
    writeFileSync(join(project, ".env"), "API_KEY=a\n");
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0 });
    expect(readFileSync(join(project, ".env"), "utf8")).toBe(`API_KEY='${SECRET}'\n`);
  });

  it("rejects an answer sealed for a different form", async () => {
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "literal");
    const writeUrl = await pairAndCreate(handle);
    const stored = [...service.requests.values()][0];
    if (stored === undefined) throw new Error("no request");
    const other = await createOtherForm();
    await service.submit(other, () => SECRET);
    stored.response = [...service.requests.values()][1]?.response ?? null;
    stored.state = "submitted";
    expect(writeUrl).not.toBe(other);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "answer_invalid" } });
  });

  it("creates version 2 requests whose link, form, and answer all carry that version", async () => {
    const handle = await createRequest(...EXPECT_SECRET);
    const writeUrl = await pairAndCreate(handle);
    expect(decodeBundle(writeUrl.slice(writeUrl.indexOf("#") + 1))).toMatchObject({ kind: 3, version: 2 });
    await service.submit(writeUrl, answers);
    const stored = [...service.requests.values()][0];
    expect(parseKxe1Header(stored?.envelope ?? new Uint8Array()).contentMode).toBe(3);
    expect(parseResponseHeader(stored?.response ?? new Uint8Array()).version).toBe(2);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { state: "delivered" } });
  });

  it("finishes a version 1 request recorded by an earlier CLI as version 1", async () => {
    const handle = await createRequest(...EXPECT_SECRET);
    await pairAndCreate(handle);
    const writeUrl = await replaceWithVersion1(handle);
    expect(decodeBundle(writeUrl.slice(writeUrl.indexOf("#") + 1))).toMatchObject({ kind: 3, version: 1 });
    await service.submit(writeUrl, answers);
    expect(parseResponseHeader([...service.requests.values()].at(-1)?.response ?? new Uint8Array()).version).toBe(1);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { state: "delivered" } });
  });

  it("waits for a service without version 2 instead of falling back to version 1", async () => {
    const handle = await createRequest(...EXPECT_SECRET);
    service.protocolV2 = false;
    service.approved = true;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "protocol_unsupported", retryable: true } });
    }
    expect(service.requests.size).toBe(0);
    service.protocolV2 = true;
    const waiting = await kryptex("wait", handle);
    expect(waiting).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link" } });
    await service.submit(text(waiting.output, "writeUrl"), answers);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { state: "delivered" } });
  });

  it("creates the request on a retry after a create arrived too late", async () => {
    const handle = await createRequest(...EXPECT_SECRET);
    service.approved = true;
    service.createDelaySeconds = 50;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "protocol_unsupported", retryable: true } });
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link" } });
  });

  it("recovers when the service spends the permit and then fails to store the request", async () => {
    const handle = await createRequest(...EXPECT_SECRET);
    service.approvalScope = "device";
    service.approved = true;
    service.createFault = "spend-then-fail";
    const waiting = await kryptex("wait", handle);
    expect(waiting).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link" } });
    expect(service.requests.size).toBe(1);
    expect([...service.grants.values()][0]?.minted).toBe(2);
    await service.submit(text(waiting.output, "writeUrl"), answers);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { state: "delivered" } });
  });

  it("rejects a version 1 answer the service returns for a version 2 request", async () => {
    const handle = await createRequest(...EXPECT_SECRET);
    await pairAndCreate(handle);
    const original = [...service.requests.values()][0];
    if (original === undefined) throw new Error("no request");
    const recorded = readFileSync(recordPath(handle), "utf8");
    await service.submit(await replaceWithVersion1(handle), answers);
    original.response = [...service.requests.values()].at(-1)?.response ?? null;
    original.state = "submitted";
    writeFileSync(recordPath(handle), recorded);
    expect(parseResponseHeader(original.response ?? new Uint8Array()).version).toBe(1);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "answer_invalid" } });
  });

  it("refuses a record with an unknown protocol version", async () => {
    const handle = await createRequest(...EXPECT_SECRET);
    await pairAndCreate(handle);
    const recorded = readFileSync(recordPath(handle), "utf8");
    const unknown = recorded.replace("\"protocolVersion\":2", "\"protocolVersion\":3");
    expect(unknown).not.toBe(recorded);
    writeFileSync(recordPath(handle), unknown);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "state_invalid" } });
  });

  it("starts a new pairing when the permit was already used", async () => {
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "literal");
    service.approved = true;
    service.permitUsed = true;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "pair", state: "pairing" } });
  });

  it("revokes and forgets a waiting request on discard", async () => {
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "literal");
    await pairAndCreate(handle);
    expect(await kryptex("discard", handle)).toMatchObject({ exitCode: 0, output: { discarded: true, handle, revoked: true } });
    expect([...service.requests.values()][0]?.state).toBe("revoked");
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "state_invalid" } });
  });

  it("lists operations without capabilities", async () => {
    const handle = await createRequest("--env-file", ".env", "--env-dialect", "literal");
    const writeUrl = await pairAndCreate(handle);
    const listed = await kryptex("list");
    expect(listed.output).toEqual({ operations: [{ expiresAt: START_SECONDS + 604800, handle, kind: "request", origin: "https://kryptex.example", state: "waiting", target: ".env" }] });
    expect(JSON.stringify(listed.output)).not.toContain(writeUrl.slice(writeUrl.indexOf("#") + 1));
  });
});

/** A sink that succeeds only when the delivered value is the submitted one. */
const EXPECT_SECRET = ["--exec", "--", "sh", "-c", `test "$API_KEY" = '${SECRET}'`];

/** Replaces a waiting request by a version 1 request, recorded as the CLI before version 2 recorded it, and returns its write link. */
async function replaceWithVersion1(handle: string): Promise<string> {
  const [locator, writeSeed, ownerSeed] = [randomBytes(16), randomBytes(32), randomBytes(32)];
  const [write, owner] = await Promise.all([deriveRequestWriteKeys(1, writeSeed, 0), deriveRequestOwnerKeys(1, ownerSeed)]);
  const { publicKey } = await deriveRecipientKeyPair(1, owner.recipientSeed);
  const serverExpiresAt = service.seconds + 900;
  const envelope = await encryptRequestSchemaEnvelope({
    clientNotAfter: serverExpiresAt,
    factorMode: 0,
    payload: {
      fields: [
        { help: "", id: "field001", label: "Read me", required: false, type: "instruction" },
        { help: "Starts with sk-", id: "field002", label: "API key", required: true, type: "secret" },
        { help: "", id: "field003", label: "Region", required: false, type: "text" }
      ],
      kind: "request-schema",
      recipientPublicKey: encodeBase64Url(publicKey),
      title: "Deploy credentials"
    },
    schemaKey: write.schemaKey
  });
  service.requests.set(encodeBase64Url(locator), { envelope, ownerToken: encodeBase64Url(owner.ownerToken), response: null, serverExpiresAt, state: "waiting" });
  rewriteRecord(handle, (record) => ({
    ...record,
    phase: {
      name: "waiting",
      reported: false,
      request: {
        clientNotAfter: serverExpiresAt,
        locator: encodeBase64Url(locator),
        ownerSeed: encodeBase64Url(ownerSeed),
        schemaDigest: encodeBase64Url(parseKxe1Header(envelope).schemaDigest),
        serverExpiresAt,
        writeSeed: encodeBase64Url(writeSeed)
      }
    }
  }));
  const reported = await kryptex("wait", handle);
  expect(reported).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link" } });
  return text(reported.output, "writeUrl");
}

/** Creates a second, unrelated request and returns its write link. */
async function createOtherForm(): Promise<string> {
  writeFileSync(join(project, "other.json"), JSON.stringify({ fields: [{ help: "", label: "Other", required: true, target: "API_KEY", type: "secret" }], title: "Other" }));
  service.permitUsed = false;
  const created = await kryptex("request", "create", "--spec", "other.json", "--env-file", ".env", "--env-dialect", "literal");
  const handle = text(created.output, "handle");
  service.approved = true;
  return text((await kryptex("wait", handle)).output, "writeUrl");
}

const SEND_ARGS = ["send", "create", "--from-env-file", ".env", "--env-dialect", "literal", "--key", "API_KEY", "--key", "REGION", "--handoff-file", "handoff.txt"];
const SENT_PAYLOAD = { fields: [{ label: "API_KEY", type: "secret", value: SECRET }, { label: "REGION", type: "secret", value: "eu" }], kind: "fields" };

/** Pairs and creates a send, and returns the recipient link the agent hands over. */
async function createSend(...extra: string[]): Promise<{ readonly handle: string; readonly recipientUrl: string }> {
  writeFileSync(join(project, ".env"), `API_KEY=${SECRET}\nREGION=eu\n`);
  const created = await kryptex(...SEND_ARGS, ...extra);
  expect(created).toMatchObject({ exitCode: 3, output: { action: "pair", kind: "send" } });
  const handle = text(created.output, "handle");
  service.approved = true;
  const handed = await kryptex("wait", handle);
  expect(handed).toMatchObject({ exitCode: 3, output: { action: "hand_over_recipient_link", handle, handoffFile: "handoff.txt", state: "created" } });
  expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 0, output: { state: "created" } });
  return { handle, recipientUrl: text(handed.output, "recipientUrl") };
}

/** Opens the stored send as the web pickup does, from the recipient link and, for factor mode 2, the second key. */
async function openSend(recipientUrl: string, secondKey: string | null): Promise<{ readonly factorMode: number; readonly maxRetrievals: number; readonly payload: unknown }> {
  const bundle = decodeBundle(recipientUrl.slice(recipientUrl.indexOf("#") + 1));
  if (bundle.kind !== 1) throw new Error("not a recipient link");
  const factor = secondKey === null ? undefined : await deriveRandomFactor(decodeRandomFactor(secondKey));
  const keys = await deriveSendRecipientKeys(bundle.sendSeed, bundle.factorMode, factor);
  const stored = service.sends.get(encodeBase64Url(keys.locator));
  if (stored === undefined) throw new Error("send not stored under the recipient locator");
  const opened = await decryptSendEnvelope(stored.envelope, keys.contentKey, bundle.factorMode, stored.serverExpiresAt, service.seconds);
  return { factorMode: bundle.factorMode, maxRetrievals: parseKxe1Header(stored.envelope).maxRetrievals, payload: opened.payload };
}

function recordPath(handle: string): string {
  return join(state, `${handle}.json`);
}

/** Rewrites an operation record as an earlier CLI or a corruption would have left it. */
function rewriteRecord(handle: string, change: (record: Record<string, unknown>) => Record<string, unknown>): void {
  const parsed: unknown = JSON.parse(readFileSync(recordPath(handle), "utf8"));
  if (typeof parsed !== "object" || parsed === null) throw new Error("record is not an object");
  writeFileSync(recordPath(handle), JSON.stringify(change({ ...parsed })), { mode: 0o600 });
}

describe("send", () => {
  it("creates a link-only send with three opens by default", async () => {
    const { recipientUrl } = await createSend();
    const handoff = readFileSync(join(project, "handoff.txt"), "utf8");
    expect(handoff).not.toMatch(/Second key/u);
    expect(handoff).toMatch(/^The recipient link alone opens the secret\./mu);
    expect(handoff).toMatch(/^Management link: https:\/\/kryptex\.example\/m#/mu);
    for (const output of printed) {
      expect(output).not.toContain(SECRET);
      expect(output).not.toContain("/m#");
    }
    expect(await openSend(recipientUrl, null)).toEqual({ factorMode: 0, maxRetrievals: 3, payload: SENT_PAYLOAD });
  });

  it("creates a send whose second key exists only in the hand-off file with --second-key", async () => {
    const { recipientUrl } = await createSend("--second-key", "--max-retrievals", "1");
    const handoff = readFileSync(join(project, "handoff.txt"), "utf8");
    const secondKey = /^Second key: (.+)$/mu.exec(handoff)?.[1] ?? "";
    expect(secondKey).not.toBe("");
    const managementLink = /^Management link: (https:\/\/kryptex\.example\/m#.+)$/mu.exec(handoff)?.[1] ?? "";
    const expires = /^Expires: (.+)$/mu.exec(handoff)?.[1] ?? "";
    // Pinned byte for byte: a record left in `handoff` by an earlier CLI accepts its already-written file only if it is identical.
    expect(handoff).toBe([
      "Kryptex hand-off",
      "",
      `Second key: ${secondKey}`,
      "Send the second key to the recipient through a different channel than the recipient link: a call, a chat on another device, or in person. Never append it to the link.",
      "",
      `Management link: ${managementLink}`,
      "Keep the management link for yourself. It lets you check releases, shorten the expiry, or revoke the secret.",
      "",
      `Expires: ${expires}`,
      ""
    ].join("\n"));
    for (const output of printed) {
      expect(output).not.toContain(SECRET);
      expect(output).not.toContain(secondKey);
    }
    expect(await openSend(recipientUrl, secondKey)).toEqual({ factorMode: 2, maxRetrievals: 1, payload: SENT_PAYLOAD });
  });

  it("finishes a send recorded by an earlier CLI with its second key", async () => {
    writeFileSync(join(project, ".env"), `API_KEY=${SECRET}\nREGION=eu\n`);
    const handle = text((await kryptex(...SEND_ARGS)).output, "handle");
    const withoutProtection = (record: Record<string, unknown>) => Object.fromEntries(Object.entries(record).filter(([key]) => key !== "protection"));
    rewriteRecord(handle, withoutProtection);
    // A foreign file blocks the hand-off, so the record stops in `handoff`, where the earlier CLI stored the second key too.
    writeFileSync(join(project, "handoff.txt"), "foreign");
    service.approved = true;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "handoff_failed", handle } });
    const stopped = readFileSync(recordPath(handle), "utf8");
    expect(JSON.parse(stopped)).toMatchObject({ phase: { name: "handoff" } });
    expect(stopped).toMatch(/"secondKey":"[A-Za-z0-9_-]{22}"/u);
    rewriteRecord(handle, withoutProtection);

    rmSync(join(project, "handoff.txt"));
    const handed = await kryptex("wait", handle);
    expect(handed).toMatchObject({ exitCode: 3, output: { action: "hand_over_recipient_link", handle } });
    const secondKey = /^Second key: (.+)$/mu.exec(readFileSync(join(project, "handoff.txt"), "utf8"))?.[1] ?? null;
    expect(await openSend(text(handed.output, "recipientUrl"), secondKey)).toEqual({ factorMode: 2, maxRetrievals: 3, payload: SENT_PAYLOAD });
  });

  it.each([
    ["link-only", "a second key", (send: Record<string, unknown>) => ({ ...send, secondKey: encodeBase64Url(randomBytes(16)) })],
    ["second-key", "no second key", (send: Record<string, unknown>) => ({ ...send, secondKey: null })]
  ])("refuses a %s send whose stored attempt has %s", async (protection, _description, change) => {
    writeFileSync(join(project, ".env"), `API_KEY=${SECRET}\nREGION=eu\n`);
    const handle = text((await kryptex(...SEND_ARGS)).output, "handle");
    writeFileSync(join(project, "handoff.txt"), "foreign");
    service.approved = true;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "handoff_failed" } });
    rewriteRecord(handle, (record) => {
      const phase = record["phase"];
      if (typeof phase !== "object" || phase === null) throw new Error("no phase");
      const send: unknown = Reflect.get(phase, "send");
      if (typeof send !== "object" || send === null) throw new Error("no send");
      return { ...record, phase: { name: "handoff", send: change({ ...send }) }, protection };
    });
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "state_invalid", handle } });
  });

  it("refuses a hand-off file that already exists or Git would track", async () => {
    writeFileSync(join(project, ".env"), `API_KEY=${SECRET}\n`);
    writeFileSync(join(project, "handoff.txt"), "");
    const exists = await kryptex("send", "create", "--from-env-file", ".env", "--env-dialect", "literal", "--key", "API_KEY", "--handoff-file", "handoff.txt");
    expect(exists).toMatchObject({ exitCode: 1, output: { error: "target_invalid" } });
    const visible = await kryptex("send", "create", "--from-env-file", ".env", "--env-dialect", "literal", "--key", "API_KEY", "--handoff-file", "visible.txt");
    expect(visible).toMatchObject({ exitCode: 1, output: { error: "target_invalid" } });
    expect(existsSync(state)).toBe(false);
  });
});

const ORIGIN = "https://kryptex.example";
const ENV_SINK = ["--env-file", ".env", "--env-dialect", "literal"];

function devicePath(): string {
  return join(state, "devices", `${createHash("sha256").update(ORIGIN).digest("hex")}.json`);
}

function onlyGrant(): StoredGrant & { readonly locator: string } {
  const entries = [...service.grants];
  const [entry] = entries;
  if (entries.length !== 1 || entry === undefined) throw new Error("expected exactly one grant");
  return Object.assign(entry[1], { locator: entry[0] });
}

/** Replaces the device file with mutated content, keeping mode 0600. */
function rewriteDeviceFile(change: (grant: Record<string, unknown>) => Record<string, unknown>): void {
  const parsed: unknown = JSON.parse(readFileSync(devicePath(), "utf8"));
  if (typeof parsed !== "object" || parsed === null) throw new Error("device file is not an object");
  writeFileSync(devicePath(), JSON.stringify(change({ ...parsed })), { mode: 0o600 });
}

/** Runs the first operation through a device pairing that the person approves for this machine. */
async function pairDevice(...extra: string[]): Promise<string> {
  const handle = await createRequest(...ENV_SINK, ...extra);
  service.approvalScope = "device";
  await pairAndCreate(handle);
  return handle;
}

async function stateOf(handle: string): Promise<unknown> {
  const listed = await kryptex("list");
  const operations = listed.output["operations"];
  if (!Array.isArray(operations)) throw new Error("no operations");
  const found: unknown = operations.find((entry: unknown) => typeof entry === "object" && entry !== null && Reflect.get(entry, "handle") === handle);
  return typeof found === "object" && found !== null ? Reflect.get(found, "state") : undefined;
}

function expectNoDeviceSecrets(): void {
  const grant = onlyGrant();
  for (const output of printed) {
    expect(output).not.toContain(grant.token);
    expect(output).not.toContain(grant.locator);
  }
}

describe("device grants", () => {
  it("pairs once and then creates requests and sends without pairing", async () => {
    await pairDevice("--device-days", "7");
    const grant = onlyGrant();
    expect(grant.expiresAt).toBe(START_SECONDS + 7 * 86400);
    expect(statSync(join(state, "devices")).mode & 0o777).toBe(0o700);
    expect(statSync(devicePath()).mode & 0o777).toBe(0o600);
    expect(JSON.parse(readFileSync(devicePath(), "utf8"))).toEqual({
      deviceExpiresAt: grant.expiresAt,
      deviceLocator: grant.locator,
      deviceToken: grant.token,
      origin: ORIGIN,
      version: 1
    });

    const second = await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK);
    expect(second).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link", kind: "request", state: "waiting" } });
    await service.submit(text(second.output, "writeUrl"), answers);
    expect(await kryptex("wait", text(second.output, "handle"))).toMatchObject({ exitCode: 0, output: { state: "delivered" } });

    writeFileSync(join(project, "source.env"), `API_KEY=${SECRET}\n`);
    writeFileSync(join(project, ".gitignore"), ".env\n.state/\nhandoff.txt\nsource.env\n");
    const sent = await kryptex("send", "create", "--from-env-file", "source.env", "--env-dialect", "literal", "--key", "API_KEY", "--handoff-file", "handoff.txt");
    expect(sent).toMatchObject({ exitCode: 3, output: { action: "hand_over_recipient_link", kind: "send", state: "created" } });

    expect(service.devicePairingsStarted).toBe(1);
    expect(grant.minted).toBe(3);
    expectNoDeviceSecrets();
  });

  it("asks for the requested device lifetime and rejects others", async () => {
    expect(await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK, "--device-days", "14")).toMatchObject({ exitCode: 2, output: { error: "usage" } });
    expect(existsSync(state)).toBe(false);
  });

  it("pairs again after a transfer-only approval", async () => {
    await pairAndCreate(await createRequest(...ENV_SINK));
    expect(existsSync(devicePath())).toBe(false);
    expect(service.grants.size).toBe(0);
    await createRequest(...ENV_SINK);
    expect(service.devicePairingsStarted).toBe(2);
  });

  it("replays a mint whose response was lost with the same request ID", async () => {
    await pairDevice();
    service.mintFault = "commit-then-lose-response";
    const lost = await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK);
    expect(lost).toMatchObject({ exitCode: 1, output: { error: "network", retryable: true } });
    const handle = text(lost.output, "handle");
    expect(await stateOf(handle)).toBe("minting");
    expect(onlyGrant().minted).toBe(2);

    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link", handle } });
    expect(onlyGrant().minted).toBe(2);
  });

  it("mints with a fresh request ID once the service no longer repeats the lost mint", async () => {
    await pairDevice();
    service.mintFault = "commit-then-lose-response";
    const handle = text((await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK)).output, "handle");
    service.clock += 125_000;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link", handle } });
    expect(onlyGrant().minted).toBe(3);
    expect(existsSync(devicePath())).toBe(true);
  });

  it("keeps the operation and the device file when the quota is exhausted", async () => {
    await pairDevice();
    onlyGrant().minted = 50;
    const exhausted = await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK);
    expect(exhausted).toMatchObject({ exitCode: 1, output: { error: "quota_exhausted", retryable: true } });
    const handle = text(exhausted.output, "handle");
    expect(await stateOf(handle)).toBe("minting");
    expect(existsSync(devicePath())).toBe(true);

    onlyGrant().minted = 0;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link", handle } });
  });

  it("deletes the device file of a revoked grant and pairs again", async () => {
    await pairDevice();
    onlyGrant().revoked = true;
    const created = await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK);
    expect(created).toMatchObject({ exitCode: 3, output: { action: "pair", pairUrl: `${ORIGIN}/pair/device`, state: "pairing" } });
    expect(existsSync(devicePath())).toBe(false);
    expect(service.devicePairingsStarted).toBe(2);
  });

  it("mints again when the service rejects a minted permit", async () => {
    await pairDevice();
    service.rejectNextPermitStatus = true;
    expect(await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link" } });
    expect(onlyGrant().minted).toBe(3);
  });

  it("falls back to a one-permit pairing on a service without device grants", async () => {
    service.deviceRoutes = false;
    const created = await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK);
    expect(created).toMatchObject({ exitCode: 3, output: { action: "pair", pairUrl: `${ORIGIN}/pair#ABCD-EFGH`, state: "pairing", userCode: "ABCD-EFGH" } });
    await pairAndCreate(text(created.output, "handle"));
    expect(existsSync(devicePath())).toBe(false);
  });

  it("finishes a pairing record written by an earlier CLI through the legacy pairing", async () => {
    service.deviceRoutes = false;
    const handle = text((await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK)).output, "handle");
    const path = join(state, `${handle}.json`);
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    if (typeof parsed !== "object" || parsed === null) throw new Error("record is not an object");
    expect(Object.keys(parsed)).toContain("deviceDays");
    const earlier = Object.fromEntries(Object.entries(parsed).filter(([key]) => key !== "deviceDays"));
    writeFileSync(path, JSON.stringify(earlier), { mode: 0o600 });
    service.deviceRoutes = true;

    expect(await kryptex("wait", handle, "--timeout", "5")).toMatchObject({ exitCode: 4, output: { action: "pair", pairUrl: `${ORIGIN}/pair#ABCD-EFGH` } });
    await pairAndCreate(handle);
  });

  it("replaces an expired legacy pairing with a device pairing", async () => {
    service.deviceRoutes = false;
    const handle = text((await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK)).output, "handle");
    service.deviceRoutes = true;
    service.clock += 601_000;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "pair", pairUrl: `${ORIGIN}/pair/device`, userCode: "WXYZ-2345" } });
  });

  it.each([
    ["readable by others", () => {
      chmodSync(devicePath(), 0o644);
    }],
    ["an extra key", () => {
      rewriteDeviceFile((grant) => ({ ...grant, scope: "device" }));
    }],
    ["another origin", () => {
      rewriteDeviceFile((grant) => ({ ...grant, origin: "https://other.example" }));
    }],
    ["another version", () => {
      rewriteDeviceFile((grant) => ({ ...grant, version: 2 }));
    }],
    ["a short token", () => {
      rewriteDeviceFile((grant) => ({ ...grant, deviceToken: "AAAA" }));
    }]
  ])("blocks the origin while the device file is %s, until device forget --force", async (_name, corrupt) => {
    await pairDevice();
    corrupt();
    const handles = (await kryptex("list")).output["operations"];
    expect(await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK)).toMatchObject({ exitCode: 1, output: { error: "state_invalid" } });
    expect((await kryptex("list")).output["operations"]).toEqual(handles);
    expect(await kryptex("device", "status")).toEqual({ exitCode: 0, output: { device: { state: "invalid" }, origin: ORIGIN } });
    expect(await kryptex("device", "forget")).toMatchObject({ exitCode: 1, output: { error: "state_invalid" } });
    expect(existsSync(devicePath())).toBe(true);

    expect(await kryptex("device", "forget", "--force")).toEqual({ exitCode: 0, output: { forgotten: true, origin: ORIGIN, revoked: false } });
    expect(existsSync(devicePath())).toBe(false);
    await createRequest(...ENV_SINK);
  });

  it("treats a device file past its expiry as absent", async () => {
    await pairDevice();
    rewriteDeviceFile((grant) => ({ ...grant, deviceExpiresAt: service.seconds }));
    expect(await kryptex("device", "status")).toEqual({ exitCode: 0, output: { device: { state: "none" }, origin: ORIGIN } });
    await createRequest(...ENV_SINK);
  });

  it("fails a minting operation while the device file is invalid and keeps its state", async () => {
    await pairDevice();
    onlyGrant().minted = 50;
    const handle = text((await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK)).output, "handle");
    chmodSync(devicePath(), 0o640);
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 1, output: { error: "state_invalid", handle } });
    expect(await stateOf(handle)).toBe("minting");
    await kryptex("device", "forget", "--force");
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "pair", handle } });
  });

  it("reports and revokes the grant without printing the device token", async () => {
    expect(await kryptex("device", "status")).toEqual({ exitCode: 0, output: { device: { state: "none" }, origin: ORIGIN } });
    await pairDevice();
    const grant = onlyGrant();
    expect(await kryptex("device", "status", "--origin", ORIGIN)).toEqual({
      exitCode: 0,
      output: {
        device: { expiresAt: grant.expiresAt, hourlyMints: [...Array.from({ length: 23 }, () => 0), 1], quotaRemaining: 49, state: "active" },
        origin: ORIGIN
      }
    });
    expect(await kryptex("device", "forget")).toEqual({ exitCode: 0, output: { forgotten: true, origin: ORIGIN, revoked: true } });
    expect(grant.revoked).toBe(true);
    expect(existsSync(devicePath())).toBe(false);
    expect(await kryptex("device", "status")).toEqual({ exitCode: 0, output: { device: { state: "none" }, origin: ORIGIN } });
    expect(await kryptex("device", "forget")).toEqual({ exitCode: 0, output: { forgotten: false, origin: ORIGIN, revoked: false } });
    expectNoDeviceSecrets();
  });

  const approvals: readonly (readonly [string, "device" | "transfer", boolean])[] = [
    ["for this machine", "device", true],
    ["for one transfer", "transfer", false]
  ];

  it.each(approvals)("redeems a pairing approved %s after its local expiry", async (_name, scope, stored) => {
    const handle = await createRequest(...ENV_SINK);
    service.approvalScope = scope;
    service.approved = true;
    service.clock += 601_000;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link", handle } });
    expect(service.devicePairingsStarted).toBe(1);
    expect(existsSync(devicePath())).toBe(stored);
  });

  it("redeems an approved legacy pairing after its local expiry", async () => {
    service.deviceRoutes = false;
    const handle = text((await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK)).output, "handle");
    service.approved = true;
    service.clock += 601_000;
    expect(await kryptex("wait", handle)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link", handle } });
  });

  it.each([
    ["revoked", true],
    ["left to expire when the revoke fails", false]
  ])("keeps the stored grant when a concurrent pairing is also approved for this machine; the new grant is %s", async (_name, revokes) => {
    const first = await createRequest(...ENV_SINK);
    const second = await createRequest(...ENV_SINK);
    service.approvalScope = "device";
    service.approved = true;
    expect(await kryptex("wait", first)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link" } });
    const stored = readFileSync(devicePath(), "utf8");
    if (!revokes) service.revokeDevice = () => Promise.reject(new ApiFailure("network", true));

    expect(await kryptex("wait", second)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link", handle: second } });
    expect(readFileSync(devicePath(), "utf8")).toBe(stored);
    const parsed: unknown = JSON.parse(stored);
    const kept: unknown = typeof parsed === "object" && parsed !== null ? Reflect.get(parsed, "deviceLocator") : undefined;
    const grants = [...service.grants];
    expect(grants).toHaveLength(2);
    for (const [locator, grant] of grants) {
      expect(grant.revoked).toBe(locator === kept ? false : revokes);
      expect(grant.minted).toBe(locator === kept ? 2 : 0);
    }
  });

  it("mints a fresh request ID and keeps the device file when the mint answers creation_permit_required", async () => {
    await pairDevice();
    service.rejectNextMint = true;
    expect(await kryptex("request", "create", "--spec", "form.json", ...ENV_SINK)).toMatchObject({ exitCode: 3, output: { action: "hand_over_write_link" } });
    expect(existsSync(devicePath())).toBe(true);
    expect(onlyGrant().minted).toBe(2);
    expect(service.devicePairingsStarted).toBe(1);
  });

  it("keeps the device file when the revoke fails, unless forced", async () => {
    await pairDevice();
    const revokeDevice = service.revokeDevice.bind(service);
    service.revokeDevice = () => Promise.reject(new ApiFailure("network", true));
    expect(await kryptex("device", "forget")).toMatchObject({ exitCode: 1, output: { error: "network", retryable: true } });
    expect(existsSync(devicePath())).toBe(true);
    expect(await kryptex("device", "forget", "--force")).toEqual({ exitCode: 0, output: { forgotten: true, origin: ORIGIN, revoked: false } });
    service.revokeDevice = revokeDevice;
    expect(existsSync(devicePath())).toBe(false);
  });
});

export type FactorMode = 0 | 1 | 2;
/** Protocol version of a request. Sends exist only in version 1. */
export type RequestVersion = 1 | 2;
export type ContentMode = 1 | 2 | 3;
export type BundleKind = 1 | 2 | 3 | 4;
export type ResourceKind = 1 | 2 | 3 | 4 | 5 | 6;
export type CapabilityKind = 1 | 2 | 3 | 4 | 5 | 6 | 7;
export type DeviceGrantDays = 1 | 7 | 30 | 90;
export type TtlSeconds = 900 | 3600 | 28800 | 86400 | 259200 | 604800 | 1209600 | 2592000;

export const PROTOCOL_VERSION = 1;
export const KXB1_MAGIC = "KXB1";
export const KXE1_MAGIC = "KXE1";
export const KXR1_MAGIC = "KXR1";
export const KXR2_MAGIC = "KXR2";

/** The version every new request is created with. Nothing a service answers may change it. */
export const CURRENT_REQUEST_VERSION = 2;

export const FACTOR_MODE_NONE: FactorMode = 0;
export const FACTOR_MODE_PASSPHRASE: FactorMode = 1;
export const FACTOR_MODE_RANDOM: FactorMode = 2;
export const CONTENT_MODE_SEND: ContentMode = 1;
export const CONTENT_MODE_REQUEST_SCHEMA: ContentMode = 2;
export const CONTENT_MODE_REQUEST_SCHEMA_V2: ContentMode = 3;

export const LOCATOR_BYTE_LENGTH = 16;
export const TOKEN_BYTE_LENGTH = 32;
export const DIGEST_BYTE_LENGTH = 32;
export const FACTOR_BYTE_LENGTH = 32;
export const SALT_BYTE_LENGTH = 16;
export const REQUEST_ID_BYTE_LENGTH = 16;

/** Reported failed access attempts stop counting here, so the status contract stays bounded. */
export const FAILED_ACCESS_SATURATION = 999;

export const ALLOWED_TTL_SECONDS: readonly number[] = Object.freeze([
  900,
  3600,
  28800,
  86400,
  259200,
  604800,
  1209600,
  2592000
]);
export const ALLOWED_PLAINTEXT_BUCKET_LENGTHS: readonly number[] = Object.freeze([
  4096,
  16384,
  65536,
  262144,
  1048576
]);
export const ALLOWED_KXE1_LENGTHS: readonly number[] = Object.freeze([
  4174,
  16462,
  65614,
  262222,
  1048654
]);
export const ALLOWED_KXR1_LENGTHS: readonly number[] = Object.freeze([
  4198,
  16486,
  65638,
  262246,
  1048678
]);

export const ALLOWED_KXR2_LENGTHS: readonly number[] = Object.freeze([
  5286,
  17574,
  66726,
  263334,
  1049766
]);

export const X25519_PUBLIC_KEY_BYTE_LENGTH = 32;
export const XWING_PUBLIC_KEY_BYTE_LENGTH = 1216;
export const X25519_ENC_BYTE_LENGTH = 32;
export const XWING_ENC_BYTE_LENGTH = 1120;

export const MAX_KXE1_LENGTH = 1048654;
export const MAX_KXR1_LENGTH = 1048678;
export const MAX_KXR2_LENGTH = 1049766;
export const MIN_PASSPHRASE_UTF8_BYTES = 12;
export const MAX_PASSPHRASE_UTF8_BYTES = 256;
export const MAX_FIELDS = 32;
export const MAX_LABEL_UTF8_BYTES = 120;
export const MAX_HELP_UTF8_BYTES = 500;
export const MAX_VALUE_UTF8_BYTES = 262144;

export const API_ROUTES = Object.freeze({
  createPermit: "/api/v2/create-permits",
  createPermitStatus: "/api/v2/create-permits/status",
  devicePairingApprove: "/api/v3/devices/pairings/approve",
  devicePairingClaim: "/api/v3/devices/pairings/claim",
  devicePairingClaimStatus: "/api/v3/devices/pairings/claim/status",
  devicePairingRedeem: "/api/v3/devices/pairings/redeem",
  devicePairingStart: "/api/v3/devices/pairings",
  devicePermit: "/api/v3/devices/permits",
  deviceRevoke: "/api/v3/devices/revoke",
  deviceStatus: "/api/v3/devices/status",
  pairingApprove: "/api/v2/create-permits/pairings/approve",
  pairingRedeem: "/api/v2/create-permits/pairings/redeem",
  pairingStart: "/api/v2/create-permits/pairings",
  requestCreate: "/api/v1/requests",
  requestPickup: "/api/v1/requests/pickup",
  requestRevoke: "/api/v1/requests/revoke",
  requestSchema: "/api/v1/requests/schema",
  requestShorten: "/api/v1/requests/shorten",
  requestStatus: "/api/v1/requests/status",
  requestSubmit: "/api/v1/requests/submit",
  sendCreate: "/api/v1/sends",
  sendRetrieve: "/api/v1/sends/retrieve",
  sendRevoke: "/api/v1/sends/revoke",
  sendShorten: "/api/v1/sends/shorten",
  sendStatus: "/api/v1/sends/status"
});

export const RESPONSE_HEADERS = Object.freeze({
  cacheControl: "Cache-Control",
  contentTypeOptions: "X-Content-Type-Options",
  receipt: "Kryptex-Receipt",
  referrerPolicy: "Referrer-Policy",
  remainingReleases: "Kryptex-Remaining-Releases",
  serverExpiresAt: "Kryptex-Server-Expires-At",
  serverTime: "Kryptex-Server-Time",
  stateCheckedAt: "Kryptex-State-Checked-At"
});

/** Native clients present a creation permit in this request header; browsers use the HttpOnly cookie. */
export const CREATE_PERMIT_HEADER = "Kryptex-Create-Permit";
export const PAIRING_TTL_SECONDS = 600;

export const DEVICE_GRANT_DAYS: readonly DeviceGrantDays[] = Object.freeze([1, 7, 30, 90]);
export const DEFAULT_DEVICE_GRANT_DAYS: DeviceGrantDays = 30;
export const DEVICE_PAIRING_TTL_SECONDS = 600;
export const DEVICE_PERMIT_TTL_SECONDS = 120;
/** A claimed device pairing stays redeemable this long, so a client that missed the claim still learns its grant. */
export const DEVICE_PAIRING_CLAIM_RETENTION_SECONDS = 1800;
export const DEVICE_QUOTA_PER_DAY = 50;
export const DEVICE_QUOTA_WINDOW_HOURS = 24;
export const DEVICE_CLAIM_COOKIE = "kx_device_claim_v3";
export const DEVICE_LINK_MAGIC = "KXD1";
export const DEVICE_LINK_VERSION = 1;
export const DEVICE_LINK_BYTE_LENGTH = 53;

export function isDeviceGrantDays(value: number): value is DeviceGrantDays {
  return value === 1 || value === 7 || value === 30 || value === 90;
}

export function isTtlSeconds(value: number): value is TtlSeconds {
  return value === 900 || value === 3600 || value === 28800 || value === 86400 || value === 259200 || value === 604800 || value === 1209600 || value === 2592000;
}

# Production deployment

Verification and deployment are separate workflows.

[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs the protocol-vector, lint, type, test, and build gates on every push to `main` and on every pull request. It never touches Cloudflare and needs no secrets.

[`.github/workflows/deploy.yml`](../../.github/workflows/deploy.yml) deploys. Never run a production deploy from a workstation. Pushing a tag that starts with `v` followed by a digit, or dispatching the workflow manually, runs the same pipeline:

1. Run the CI workflow again against the tagged commit, because a tag can point at a commit that never passed those gates.
2. Enter the protected `production` GitHub Environment.
3. Validate all production variables and secrets.
4. Build the web assets with the production Turnstile sitekey.
5. Open a short-lived Cloudflare API session through GitHub OIDC.
6. Deploy the Worker with Wrangler.
7. Run read-only and non-consuming HTTP smoke checks.

The workflow does not create the R2 bucket or touch its settings. The bucket, its lifecycle rule and its privacy are set
by hand: see [R2 candidate lifecycle backstop](./r2-lifecycle.md).

Release to all traffic at once, never as a gradual deployment. The Worker and its Durable Objects must run the same version: in a mixed state a new Worker can spend a creation permit and then reach an old request object that refuses a [version 2](../spec/protocol-v2.md) form. Creating a request can fail this way for the moment in which the versions change. Nothing is stored, and trying again works once the new version is everywhere.

The pipeline does not perform an automatic rollback. A failed post-deploy smoke check leaves the new version visible and marks the workflow failed. Inspect the failure before rolling forward or using Cloudflare's version rollback controls. Rolling back to a release before [protocol version 2](../spec/protocol-v2.md) makes existing version 2 request links unusable in the web client, and new CLIs cannot create requests, until a release with version 2 is deployed again.

## Releasing

Tag the commit that should reach production, then push the tag:

```sh
git tag v1.0.0
git push origin v1.0.0
```

A tag alone does not deploy anything unless the `production` environment is configured. An unconfigured environment fails the validation gate before Wrangler runs.

## GitHub Environment

Create a GitHub Environment named `production`. Add approval rules before enabling the workflow for a public production service.

Configure these environment variables:

| Variable | Required value |
| --- | --- |
| `CLOUDFLARE_ACCOUNT_ID` | Account that owns the Worker and R2 bucket |
| `CLOUDFLARE_BROKER_URL` | Origin of the Cloudflare API broker that issues the deploy's session |
| `KRYPTEX_ORIGIN` | Exact HTTPS browser origin, without a path or trailing slash |
| `TURNSTILE_EXPECTED_HOSTNAME` | Hostname from `KRYPTEX_ORIGIN` |
| `VITE_TURNSTILE_SITE_KEY` | Real Turnstile sitekey for that hostname |
| `CAPABILITY_ACTIVE_KEY_ID` | Active ID present in `CAPABILITY_HMAC_KEYRING` |
| `PERMIT_ISSUANCE_ACTIVE_KEY_ID` | Active ID present in `PERMIT_ISSUANCE_KEYRING` |

Configure these environment secrets:

| Secret | Purpose |
| --- | --- |
| `CAPABILITY_HMAC_KEYRING` | JSON object of capability HMAC keys |
| `PERMIT_ISSUANCE_KEYRING` | JSON object of permit-issuance keys |
| `RATE_LIMIT_KEY` | Keyed locator-hash secret |
| `TURNSTILE_SECRET_KEY` | Real Turnstile secret |

## Cloudflare access

The deploy job holds no Cloudflare credential. [`contember/wrangler-oidc-session`](https://github.com/contember/wrangler-oidc-session)
exchanges the job's GitHub OIDC token for a ten-minute session with the broker at `CLOUDFLARE_BROKER_URL`, which
decides what the session may do, and points Wrangler at it. Only the deploy job has `id-token: write`. The broker must
know the application `kryptex@production` and trust this repository in the `production` environment. A release tag
names a new ref each time, so the environment's deployment rule (only `v*` tags) is what limits which refs can deploy.
Wrangler stays on the release range the broker supports and is upgraded together with it.

The three cryptographic key purposes must use independent random 32-byte values encoded as canonical unpadded base64url. Keyring values are JSON objects. For example:

```json
{"v1":"REPLACE_WITH_A_43_CHARACTER_BASE64URL_VALUE"}
```

The validation gate rejects missing active keys, malformed keys, reused keys, HTTP origins, hostname mismatches, and Cloudflare's Turnstile dummy credentials. It does not print secret values.

During permit-issuance key rotation, add the new key and change `PERMIT_ISSUANCE_ACTIVE_KEY_ID` in the same deployment. Keep the previous key in the keyring for at least 30 minutes. Capability-key rotation must likewise retain every key ID needed by existing resources.

## Worker hostname

The workflow deploys the Worker and its assets. It does not create or change a Worker custom domain or DNS record. Before the first deploy, set `KRYPTEX_ORIGIN` to the account's Worker URL, or configure the intended Worker custom domain separately and then use that exact HTTPS origin. The Turnstile widget must allow the same hostname.

This boundary is deliberate. Pointing a production hostname at a Worker can replace existing traffic and needs an explicit DNS decision.

## Provisioning and drift behavior

The workflow owns these resources and values:

- Worker code, assets, bindings, variables, and required secrets declared by `packages/worker/wrangler.jsonc` plus the production command-line overrides.

It does not own the `kryptex-ciphertext` bucket, its lifecycle rule or its public access; [R2 candidate lifecycle backstop](./r2-lifecycle.md) says how to set and read them.

Wrangler runs without `--strict`. Strict mode cannot be used with the broker: Cloudflare records a deploy through it as made by the API, not by Wrangler, and strict mode then refuses every later deploy. Two things that strict mode would stop are therefore only warnings in the log: the deploy overwrites bindings, variables and settings that were changed outside this workflow, and a variable or binding replaces a secret of the same name. Change them in `packages/worker/wrangler.jsonc` or in the `production` environment, never in the Cloudflare dashboard. The warning about the script API appears after every deploy through the broker, so it does not reveal a foreign change.

Secrets from the secrets file are additive; removing an obsolete secret requires a separate deliberate operation.

## Smoke checks

The post-deploy smoke command performs only these requests:

- `GET /` and verification of browser security headers;
- origin-less `GET /api/v1/probe`, which must return `403` and `Cache-Control: no-store`; and
- `OPTIONS /api/v1/probe` with the exact origin, which must return the expected CORS headers.

These requests do not include a capability, locator, key, or body. They cannot consume a retrieval or write capability.

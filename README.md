# Kryptex

Kryptex is a capability-based, end-to-end encrypted service for sending or requesting short-lived secrets without an account. Encryption and decryption run in the browser. The service stores encrypted envelopes and protocol state, not readable secret content or decryption keys.

## Architecture

- A React client creates keys, encrypts content, derives capabilities, and removes secret URL fragments from the address bar before rendering a secret page.
- A Cloudflare Worker validates requests and serves the client. Plaintext, passphrases, second keys, link seeds, and content keys must never reach it.
- SQLite Durable Objects serialize retrieval, write-once, expiry, shorten, and revoke state.
- A private R2 bucket stores ciphertext. Durable Object alarms perform primary cleanup; a 31-day lifecycle rule is an orphan backstop. The rule is set by hand, not by the deploy: `npx wrangler r2 bucket lifecycle list kryptex-ciphertext` reads it, and [R2 candidate lifecycle backstop](docs/reference/r2-lifecycle.md) has the value and the public-access checks.
- Cloudflare Turnstile runs only in an isolated creation gate. It is an abuse control, not part of encryption or capability authorization.

Compromise of the served browser code can expose secrets used after that compromise. A recipient can also retain plaintext after retrieval; expiry cannot take it back. See the [threat model](docs/spec/threat-model.md) for the full boundary.

## User flows

- **Send:** create an encrypted secret, share the `/s#…` recipient link, optionally send a second key through an independently secured channel, and retain or discard the `/m#…` management link.
- **Request:** define fixed fields, share the write-only, write-once `/r#…` link, optionally send a second key separately, and retain the `/i#…` pickup link.
- **Consume:** retrieval and pickup require an explicit consuming action. Loading a page or making a `GET` request does not consume a release or write capability.

The detailed state and retry rules are in [product flows](docs/spec/product-flows.md). The wire format is specified in [protocol version 1](docs/spec/protocol-v1.md) and, for answers to requests, [protocol version 2](docs/spec/protocol-v2.md). Version 2 seals answers with X25519 and ML-KEM-768 combined. It builds on a draft specification (X-Wing) and on a library without an independent audit; the [threat model](docs/spec/threat-model.md) says what that means.

## CLI for AI agents

The `kryptex` CLI lets an AI coding agent request secrets from a person, or send secrets to one, without the values entering the agent's transcript. Answers are written to an ignored dotenv file or passed to a command. A send is link-only by default and can be opened 3 times (`--max-retrievals 1` to `10`); `--second-key` adds a second key that the person delivers through a separate channel, and the hand-off file keeps the management link in either case. The CLI obtains creation permits by browser pairing. See the [CLI specification](docs/spec/cli-v1.md).

## Development

Install Bun 1.3.14, then follow [development and local-operation setup](docs/reference/development.md). The short path is:

```sh
bun install --frozen-lockfile
bun run dev
```

Local development also needs the environment files described in that guide. Never deploy from a workstation. Every push and pull request runs the verification gates in [`.github/workflows/ci.yml`](.github/workflows/ci.yml); production ships from a version tag through [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml).

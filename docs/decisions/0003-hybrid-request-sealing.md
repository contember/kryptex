# ADR 0003: Hybrid post-quantum sealing of request answers

Status: accepted on 2027-01-01. Facts about specifications and libraries were checked on that day. The byte-level format is in [protocol version 2](../spec/protocol-v2.md).

## TLDR

- Only request answers (`KXR1`) use X25519. Sends use AES-256-GCM under a key from the link and need no change.
- Decision: protocol version 2 for requests, sealed with HPKE and **X-Wing** (X25519 + ML-KEM-768). To read an answer, an attacker must break both.
- Write links keep their 151 characters. They carry a fingerprint of the encrypted form, and the form carries the public key.
- No JavaScript ML-KEM implementation has an independent security audit. We accept that, see [Library](#library).
- A new client never falls back to version 1. Requests that already exist stay readable until they expire.

## What is exposed today

| Data | Protection | Breaks with X25519? |
| --- | --- | --- |
| Send content | AES-256-GCM, key derived from the link seed | No |
| Request form | AES-256-GCM, key derived from the write link seed | No |
| Request answer | HPKE with X25519 | **Yes, for an attacker who also has the write link** |

Reading the storage and breaking the curve is not enough. An answer stores the sender's ephemeral public key, but the owner's public key never reaches the service in clear: it is in the write link and inside the encrypted form. Without it the shared secret cannot be computed.

The real gap is an attacker with three things: the write link, a copy of the stored answer, and a future quantum computer. That matters, because the write link is treated as low-secrecy. It passes through chat, mail and agent transcripts, and the [threat model](../spec/threat-model.md) promises that its holder cannot read answers. The copy must be taken before pickup or expiry, at most 30 days.

The cheaper alternative is to document this limit and change nothing. Its cost is that the promise about write links stays conditional on X25519.

## Standard

HPKE base mode with KEM `0x647A` (X-Wing, also named MLKEM768-X25519), HKDF-SHA256 (`0x0001`) and AES-256-GCM (`0x0002`). Only the KEM differs from version 1.

| Document | Status | Role |
| --- | --- | --- |
| [FIPS 203](https://doi.org/10.6028/nist.fips.203) | Final, August 2024 | ML-KEM-768 |
| [draft-connolly-cfrg-xwing-kem-11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt) | Individual draft, 23 September 2026, not an RFC | X-Wing and its vectors |
| [draft-irtf-cfrg-concrete-hybrid-kems-04](https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt) | Research group draft, waiting for its shepherd | States that MLKEM768-X25519 is identical to X-Wing |
| [draft-ietf-hpke-pq-05](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt) | Working group draft, 6 July 2026 | X-Wing in HPKE, vectors |
| [draft-ietf-hpke-hpke-06](https://www.ietf.org/archive/id/draft-ietf-hpke-hpke-06.txt) | RFC Editor queue | Replaces RFC 9180, same behaviour for base mode |
| [IANA HPKE registry](https://www.iana.org/assignments/hpke/hpke.xhtml) | `0x647A` registered | Identifier |

X-Wing is secure if SHA-3 is secure and either X25519 or ML-KEM-768 is secure (section 6 of its draft).

**The drafts disagree in one place.** They define `DeriveKeyPair` differently, and a test confirmed that the libraries disagree too. Version 2 does not call it. It uses a 32-byte output of our existing HKDF schedule directly as the X-Wing private key, which both drafts define as a 32-byte seed. If a final RFC still changed the algorithm, version 2 would stay pinned to the revisions above and a change would be version 3.

## Library

The requirement was an audited implementation. None was found for JavaScript. Browsers cannot replace it yet: Safari has no ML-KEM, and neither Firefox nor Bun offers the X-Wing combination.

The hybrid limits the damage. A defect confined to ML-KEM leaves X25519 in place, so answers would be as safe as today. A defect in the code that combines the two would not be covered; the vectors target that code.

| Option | Bundle, gzip | For | Against |
| --- | --- | --- | --- |
| **A. `@hpke/hybridkem-x-wing` 0.7.1** with `mlkem` 2.7.2 | +8.0 kB | Same HPKE library as today, no adapter code | No audit or self-audit found |
| B. `@noble/post-quantum` 0.8.2 | +18.0 kB | Author's own audit of 0.6.1, an outside test-vector study of 0.7.0, daily fuzzing | Needs our own adapter; reworked for speed in December 2026, after that audit |
| C. `hpke` 1.1.10 with `@panva/hpke-noble` 1.1.9 | +23.8 kB | Follows the current HPKE drafts | Second HPKE library next to the current one |
| D. `mlkem-wasm` 0.0.7 | not measured | Built on `mlkem-native` | Labelled beta, no release since September 2025; we would write the combiner |

The sizes above are for the library alone. In the finished build the main script grew from 137.8 to 148.4 kB gzip (7.7 %).

**Decision: A**, shipped with exact versions, including the transitive ones. Option B serves as a second implementation in the vector checker and is not shipped. `@hpke/core` had a critical nonce-reuse advisory ([CVE-2025-64767](https://github.com/dajiaji/hpke-js/security/advisories/GHSA-73g8-5h73-26h4)), fixed in 1.7.5; the repository uses 1.9.0.

The Worker needs no ML-KEM. It only checks the size and header of an envelope.

Measured in a scratch project:

- A and B reproduce all 3 vectors of the X-Wing draft and the shared secret of both X-Wing vectors in the HPKE draft.
- A and Go 1.26 `crypto/hpke` open each other's messages in exactly the proposed suite. Go's ML-KEM was part of an [independent audit](https://research.cafesecurity.com/pqc/developers/libraries/) in 2025; `crypto/hpke` itself is newer and was not.
- Changing one bit in either half of the encapsulated key makes opening fail.
- Sealing or opening takes about 2 ms (one indicative run).

## Format

Version 2 covers requests only. Send bundles, envelopes and keys stay version 1.

| Item | Version 1 | Version 2 |
| --- | --- | --- |
| Key schedule labels | `kryptex/v1/request/…` | `kryptex/v2/request/…` for every request key and token |
| Write bundle | 32-byte public key | Version byte `2`, 32-byte SHA-256 of the form |
| Pickup bundle | Owner seed | Version byte `2`, same layout |
| Form envelope `KXE1` | Content mode `2` | New content mode `3`, 1216-byte key in the form |
| Answer envelope | `KXR1`, 32-byte `enc` | `KXR2`, 1120-byte `enc` |
| HPKE `info` | `kryptex/v1/request/response` … | `kryptex/v2/request/response` … |

The writer decrypts the form, hashes it and compares the hash with the link. Version 1 compares the two full keys at this point, and every writer already fetches the form first. The hash covers the whole form, not only the key in it, at no extra cost. With the key alone, as in version 1, someone who holds the write link and controls the service can change the title and labels the writer sees. Version 1 implementations reject every new value, so nothing existing is reinterpreted.

### Sizes

| Item | Version 1 | Version 2 |
| --- | --- | --- |
| Write link fragment | 151 characters | 151 characters (1730 with the full key) |
| Pickup link fragment | 86 characters | 86 characters |
| Public key inside the form | 43 characters | 1622 characters |
| Smallest answer envelope | 4198 bytes | 5286 bytes |
| Largest answer envelope | 1,048,678 bytes | 1,049,766 bytes |
| Largest answer, encoded for the API | 1,398,238 characters | 1,399,688 characters (limit for the whole body: 1,500,000 bytes) |

- **Links and CLI:** a 1730-character link would be fragile in chat and when an agent repeats it. The fingerprint avoids that.
- **QR:** the product has no QR codes. Links stay as short as today if they are added.
- **Answers:** the form is repeated inside the answer, so the largest possible answer shrinks by 1582 bytes.
- **Client limit:** the limit for binary responses is derived from the `KXR1` maximum and is 64 bytes too small for the largest `KXR2`. It must be raised.

## Versions side by side

| Client | Server | Result |
| --- | --- | --- |
| Old CLI | New | Creates and picks up version 1 requests as today |
| New CLI | New | Creates version 2; finishes its stored version 1 operations as version 1 |
| New CLI | Old | The server rejects the form before it spends the permit. The CLI reports a new error, `protocol_unsupported`, and keeps the operation for a retry |
| Web | New | Creates version 2; opens links of both versions |

- A stored CLI record without a version field is version 1. A request record on the server likewise.
- The server remembers the version of each request and accepts only the matching answer envelope.

### No downgrade

- The creating client chooses the version, and the link or the local CLI record carries it. No client takes it from a server response.
- A new client creates version 2 only. It has no fallback and no flag for version 1, because a malicious server could trigger a fallback by refusing version 2.
- A version 2 owner accepts only `KXR2`. Separate labels give the two versions unrelated keys, so material cannot move between them.
- **Limit:** a server that serves altered JavaScript can still do anything in the web client. That is an existing, documented limit. The CLI is not affected.

## Tests

- **Independent vectors:** the published X-Wing and HPKE vectors, plus complete version 2 fixtures written by a small Go program that uses only Go's standard library and the specification, not our code.
- **Both halves needed:** the published vectors fix how the shipped library combines the two secrets, and a library that drops either one fails them. The independent checker also shows that the X25519 secret alone, or the ML-KEM secret alone, does not open the fixture answer.
- **Compatibility:** stored version 1 records and requests in the automated tests, and a manual local run of the released `v1.5.1` CLI and service against the new ones, with storage carried over from the old service to the new one.
- **Downgrade:** a server that refuses version 2, swaps an answer for `KXR1`, or alters the form.
- The version 1 vectors stay unchanged and keep passing.

## Release and rollback

- **Merge and release belong together.** A CLI run from a repository checkout becomes the new CLI as soon as the checkout is updated. Against a server that is not released yet, it cannot create requests.
- **Release to all traffic at once.** While versions are mixed, a new Worker can spend a creation permit and then reach an old Durable Object that refuses the form. The CLI gets a new permit and continues; the web client reports that nothing was created, and the person verifies again. No data is lost.
- **Rollback strands version 2 requests.** The previous web client cannot open their links. They work again after rolling forward, if they have not expired.

## Decisions

1. **Library:** option A, without an independent audit. Waiting for an audited or native implementation would leave answers on X25519 alone.
2. **Version 1 requests from old CLIs:** the service keeps accepting them, with no end date for now. Those requests keep the protection they have today.

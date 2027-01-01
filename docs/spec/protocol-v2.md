# Kryptex protocol version 2

Status: implementation specification for protocol version 2. It covers write-once requests only.

Version 2 replaces the public-key encryption of a request answer. An answer is sealed with X25519 and ML-KEM-768 combined, and an attacker must break both to read it. Everything this document does not change is defined by [protocol version 1](./protocol-v1.md): primitives, encodings, factor modes, padding, canonical JSON, capability tags, state machines, and limits. Sends, management links, and permits exist only in version 1.

## Maturity

- **X-Wing is a draft.** Its specification is an individual Internet-Draft, not an RFC. ML-KEM itself is a final standard (FIPS 203).
- **The ML-KEM and X-Wing libraries have no independent security audit.** The clients use `@hpke/hybridkem-x-wing` 0.7.1 with `mlkem` 2.7.2.

Version 2 is pinned to the revisions below. If a later revision or an RFC changes the algorithm, the change needs protocol version 3.

| Document | Used for |
| --- | --- |
| [FIPS 203](https://doi.org/10.6028/nist.fips.203) | ML-KEM-768 |
| [draft-connolly-cfrg-xwing-kem-11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt) | X-Wing key generation, encapsulation, decapsulation |
| [draft-ietf-hpke-pq-05](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt) | X-Wing as an HPKE KEM |
| [RFC 9180](https://www.rfc-editor.org/info/rfc9180/) | HPKE base mode |

## Cipher suite

HPKE base mode with these algorithms:

| Role | Algorithm | HPKE ID |
| --- | --- | --- |
| KEM | X-Wing (MLKEM768-X25519) | `0x647A` |
| KDF | HKDF-SHA256 | `0x0001` |
| AEAD | AES-256-GCM | `0x0002` |

An X-Wing private key is a 32-byte seed, a public key is 1216 bytes, and an encapsulated key is 1120 bytes: 1088 bytes of ML-KEM-768 ciphertext followed by a 32-byte X25519 public key.

Implementations must not call the HPKE `DeriveKeyPair` function. The two drafts define it differently. Version 2 uses the output of its own key schedule directly as the private key.

## Key schedule

`R`, `W`, `O`, and `F` are the request locator, write seed, owner seed, and factor input of version 1. `Extract` and `Expand` are the version 1 helpers.

```text
writePrk = Extract("kryptex/v2/request/write-master/<factor-mode>", W || F)
schemaKey = Expand(writePrk, "kryptex/v2/request/schema-key", 32)
writeToken = Expand(writePrk, "kryptex/v2/request/write-token", 32)

ownerPrk = Extract("kryptex/v2/request/owner-token", O)
ownerToken = Expand(ownerPrk, "kryptex/v2/request/owner-token", 32)
recipientPrivateKey = Expand(ownerPrk, "kryptex/v2/request/xwing-private-key", 32)
recipientPublicKey = X-Wing.GenerateKeyPairDerand(recipientPrivateKey).pk
```

Every label differs from version 1, so equal seeds give unrelated keys in the two versions. The second-key expansion `kryptex/v1/factor/random` and the server tags stay version 1: they depend on neither the request version nor the public-key algorithm.

## Link bundles

Bundles keep the `KXB1` container, their kinds, and their body lengths. The version byte is `2`.

| Kind | Meaning | Exact body | Length |
| --- | --- | --- | --- |
| 3 | request write | `R[16] \|\| W[32] \|\| factorMode[1] \|\| salt[16] \|\| schemaDigest[32] \|\| serverExpiresAt[8]` | 105 |
| 4 | request pickup | `R[16] \|\| O[32] \|\| serverExpiresAt[8]` | 56 |

`schemaDigest` is the SHA-256 of the exact form payload, the same value as in the form envelope and in the answer. The form contains the recipient public key, so the link vouches for the key and for the text the writer sees. Version 1 links vouch for the key only. Kinds 1 and 2 with version byte `2` are invalid.

## Form envelope

The form uses the `KXE1` container with `contentMode=3`. The invariants are those of a version 1 request schema: `maxRetrievals=0` and `schemaDigest=SHA-256(payload)`.

The payload has the version 1 shape and rules with two differences: `kind` is `request-schema-v2`, and `recipientPublicKey` is canonical base64url decoding to 1216 bytes.

```json
{"fields":[{"help":"...","id":"a1b2c3d4","label":"...","required":true,"type":"secret"}],"kind":"request-schema-v2","recipientPublicKey":"<unpadded-base64url-1216-bytes>","title":"..."}
```

After decryption the writer computes the SHA-256 of the form and compares it with `schemaDigest` in the write link. A mismatch is fatal. The writer repeats the comparison when it seals the answer.

## Answer envelope `KXR2`

```text
magic             4 bytes     ASCII "KXR2"
suite             1 byte      1 = X-Wing/HKDF-SHA256/AES-256-GCM
flags             1 byte      zero
reserved          2 bytes     zero
clientNotAfter    8 bytes     Unix seconds
schemaDigest      32 bytes
encLength         2 bytes     1120
ciphertextLength  4 bytes
enc               1120 bytes
ciphertext        ciphertextLength bytes
```

```text
info = UTF8("kryptex/v2/request/response") || R[16] || schemaDigest[32]
aad  = exact KXR2 bytes from magic through enc
```

The payload is the version 1 request response whose `schema` is the exact version 2 form. Padding, single use of each HPKE context, and the receipt digest follow version 1. The five valid envelope lengths are 5286, 17574, 66726, 263334, and 1049766 bytes.

The form is repeated inside the answer and its key is longer, so the largest combined answer is 1582 bytes smaller than in version 1.

## Version selection

- The client that creates a request chooses the version and writes it into both links. The CLI also writes it into its local record. A create attempt or a created request recorded without a version is version 1.
- New clients create version 2 only.
- Clients take the version from the link or the local record, never from the service.
- A version 2 writer accepts only `contentMode=3`. A version 2 owner accepts only `KXR2`. The same holds for version 1 with `contentMode=2` and `KXR1`.
- A client never retries a refused version 2 request as version 1.

The service reads the version from the content mode of the form, stores it with the request, and accepts only the matching answer envelope. A stored request without a version is version 1. The service still accepts new version 1 requests from older clients. They keep the protection of version 1. No end date is set.

## Required vectors

`vectors/v2/` contains:

- `upstream.json`: the three vectors of the X-Wing draft and one X-Wing vector of the HPKE draft.
- `request.json`: key schedules, bundles, forms, one answer, and malformed containers. They were written by a Go program that uses only the Go standard library and this document.

See [the vector tooling](../../tools/vectors/README.md) for the sources and the checks.

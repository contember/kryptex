# Kryptex CLI version 1

Status: draft specification for the first CLI release.

The CLI lets an AI coding agent obtain secrets from a person, or send secrets to a person, through a deployed Kryptex service without the secret values entering the agent's context. The agent runs shell commands. Anything a command prints becomes part of the agent's transcript, which may reach the model provider and its logs.

The CLI is a native Kryptex client. It uses the same key schedules, bundles, envelopes, payloads, and test vectors as the web client: [protocol version 1](./protocol-v1.md) for sends and [version 2](./protocol-v2.md) for new requests. It talks to the service through the native-client mode of the HTTP API and obtains creation permits through a device grant, created once per machine and origin by a device pairing in the browser; both are defined in the [HTTP API](api-v1.md).

## Security boundary

The CLI protects against **accidental** disclosure of secret values into the agent transcript. It does not protect against a hostile agent. An agent running as the same operating-system user can read the CLI state directory, the output file, and the process environment of commands it starts. Real isolation from the agent requires the person to run the CLI under an account, machine, or sandbox the agent cannot reach.

Within that boundary the CLI guarantees:

- Request answers, the pickup bundle, a request's owner and decryption material, a send's second key, and its management link never appear on standard output or standard error. The recipient link of a link-only send does appear, and opens the secret by itself; see below.
- Every output is a fixed-shape JSON document built from an allowlist of fields. Errors are fixed codes with fixed messages. Exceptions, HTTP bodies, parsed state, payloads, and file contents are never printed.
- The service receives only what the protocol permits: derived capabilities, encrypted envelopes, and policy metadata. Local target names, file paths, and commands never leave the machine.

What the agent does see, by design:

- A **write link** (`/r#…`). It lets its holder read the form and submit the one winning answer, but not read any answer. A party holding the transcript can submit unwanted data first. The CLI's request protection is link-only, as in the web default, because a second key would travel through the same transcript. A successful pickup does not authenticate the writer.
- A **recipient link** (`/s#…`) for a send. By default a send is link-only, like the web's link-only protection, with 3 allowed opens: a party holding the transcript can open the secret while opens remain, and the recipient may still open it afterwards without noticing. The management link in the hand-off file shows every release. With `--second-key` the send uses a generated second key, written only to a hand-off file for the person, and the transcript alone cannot open the secret.
- A **pairing link and code**. They let their holder approve this one pairing, which grants this CLI either a single creation permit or a device grant, and nothing else. A holder who approves first also receives the grant's management link; `kryptex device forget` revokes such a grant.

## Installation and service origin

The CLI runs on Bun. Every command that creates an operation takes `--origin <url>`, or reads `KRYPTEX_ORIGIN` when the flag is absent. The origin must be an exact `https:` origin, or `http://localhost[:port]` for local development. The operation records it, and every later network call for that operation uses only the recorded origin.

## Commands

All commands except `skill` print exactly one JSON object followed by a newline on standard output and print nothing on standard error, except for redacted child output under `--exec`.

### `kryptex request create`

```text
kryptex request create --origin <url> --spec <form.json> [--ttl <seconds>] [--device-days <1|7|30|90>]
  (--env-file <path> --env-dialect <expand|literal> | --exec -- <command> [args…])
```

Validates the form and the output target and writes the operation state. With a valid device grant for the origin, it mints a permit, creates the request, and returns the write-link action. Without one, it starts a device pairing and returns immediately with the pairing action. It never blocks on a person.

The form spec is a JSON file:

```json
{"title":"Deploy credentials","fields":[{"target":"OPENAI_API_KEY","label":"OpenAI API key","help":"","type":"secret","required":true}]}
```

| Key | Rules |
| --- | --- |
| `title` | 1 through 120 UTF-8 bytes. |
| `fields` | 1 through 32 objects. |
| `target` | Required for every non-instruction field. Matches `[A-Za-z_][A-Za-z0-9_]*`, at most 128 bytes, unique in the spec. Absent for `instruction`. Stays local. |
| `label`, `help`, `type`, `required` | The protocol schema-field rules. `type` is `secret`, `text`, `long-secret`, `long-text`, or `instruction`. |

Additional keys are rejected. The CLI generates protocol field IDs `field001`, `field002`, … in spec order and stores the ID-to-target mapping locally; target names never become protocol IDs.

`--ttl` is one of the protocol TTL values and defaults to `604800`. `--device-days` is the longest device grant a pairing started by this operation may ask for and defaults to `30`; the person may choose a shorter one, or a single permit.

### `kryptex send create`

```text
kryptex send create --origin <url> --from-env-file <path> --env-dialect <expand|literal> --key <NAME> [--key <NAME> …]
  --handoff-file <path> [--second-key] [--ttl <seconds>] [--max-retrievals <1-10>] [--device-days <1|7|30|90>]
```

Reads each named key from the source dotenv file and builds one send-fields payload with `label` equal to the key name and `type` equal to `secret`. A key matches `[A-Za-z_][A-Za-z0-9_]*` and is at most 120 bytes, the protocol label limit. A missing key, a duplicate `--key`, or an empty value fails before any network call. In the `expand` dialect, variables resolve only from the same file, never from the process environment. Without `--second-key` the send uses factor mode 0 (link-only); with it, factor mode 2 under a fresh second key. `--ttl` defaults to `604800` and `--max-retrievals` to `3`.

The command writes the operation state and then proceeds as `request create` does: with a device grant it creates the send, otherwise it returns the pairing action. The values are read and encrypted when the operation creates the send, not at this point, so the source file must still hold them then.

### `kryptex wait <handle> [--timeout <seconds>]`

Advances an operation until a person must act, the operation finishes, or the timeout elapses. The timeout defaults to `90` seconds so that a foreground call ends before common agent tool timeouts. It accepts 1 through 3600. `wait` takes no output flags: where results go is fixed when the operation is created.

### `kryptex list`

Prints metadata for every recorded operation: handle, kind, state, origin, expiry, and output target path or command name. It never prints capabilities or values. It is how an agent recovers a handle after a lost command output. A record that fails strict parsing is listed with state `invalid`.

### `kryptex discard <handle>`

Revokes the server resource when the operation still holds a management or owner capability and the resource is not terminal, then deletes the local state. A failed revoke is reported, and the local state is kept unless `--force` is given. `--force` also removes a record that fails strict parsing. A send gives up its management capability when it reaches `created`; from then on only the person holding the hand-off file can revoke it.

### `kryptex device status [--origin <url>]`

Reports the device grant for the origin: `active`, `revoked`, or `none`, with its expiry, remaining quota, and hourly mint counts from the service. It never prints the device token or the management link. A device file that fails strict parsing reports `invalid`.

### `kryptex device forget [--origin <url>] [--force]`

Revokes the device grant with the device token, then deletes the device file. A failed revoke is reported, and the file is kept unless `--force` is given. `--force` also removes a device file that fails strict parsing. The next operation for that origin pairs again.

### `kryptex skill`

Prints the agent instructions in [CLI agent instructions](#agent-instructions).

## Output and exit codes

| Exit | Meaning |
| --- | --- |
| 0 | The operation finished: a request answer was delivered, or a send was created and its hand-off file was written. |
| 3 | A person must act. The output names the action and carries the link to hand over. |
| 4 | Still waiting. The timeout elapsed without a state change that needs the agent. Run `wait` again. |
| 1 | The operation failed. The output carries a fixed error code. Some failures are retryable with `wait`; the code says which. |
| 2 | Invalid command line or input. Nothing was recorded. |

Output shapes:

```json
{"action":"pair","handle":"k7f3q2m9xd","kind":"request","pairingExpiresAt":1787227800,"pairUrl":"https://host/pair/device","state":"pairing","userCode":"ABCD-EFGH"}
{"action":"hand_over_write_link","expiresAt":1787832000,"handle":"k7f3q2m9xd","kind":"request","state":"waiting","writeUrl":"https://host/r#…"}
{"expiresAt":1787832000,"handle":"k7f3q2m9xd","kind":"request","state":"waiting","writeUrl":"https://host/r#…"}
{"handle":"k7f3q2m9xd","kind":"request","state":"creating"}
{"delivered":{"keys":["OPENAI_API_KEY"],"path":".env"},"handle":"k7f3q2m9xd","kind":"request","receipt":"0A1B2C3D …","state":"delivered"}
{"delivered":{"command":"wrangler","exitCode":0,"keys":["OPENAI_API_KEY"]},"handle":"k7f3q2m9xd","kind":"request","receipt":"…","state":"delivered"}
{"action":"hand_over_recipient_link","expiresAt":1787832000,"handle":"p2c8…","handoffFile":"secrets/handoff.txt","kind":"send","recipientUrl":"https://host/s#…","state":"created"}
{"error":"pickup_lost","handle":"k7f3q2m9xd","message":"The answer was released by the service but not received. It cannot be recovered.","retryable":false}
{"operations":[{"expiresAt":1787832000,"handle":"k7f3q2m9xd","kind":"request","origin":"https://host","state":"waiting","target":".env"}]}
{"discarded":true,"handle":"k7f3q2m9xd","revoked":true}
{"device":{"expiresAt":1789819200,"hourlyMints":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,3],"quotaRemaining":46,"state":"active"},"origin":"https://host"}
{"device":{"state":"none"},"origin":"https://host"}
{"forgotten":true,"origin":"https://host","revoked":true}
{"error":"usage","message":"--spec is required."}
```

A pending pairing reports the same `pair` output with exit 4. The pairing link carries no code: the person types `userCode` on the page. A waiting request repeats `writeUrl` with exit 4, so an agent that lost the first output can still hand the link over. `expiresAt` in `list` is `null` until the resource exists.

`receipt` is the 64-digit display form of the answer envelope's receipt digest (`KXR1` or `KXR2`). Error codes are listed in [Errors](#errors).

## Operation state

### State store

The state directory is `$KRYPTEX_STATE_DIR`, else `$XDG_STATE_HOME/kryptex`, else `~/.local/state/kryptex`. The CLI creates it with mode `0700` and refuses to use it unless it is a directory owned by the current user with no group or other permission bits. Each operation is one file `<handle>.json` with mode `0600`, replaced atomically through an exclusive temporary file, `fsync`, and `rename`. A handle is 10 random lowercase Crockford Base32 characters and must match `[0-9a-hjkmnp-tv-z]{10}` before it is used in a path. A record that fails strict parsing is never acted on.

### Device file

The device grant for an origin is `devices/<hex SHA-256 of the canonical origin>.json` in the state directory. The `devices` directory has mode `0700` and the file mode `0600`, under the same ownership checks, atomic replacement, and strict parsing as operation records:

```json
{"deviceExpiresAt":1789819200,"deviceLocator":"<base64url-16>","deviceToken":"<base64url-32>","origin":"https://host","version":1}
```

`origin` must equal the origin the file name was derived from. A file past `deviceExpiresAt` by the local clock is treated as absent. A file that fails strict parsing is never used: operations for that origin fail with `state_invalid` until `kryptex device forget --force` removes it. The device token is the only long-lived credential the CLI stores. It authorizes minting permits, never reading a transfer.

### Locks

Every command that changes an operation holds an exclusive lock on that handle for its whole run. Every write to an output file additionally holds a lock keyed by the SHA-256 of the canonical destination path. Writing or deleting a device file holds a lock keyed by its name. Locks are files created with `O_EXCL` that contain the holder's process ID; a lock whose process no longer exists is stale and may be taken over. A command that cannot take a lock fails with `busy` and changes nothing.

### Request lifecycle

```text
pairing → minting → creating → waiting → picking → received → delivered
```

| State | Stored sensitive material | `wait` behaviour |
| --- | --- | --- |
| `pairing` | Device pairing: device locator, device token, user code, requested lifetime. Legacy one-permit pairing: poll token, user code. | Polls redeem. A single-permit approval stores the permit and moves to `creating`. A device approval writes the device file and moves to `minting`. Local expiry alone does not end a pairing, because the service keeps an approved pairing redeemable for longer: `wait` redeems at least once and starts a fresh device pairing, returning the new pairing action, only when the service answers with the generic unavailable response. A device approval that finds a usable device file for another grant keeps that file, revokes the new grant with its device token, and mints with the existing grant. Records written by an earlier CLI finish through the legacy pairing. A service that answers the device pairing start with `invalid_request` predates device grants; the CLI then starts a legacy one-permit pairing. |
| `minting` | Request ID, time it was recorded. | Written before the mint POST. A permit moves to `creating`. A lost response retries with the same request ID within 90 seconds of recording it, inside the service's 120-second replay window; after that, a fresh request ID replaces it, because the service rejects an older ID with `creation_permit_required`. `creation_permit_required` mints again with a fresh request ID. `quota_exhausted` keeps the state. The generic unavailable response deletes the device file and starts a device pairing. |
| `creating` | Permit, protocol version, `R`, `W`, `O`, schema bytes, envelope, attempt ID, `settleNotAfter`, `clientNotAfter`. | Written before the create POST. On success, moves to `waiting`. After an ambiguous or interrupted create, reconciles through owner status exactly as product flows require; definitive absence discards the seeds and creates again with the same permit. A timeout during reconciliation keeps the attempt and exits 4 with state `creating`. A `creation_permit_required` response, from permit status or creation, moves to `minting` with a fresh request ID when a device file exists, and otherwise starts a device pairing. An `invalid_request` response discards the seeds, keeps the permit, and reports `protocol_unsupported`. |
| `waiting` | Protocol version, `R`, `W`, `O`, schema digest, `clientNotAfter`, `serverExpiresAt`, field mapping. | The first transition into `waiting` returns `hand_over_write_link` with exit 3. Later calls poll owner status with backoff from 2 to 15 seconds. `submitted` moves to `picking`. Terminal states end the operation. |
| `picking` | As `waiting`. | Written before the pickup POST. First preflights the output target. A lost pickup response queries owner status: `submitted` permits one more pickup, `picked_up` ends with `pickup_lost`. |
| `received` | Protocol version, `O`, `R`, exact answer-envelope bytes, schema digest, `clientNotAfter`, mapping. | Written after the full response is received and before decryption. Decrypts, verifies, and writes the output. An output failure keeps this state so that `wait` can retry after the cause is fixed. |
| `delivered` | None. | Completion record: handle, kind, target metadata, keys, and receipt. Repeated `wait` reprints the result. |

Before a completion record replaces a sensitive record, the output has been written and synced. An unavoidable window remains between the service committing `picked_up` and the CLI durably storing the answer bytes; a crash inside it loses the answer, and the CLI reports `pickup_lost`.

The CLI verifies a received answer against the locally stored request, not only against server behaviour. It requires the envelope to have the stored protocol version, its `clientNotAfter` and schema digest to equal the stored values, opens the envelope with the stored owner seed and locator, requires the embedded schema digest and public key to match, and maps answers by the stored protocol field IDs. Labels returned in the payload are never used for mapping.

A CLI that predates version 2 records no protocol version. Once such a record holds a create attempt or a created request, that request is version 1, and the CLI finishes it as version 1. A record that has not reached an attempt yet creates a version 2 request.

### Send lifecycle

```text
pairing → minting → creating → handoff → created
```

| State | Stored sensitive material | `wait` behaviour |
| --- | --- | --- |
| `pairing` | As for requests. | As for requests. |
| `minting` | Request ID. | As for requests. |
| `creating` | Permit, `S`, `M`, second key (with `--second-key`), envelope, attempt ID, `settleNotAfter`, `clientNotAfter`. | Written before the create POST. The source values are read and encrypted when entering this state and then exist only inside the envelope. Reconciliation uses send status with the management capability, as for requests. |
| `handoff` | `S`, `M`, second key (with `--second-key`), `serverExpiresAt`. | Writes the hand-off file, then moves to `created`. A write failure keeps this state for a retry. |
| `created` | Recipient link only. | Returns `hand_over_recipient_link` with exit 3 the first time and exit 0 after that. |

The hand-off file is created exclusively and must not already exist. It contains the management link and the instruction to keep it to check releases, shorten the expiry, or revoke. With `--second-key` it also contains the second key and the instruction to send it through a channel other than the recipient link; without it, a note that the recipient link alone opens the secret. The recipient link is reported only after the hand-off file is synced, so that the agent never hands over a link whose management link, or key, does not exist anywhere.

A send record written before link-only sends existed has no protection field and is finished with its second key.

## Output targets

### Path rules

`--env-file`, `--from-env-file`, and `--handoff-file` paths obey these rules, checked when the operation is created and again immediately before every read or write:

1. The current directory at creation must be inside a Git work tree. The CLI records the real path of its top level as the project root.
2. The path is resolved against the creation directory and must be inside the project root.
3. No component between the project root and the file may be a symbolic link. The file itself must be absent or a regular file.
4. Output paths (`--env-file`, `--handoff-file`) must be ignored by Git (`git check-ignore`) and not tracked (`git ls-files --error-unmatch` fails).

Output files are opened with `O_NOFOLLOW` and written through an exclusive temporary file in the same directory with mode `0600`, then synced and renamed. A temporary file can exist for the duration of one write and is removed on failure.

### Dotenv upsert

`--env-dialect` is required with `--env-file` and `--from-env-file`, because dotenv parsers disagree on `$` and backslashes:

| Dialect | Parsers | `$` |
| --- | --- | --- |
| `expand` | Bun, `dotenv` with `dotenv-expand` (Vite, Next.js) | Expanded unless written as `\$`. |
| `literal` | Node `--env-file`, `dotenv` | Never expanded; `\$` stays two characters. |

Encoding of one value, in order:

1. Reject a value containing NUL or CR.
2. In `expand`, reject a value containing `\$`, which has no unambiguous encoding, and a value ending in a backslash, which Bun reads as escaping the closing quote. Replace each `$` with `\$`, except a final `$`: Bun keeps `\$` literally before the closing quote, and a final `$` is never expanded.
3. If the value contains no `'`, write `'value'`.
4. Else, if it contains no backtick, write `` `value` ``.
5. Else, if it contains no `"` and no backslash and no line break, write `"value"`.
6. Else reject the value.

Line breaks are written raw inside the chosen quotes. Every accepted encoding has a round-trip test against the real parsers of its dialect.

Upsert rules for an existing file:

- An assignment line is `KEY=…` or `export KEY=…` with optional surrounding whitespace.
- A target that appears exactly once on a single-line assignment is replaced in place. A target that does not appear is appended at the end, after a newline if the file does not end with one.
- A target that appears more than once, or whose existing value spans several lines, fails with `env_file_conflict` before pickup. The CLI never prints the conflicting line.

An optional field left empty is not written, so an existing assignment stays. A value rejected by the encoder fails with `env_value_unrepresentable` and keeps the `received` state. The person can edit the file or the agent can discard the operation; the CLI does not change the target of a recorded operation.

### `--exec`

The command and its arguments are fixed at creation and recorded. `--exec` writes no file, so the path rules do not apply: it works outside a Git work tree and records no project root. After a verified pickup, the CLI runs the command once in the creation directory with the inherited environment plus one variable per answered target. Optional unanswered fields are set to the empty string. Standard input is closed.

The child's standard output and standard error are both forwarded to the CLI's standard error after redaction: every exact byte occurrence of each non-empty answer value is replaced with `[redacted:<TARGET>]`. Redaction is streamed with a carry buffer one byte shorter than the longest value, so occurrences split across reads are caught. It does not catch transformed values, such as encodings, substrings, or values split by the child itself; a command that prints transformed secrets will leak them.

A zero exit code completes the operation. A non-zero exit code or a failure to start reports `exec_failed` and keeps the `received` state. `wait` runs the command again, so commands should be idempotent.

## Network rules

- Requests go only to the recorded origin and only to the API routes of the operation.
- Redirects are rejected. TLS certificate verification is never disabled.
- Requests carry no `Origin`, no `Cookie`, and no Fetch Metadata headers. A creation permit is presented only in the `Kryptex-Create-Permit` header, and only on permit status and resource creation.
- Each request has a 30-second timeout. Response bodies are bounded: 64 KiB for JSON and the maximum envelope length plus 1 KiB for binary responses.
- The device token is sent only to the device pairing start and redeem, permit, status, and revoke routes of the recorded origin.
- The CLI never sends the owner seed, HPKE private key, second key, plaintext, field targets, or local paths.

## Errors

| Code | Retryable with `wait` | Meaning |
| --- | --- | --- |
| `busy` | yes | Another command holds the operation or destination lock. |
| `network` | yes | The service could not be reached, or the outcome of a non-consuming call is unknown. |
| `rate_limited` | yes | The service asked the client to slow down. |
| `quota_exhausted` | yes | The device grant reached its 50 permits in the last 24 hours. A later `wait` mints again. |
| `unavailable` | no | The resource is missing, expired, revoked, or no longer accepts the operation. |
| `expired` | no | The resource reached its expiry before the operation finished. |
| `revoked` | no | The resource was revoked. |
| `pickup_lost` | no | The answer was released but not received. |
| `answer_invalid` | no | The received answer failed authentication or did not match the stored request. |
| `target_invalid` | yes | An output or input path no longer satisfies the path rules. |
| `env_file_conflict` | yes | The existing dotenv file cannot be updated safely. |
| `env_value_unrepresentable` | yes | A value has no encoding in the chosen dialect. |
| `source_invalid` | yes | A send source key is missing, empty, or the file cannot be parsed. |
| `exec_failed` | yes | The command failed to start or exited with a non-zero code. |
| `handoff_failed` | yes | The hand-off file could not be written. |
| `state_invalid` | no | The state record is missing or failed strict parsing. |
| `protocol_unsupported` | yes | The service answered `invalid_request` to a new request. Most likely it predates protocol version 2. A create that arrives with less than 15 seconds of its settlement window left gets the same answer, and the next `wait` then succeeds. The permit is unspent and the operation stays in `creating` without an attempt. The CLI never falls back to version 1. |
| `internal` | no | An unexpected failure. No detail is printed. |

## Agent instructions

`kryptex skill` prints these instructions verbatim. The repository also ships them as the agent skill `skills/kryptex/SKILL.md`, with the same text after its front matter:

```markdown
# Kryptex: getting secrets without seeing them

Use `kryptex` when you need a secret value from a person (an API key, a password, a token) or need to send one to a person. Secret values must never pass through your context. Never ask a person to paste a secret into the conversation.

Rules:
- Never print, cat, grep, echo, or otherwise read an output file, a hand-off file, or `~/.local/state/kryptex`. Refer to secrets only by path or variable name.
- Never put a secret value in a command line, a file you write yourself, or a message.
- Pass `--origin https://kryptex.contember.com` unless `KRYPTEX_ORIGIN` is set or the person names another Kryptex service.
- `kryptex wait <handle>` returns within 90 seconds. Exit 4 means nothing changed yet: run it again, now or in a later session.

Ask a person for secrets:
1. Decide where the values must end up. The target is fixed at creation and cannot change later.
   - A dotenv file: `--env-file .env --env-dialect <expand|literal>`. The file must be ignored and untracked by Git. Use `expand` for Bun, Vite, Next.js; `literal` for Node `--env-file` or plain `dotenv`.
   - A command: `--exec -- <command> …`. The values arrive as environment variables named by `target`, standard input is closed, and output is redacted. For example `--exec -- sh -c 'printf %s "$API_KEY" | wrangler secret put API_KEY'`. A failed command runs again on the next `wait`, so make it idempotent.
2. Write a form spec with one field per secret, for example `{"title":"Deploy credentials","fields":[{"target":"API_KEY","label":"API key","help":"From the provider dashboard","type":"secret","required":true}]}`. `type` is `secret`, `text`, `long-secret`, `long-text`, or `instruction`; an instruction has no `target` and is not required. Every listed key is required and no other key is allowed.
3. `kryptex request create --spec form.json` plus the target options from step 1.
4. Exit 3 with `action: pair`: ask the person to open `pairUrl`, type `userCode`, and choose "This machine" if you should create transfers without asking again. This happens once per machine until the permission expires. Then run `kryptex wait <handle>`.
5. Exit 3 with `action: hand_over_write_link`: give `writeUrl` to the person who should fill in the form. Anyone holding the link can submit the one accepted answer before `expiresAt`, so it must reach only that person.
6. Run `kryptex wait <handle>` until exit 0. If the form will be filled later, tell the person and stop; keep the handle, or find it again with `kryptex list`.
7. Exit 0: the values are in the target. Tell the person which keys arrived. Do not read them.

Send secrets to a person:
1. `kryptex send create --from-env-file .env --env-dialect <…> --key NAME --handoff-file <ignored path>`. By default the recipient link alone opens the secret, up to 3 times (`--max-retrievals 1` to `10`). Add `--second-key` when the person wants a second key that travels separately from the link.
2. Handle pairing as above.
3. Exit 3 with `action: hand_over_recipient_link`: give `recipientUrl` to the recipient. Without `--second-key` anyone holding the link can open the secret, so it must reach only that person. Tell the person that the management link is in `handoffFile`. With `--second-key`, tell them the second key is in that file too and must reach the recipient through a different channel. Do not read the file.

On exit 1, report the error code and message; `retryable: true` means fix the cause and run `wait` again. `quota_exhausted` means this machine started 50 transfers in 24 hours; run `wait` later. Exit 2 means the command line was invalid and nothing was recorded. `kryptex list` shows operations; `kryptex discard <handle>` revokes and removes one. `kryptex device status` shows this machine's permission; `kryptex device forget` revokes it.
```

# R2 candidate lifecycle backstop

The `kryptex-ciphertext` bucket is private. Its `v1/candidates/` prefix must have this lifecycle rule:

| Rule | Prefix | Expiration |
| --- | --- | --- |
| `kryptex-v1-candidate-backstop` | `v1/candidates/` | 31 days |

Committed ciphertext keeps the key it was uploaded under, so this prefix holds live objects as well as orphans. The expiration must therefore stay above the maximum supported lifetime of 30 days; 31 days is that maximum plus a one-day operational margin. Raising the maximum lifetime requires raising this rule in the same change.

The 31-day rule is only an orphan backstop. Durable Object alarms remain the primary cleanup path. They delete active or terminal ciphertext earlier when the protocol state releases, expires, revokes, or otherwise terminates a resource, and retry failed deletion work.

Cloudflare can expose an R2 bucket independently through an `r2.dev` URL or a custom domain, as described in [Public buckets](https://developers.cloudflare.com/r2/buckets/public-buckets/). Kryptex permits neither path. Ciphertext is available only through the Worker binding.

Cloudflare manages lifecycle rules as bucket-level configuration. The Worker `wrangler.jsonc` declares the bucket through an [R2 binding](https://developers.cloudflare.com/workers/wrangler/configuration/#r2-buckets), but the binding has no lifecycle-rule field. Cloudflare documents lifecycle configuration through the dashboard, Wrangler lifecycle commands, or the R2 API in [Object lifecycles](https://developers.cloudflare.com/r2/buckets/object-lifecycles/). The command syntax is documented in [Wrangler R2 commands](https://developers.cloudflare.com/workers/wrangler/commands/r2/).

## The rule is set by hand

The deploy workflow does not read or change the bucket's settings, and it holds no R2 credential. An operator with
R2 access to the account sets the rule once, and changes it in the same change that raises the maximum lifetime. The
table above is the value to apply; a contracts test fails if it drops to the maximum lifetime or below, or if a command
below names another value.

Create the bucket before the first deploy, then set the rule:

```sh
npx wrangler r2 bucket create kryptex-ciphertext
npx wrangler r2 bucket lifecycle add kryptex-ciphertext kryptex-v1-candidate-backstop v1/candidates/ --expire-days 31
```

To change the expiration, remove the rule before adding it again: `add` appends to the rule list without checking
for an existing rule of the same name.

```sh
npx wrangler r2 bucket lifecycle remove kryptex-ciphertext --name kryptex-v1-candidate-backstop
npx wrangler r2 bucket lifecycle add kryptex-ciphertext kryptex-v1-candidate-backstop v1/candidates/ --expire-days 31
```

Read the rule and the bucket's public access:

```sh
npx wrangler r2 bucket lifecycle list kryptex-ciphertext   # exactly one enabled kryptex-v1-candidate-backstop rule: v1/candidates/, 31 days
npx wrangler r2 bucket dev-url get kryptex-ciphertext      # the r2.dev URL is disabled
npx wrangler r2 bucket domain list kryptex-ciphertext      # no custom domain
```

No other enabled delete rule may have a prefix that contains, or is contained by, `v1/candidates/`, whatever its
condition, because committed ciphertext lives under that prefix. These reads are not part of the deploy, so a change made outside this repository
shows only when someone reads them: read them after any change to the bucket's settings, and on a regular schedule.

Cloudflare notes that lifecycle deletion usually occurs within 24 hours after an object reaches its expiration threshold. The rule therefore must not be used for authorization, protocol expiry, or timely ciphertext deletion.

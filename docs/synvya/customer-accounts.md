# Customer Accounts

Passwordless customer accounts in Keycast: sign-in by email link, a commerce permission that lets an orders app place orders for a customer with one merchant and nothing else, and the fixes Keycast needed before holding customer keys.

**Reality:** **Built** in PR [#100](https://github.com/Synvya/keycast/pull/100) (not merged), including §10's merchant binding ([#102](https://github.com/Synvya/keycast/issues/102)). This document describes what was built; where the build differed from the first version of this spec, the built version is what is written here.

**Issues:** milestone [Orders: customer accounts](https://github.com/Synvya/keycast/milestone/3) — #88 to #98, #101, #102. Each section names its issue.

**System context:**
- [Cross-repo: Customer Accounts](https://github.com/Synvya/docs/blob/main/02-auth-and-identity/architecture/customer-accounts.md) — who does what across the orders app, Keycast and Synvya Server. **The orders app team works from that document.**
- [Orders PRD](https://github.com/Synvya/docs/blob/main/06-domains-and-services/specs/prd-orders.md) §8 and §13 (`[OR-8]`, `[OR-19]` – `[OR-22]`).
- [What shipped](https://github.com/Synvya/docs/blob/main/06-domains-and-services/internal/stores-shipped-entries.md) (§3, the Keycast customer-accounts stages).

**Verified against:** `alejandro-dev` at `e145dac` (2026-11-03). The running-server checks (`tests/qa`, the scripted flows) were last run at `a4c5890`, before #102; the staging checks in §12 are #102's first run on a server.

---

## 0. Branch and PR

All of this work is on `alejandro-dev` and ships as one PR, #100, to `synvya-staging`. Keycast rollouts are slow, so the issues ship together. At least one commit per issue, with `Fixes #<n>`. Nothing goes upstream to `divinevideo/keycast`.

**Generic by design.** This serves any merchant that sells through Synvya's orders app. No merchant's name, domain or prices belong in code, config defaults or tests; examples use `orders.example.com`.

---

## 1. The two hostnames

Keycast decides which tenant a request belongs to from its hostname.

| Tenant | Production | Staging | Who uses it |
|---|---|---|---|
| Restaurant owners (existing) | `auth.synvya.com` | `auth.staging.synvya.com` | Synvya Restaurants, Synvya Server, admins |
| **Customers** (new) | `b2b-auth.synvya.com` | `b2b-auth.staging.synvya.com` | Every merchant's orders app, in the background. Customers never see it |

The same email can be an owner and a customer: two unrelated accounts, one per tenant. Each merchant's orders app lives at its own `orders.<merchant-domain>` and calls the customer hostname.

**Settings.** `CUSTOMER_TENANT_DOMAIN` names the customer hostname. It is set per environment in `scripts/load-secrets.sh`, next to `DOMAIN`, and is not a secret: the hostname is public. The script also writes `ALLOWED_TENANT_DOMAINS`. Keycast creates the customer tenant at startup. **While the setting is empty, customer accounts are off** and owners are unaffected. It is set on staging and empty on production. Turning it on is §14.

---

## 2. The cleanup job keeps passwordless accounts — #88

`spawn_cleanup_task` (`api/src/bcrypt_queue.rs`) deletes abandoned password sign-ups: rows whose bcrypt hash never arrived. It now also requires `email_verification_token IS NOT NULL`. `register` is the only production path that leaves `password_hash` NULL on a row with an email, and it always sets that token; customer accounts never have one. So customer accounts and their keys survive.

---

## 3. Email-link sign-in

### 3.1 Tokens — `magic_link_tokens`

```sql
CREATE TABLE magic_link_tokens (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT NOT NULL,
    email         VARCHAR(255) NOT NULL,      -- trim + lowercase
    token_hash    CHAR(64) NOT NULL UNIQUE,   -- sha256 of the token, hex
    purpose       VARCHAR(20) NOT NULL DEFAULT 'sign_in',   -- or 'delete_account' (§9)
    app_origin    TEXT NOT NULL,              -- the orders app the link lands on
    expires_at    TIMESTAMPTZ NOT NULL,       -- 15 minutes
    consumed_at   TIMESTAMPTZ,
    request_ip    INET,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

The token is `generate_secure_token` (64 alphanumeric characters). Only its hash is stored. `consume` is one `UPDATE … RETURNING`, so a link works once even under concurrent clicks. Old rows are purged on the cleanup schedule. Code: `core/src/repositories/magic_link_token.rs`.

### 3.2 `POST /api/auth/magic-link` — request a link — #89

```json
{ "email": "dana@example.com", "app_url": "https://orders.example.com/signin", "purpose": "sign_in" }
```

`purpose` is optional (`sign_in` by default; `delete_account` is §9).

1. **Customer hostname only.** Elsewhere it is 404, or owners could sign in without their password.
2. **The app must be on the approved list.** The origin of `app_url` (scheme, host, port; any path is fine) must be a row in `customer_app_origins` (§10). Otherwise 400 and no email. The row also gives the merchant name the email uses.
3. **Throttles** (`api/src/rate_limit.rs`, Redis `incr_with_ttl`): one link per email per purpose per minute, five per email per hour, and `RATE_LIMIT_IP_PER_HOUR` per IP (default 60). A local stack may relax the two per-email limits with `MAGIC_LINK_EMAIL_WINDOW_SECONDS` and `MAGIC_LINK_EMAIL_HOURLY_LIMIT` (0 seconds turns the window off); a looser value than the default refuses to start when `NODE_ENV` is `staging` or `production`. The client IP is the last `X-Forwarded-For` entry, the one the load balancer appends; without that header the IP limit does not apply. A throttled request still answers `{ "success": true }` and sends nothing.
4. Store the token and send the email in the background, so timing does not reveal whether an email went out.
5. **Create nothing.** The account is created when the link is clicked.

Response, always: `{ "success": true }`.

**Email.** `send_magic_link_email` and `send_delete_account_email` on `EmailSender` (`api/src/email_service.rs`). Subject "Sign in to <merchant name>". The body never mentions Keycast, Synvya, keys or Nostr. **The From line is still the configured sender (`FROM_NAME=Synvya`, `noreply@synvya.com`)** until the open decision on per-merchant senders is made.

### 3.3 `POST /api/auth/magic-link/verify` — sign in — #90

The orders app's landing page reads `token` from its URL and posts it. POST only: email scanners open links with GET, and a GET consumes nothing.

```json
{
  "token": "…",
  "client_id": "orders.example.com",
  "redirect_uri": "https://orders.example.com/signin",
  "scope": "policy:commerce_envelope",
  "merchant_pubkey": "<hex, optional>",
  "local_key": "<hex secret key, optional>"
}
```

`client_id`, `redirect_uri` and `scope` come together or not at all. `merchant_pubkey` must be on the origin's merchant list (§10), and may be left out only when that list has one merchant. Together they are the **grant**: permission for this app to place orders for the customer.

1. Consume the token for this tenant. Unknown, used, expired and other-tenant tokens all get the same 400.
2. **New email:** create the user (verified, no password) and a key. If `local_key` is a valid secret key, store it as the key instead (the Synvya Diners claim case). **Existing email:** use the existing key and ignore `local_key`. A key is never replaced.
3. **With a grant:** create the app's authorization under the merchant's `commerce_envelope` policy (§4). The session is that authorization's token, so it can sign at once through `/api/nostr`. This decrypts the customer's key once, because the authorization's key is derived from it.
4. **Without a grant:** a server-signed session that identifies the customer but **cannot sign**. Use it only for the account page.
5. No response contains a pubkey, npub or key material.

```json
{ "success": true, "session_token": "<token>", "expires_in": <seconds>, "authorization": { "bunker_url": "…" } }
```

`expires_in` is the customer session length, 10 hours (`customer_token_expiry_seconds`, `CUSTOMER_TOKEN_EXPIRY_SECONDS`); the owner tenant keeps 24 hours. A team grant's token lasts as long. `authorization` is present only with a grant.

**The session is a Bearer token the app keeps.** The orders app is on a different site from the customer hostname, so a Keycast cookie would not be sent (Safari blocks it outright). Verify sets no cookie; the app sends `Authorization: Bearer <session_token>` on every call. The token never goes in a URL or a log.

**Not built:** opening the link on a different device from the one that asked.

---

## 4. The `commerce_envelope` permission — #92

An order is a kind `1327` message (the Open Markets private commerce envelope). The app asks Keycast to NIP-44-encrypt it to the merchant and to sign the kind `13` seal around it, and signs the outer kind `1059` gift wrap itself with a throwaway key. Keycast never signs the `1327` message.

| Call | Allowed when |
|---|---|
| Encrypt | To the merchant, and the plaintext is a kind `1327` whose `p` tags include the merchant; or to the customer's own key, with the same check (their copy) |
| Sign | Kind `13` only |
| Decrypt | From any sender (replies arrive in gift wraps from throwaway keys) |

Everything else is refused. Code: `core/src/custom_permissions/commerce_envelope.rs`; config `{ "merchant_pubkey": "<hex>" }`.

**One policy row per merchant**, named `commerce_envelope:<merchant hex>`, created on first use by `PolicyRepository::find_or_create_commerce_envelope`. (Policy slugs are unique and 50 characters wide, so the merchant cannot live only in the permission config.)

The permission is listed in `web/src/lib/types.ts`, but the web form has no merchant field, so choosing it there makes a permission that refuses everything. `DISABLE_WEB_UI` is on for Synvya, so nobody reaches that form.

---

## 5. Encrypt and decrypt are checked on the relay path — #91

The NIP-46 relay path (`signer/src/signer_daemon.rs`) now checks the policy for `nip44_encrypt`, `nip44_decrypt`, `nip04_encrypt` and `nip04_decrypt`, as the HTTP paths already did.

- The default `All Access` policy uses `allowed_kinds`, which allows encrypt and decrypt, so authorizations on it, including Synvya Server's restaurant authorizations, are unaffected. An authorization on a custom policy that limits encryption is now limited.
- A refused relay request gets no response, as a refused signature already did, so the client waits until it times out. Sending an error back would be better; not done.

---

## 6. Tenant isolation — #93

- Every path passes the request's tenant to `validate_ucan_token`, and a session with no tenant is refused. An owner session is refused on the customer hostname and the reverse, by Bearer or cookie.
- `/api/nostr`'s handler cache includes the tenant in its key, and the tenant cache checks the allowlist first.
- `ALLOWED_TENANT_DOMAINS` is required in `docker-compose.synvya.yml`. Any other `Host` gets 400, including tenants already in the database. **Any service calling Keycast on another hostname is refused**; confirm Synvya Server's `KEYCAST_URL` is `auth.synvya.com` / `auth.staging.synvya.com`.
- **The customer hostname serves only customer routes.** `customer_tenant_guard` (`api/src/api/tenant.rs`) returns 404 for every `/api` route not in `is_customer_route`: `/nostr`, `/auth/magic-link`, `/auth/magic-link/verify`, `/customer/account`, `/customer/authorizations`, `/customer/authorizations/revoke`. Without it a customer session could, for example, call `/user/bunker/create` with `policy_slug: "full"` and undo the commerce permission, or use the password routes. **A new customer route must be added to `is_customer_route`.**

### 6.1 `/api/nostr` checks the authorization's owner — #101

`/api/nostr` refuses a token naming an authorization that belongs to another user, with the usual invalid-token error, and does not cache it.

---

## 7. Revocation takes effect at once — #94

Both lookups (`find_policy_id_by_origin`, `find_latest_bunker_pubkey`) skip revoked rows, and revoking removes the authorization's entry from the HTTP handler cache, so a revoked app fails on its next `/api/nostr` call.

The cache is per process. Synvya runs one container, so removal reaches every instance; a deployment with several instances would keep serving a revoked authorization from the others until their entries expire.

---

## 8. Rate limits — #95

Per-IP and per-email limits (`api/src/rate_limit.rs`) on the six endpoints that send email or call KMS: `/api/auth/register`, `/api/headless/register`, `/api/oauth/register`, `/api/auth/forgot-password`, `/api/auth/resend-verification`, team invitations, plus `/api/auth/magic-link` (§3.2). Limits above one per window use `incr_with_ttl`. The IP default is 60 per hour (`RATE_LIMIT_IP_PER_HOUR`), because these endpoints also serve owners and CI. The firewall rules stay.

---

## 9. Customer deletion — #96

1. The signed-in customer asks for a deletion link: `POST /api/auth/magic-link` with `"purpose": "delete_account"` and their session. The link goes only to their own email.
2. Verifying that link gives a session that lasts 10 minutes and is the only kind allowed to delete. A stolen ordinary session cannot delete.
3. `DELETE /api/customer/account` with that session (public CORS, on the customer hostname) deletes the account and its key and revokes every authorization. Unused links stop working.
4. Keycast records a notice in `customer_deletion_notices` and POSTs `{ "pubkey", "deleted_at" }` to `SYNVYA_SERVER_DELETION_URL`, signed with NIP-98 using `SERVER_NSEC`, retrying until acknowledged. Delivery is **at least once**: Synvya Server must treat a repeat as harmless. While the URL is unset, notices wait in the table and **subscriptions are not cancelled**.

Restaurant-owner deletion (`/user/account`) is unchanged. Customers do not use it because it is on credentialed CORS, which merchant origins are not on.

---

## 10. Merchants: the approved list — #97, #102

Each merchant's orders app is its own origin with its own authorization on the customer's key. The same email at two merchants is one user, one key, two authorizations.

**The list** — `customer_app_origins`, one row per origin, and `customer_app_origin_merchants`, the merchants each origin sells for (BY-15: Synvya's multi-store site is one origin with many merchants). Both are read at request time, so adding an origin or a merchant needs no deploy:

```sql
CREATE TABLE customer_app_origins (
    id             BIGSERIAL PRIMARY KEY,
    tenant_id      BIGINT NOT NULL,
    origin         TEXT NOT NULL,         -- https://orders.example.com, no path
    merchant_name  TEXT NOT NULL,         -- the origin's own name, in the email: "Sign in to Example Coffee"
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, origin),
    UNIQUE (id, tenant_id)
);

CREATE TABLE customer_app_origin_merchants (
    id              BIGSERIAL PRIMARY KEY,
    origin_id       BIGINT NOT NULL,
    tenant_id       BIGINT NOT NULL,      -- must match the origin's: composite foreign key
    merchant_pubkey CHAR(64) NOT NULL,    -- hex
    merchant_name   TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (origin_id, merchant_pubkey),
    FOREIGN KEY (origin_id, tenant_id) REFERENCES customer_app_origins (id, tenant_id) ON DELETE CASCADE
);
```

Migration `20261116000100_add_customer_app_origin_merchants.sql` made the second table and dropped `customer_app_origins.merchant_pubkey`. It carries no data: no origin had been approved in any environment, and the migration refuses to run if `customer_app_origins` holds a row, rather than drop a merchant binding.

**Admin routes**, on the owner hostname with a full admin session (the customer hostname has no admin routes):

| Route | Does |
|---|---|
| `GET /api/admin/customer-origins` | List the approved origins: `[{ origin, merchant_name, merchant_pubkey, merchants: [{ merchant_pubkey, merchant_name, created_at }], created_at }]`. `merchant_pubkey` is the merchant when the list has one, otherwise null |
| `POST /api/admin/customer-origins` | Put a merchant on an origin's list, approving the origin if it is new: `{ "origin", "merchant_name", "merchant_pubkey", "origin_name"? }`. `origin` is https with no path. Merchants already listed stay; a listed merchant posted again gets the new name. `origin_name` sets the origin's own name; without it, the name follows `merchant_name` while the origin has one merchant. Answers the origin as `GET` lists it |
| `DELETE /api/admin/customer-origins` | `{ "origin" }` removes the origin and its list: new sign-ins stop. `{ "origin", "merchant_pubkey" }` takes one merchant off the list; the last merchant is refused with 409 (remove the origin). `{ removed }` is false when nothing was listed. Existing authorizations keep working until revoked |

**Account page routes**, on the customer hostname with the customer's session:

| Route | Does |
|---|---|
| `GET /api/customer/authorizations` | The apps that can act for the customer: one entry per origin and merchant, with `app_origin`, `merchant_pubkey`, `merchant_name` and when granted. The merchant is the authorization's own, read from its `commerce_envelope:{merchant}` policy |
| `POST /api/customer/authorizations/revoke` | Revoke one origin, for every merchant on it; it stops at its next call (§7) |

**Binding each grant to a listed merchant — #102, BY-15.** At verify (§3.3), Keycast reads the list of the link's `app_origin`, which it recorded when the link was requested, so the app cannot change which list it is. The team grant (§15) reads the list of the session's origin. The rule is the same for both:
- a `merchant_pubkey` on the list is granted;
- a `merchant_pubkey` not on the list is refused with 400 (`merchant_pubkey does not match this app`) and nothing is granted; for a new customer, no account is created either;
- an omitted `merchant_pubkey` is granted the list's merchant when the list has exactly one; when it has more, it is refused with 400 (`merchant_pubkey is required: this app sells for more than one merchant`);
- a `redirect_uri` on another origin than the link's is refused;
- **a refused grant uses up the link.** Keycast learns the link's origin only by consuming it, so a misconfigured app makes the customer ask for a new link;
- an origin removed after the link was sent: the grant is refused. A merchant taken off the list: a grant naming it is refused;
- **Keycast does not check that a store admitted the buyer.** Synvya Server does, under the store's buyer-access policy, and asks only for a merchant that passed;
- **changing an origin's list** changes new grants only. Customers already signed in keep the merchant they were granted until they are revoked, so correcting a wrong key does not fix existing grants: take the wrong merchant off, and revoke them as well.

Without this, a compromised orders app could ask for a different merchant and the customer's key would be allowed to send orders there.

**CORS.** Every customer route uses public CORS, which never carries credentials, so CORS needed no per-merchant list. `http://localhost` origins are trusted only with `ALLOW_LOCALHOST_ORIGINS=true` (staging yes, production no).

---

## 11. Fewer KMS calls — #98

`CachingKeyManager` (`core/src/encryption/caching_key_manager.rs`) serves repeat decrypts from a bounded in-memory cache for up to 15 minutes after use. Failures are not cached. Envelope encryption was not chosen, because it would change how every key is stored and need a migration of live keys.

Measured by `api/tests/kms_usage_test.rs`, 100 sign-ins then 100 signatures, all within 15 minutes:

| (encrypt, decrypt) calls | Before | After |
|---|---|---|
| 100 new customers | 100, 200 | 100, 0 |
| 1 returning customer | 1, 200 | 1, 0 |

A visit after the 15 minutes costs one decrypt.

---

## 12. Tests and checks

**`cd api && cargo test` is not enough**: it skips the database tests, which are behind a feature flag. Run what CI runs:

```bash
cargo test --workspace
cargo test -p keycast_core   --features integration-tests --lib
cargo test -p keycast_api    --features integration-tests --lib --tests
cargo test -p keycast_signer --features integration-tests --lib --tests
cargo test -p cluster-hashring --lib -- --ignored
cargo clippy --workspace --all-targets --all-features -- -D warnings -A deprecated
cargo fmt --all -- --check
```

New test files: `bcrypt_cleanup_test`, `tenant_isolation_test`, `magic_link_test`, `magic_link_verify_test`, `revocation_test`, `rate_limit_test`, `customer_deletion_test`, `customer_merchants_test`, `kms_usage_test` (in `api/tests/`), and the relay-path tests in `signer/tests/permission_validation_tests.rs`.

**Checks before production**, on staging after #100 merges:
- restaurant owners register, sign in, manage teams and delete their account as today;
- Synvya Server's takeout and bookings work end to end (§5) — **not run locally**, because the server's local setup drives live tables;
- a customer signs in by email link on a test merchant origin, places an order through the commerce permission, is refused anything else, and deletes their account;
- an owner session is refused on the customer hostname and the reverse;
- a real email arrives through SES, and a real orders app in a browser can call the customer routes (CORS was exercised by script only).

---

## 13. Edge cases

| Case | Behaviour |
|---|---|
| Link clicked twice, or after 15 minutes | 400; the app offers "send a new link" |
| Two links requested, older one clicked | Works if unexpired and unused |
| Email has a restaurant-owner account | Different tenant; a new customer account is created |
| `local_key` sent for an existing account | Ignored |
| Invalid `local_key` | 400; no account created |
| Email scanner opens the link | GET on the app page; nothing consumed |
| Sign-in from an app not on the list | 400; no email |
| Merchant removed from the list | New sign-ins refused; existing customers keep working until revoked |
| Merchant removed after the link was sent | Grant refused; the link is used up |
| App names a different merchant than its row | 400; nothing granted, no account created; the link is used up |
| App omits `merchant_pubkey` | The row's merchant is used |
| Origin posted again with a corrected key | New sign-ins use the new key; existing grants keep the old one until revoked |
| Deletion while Synvya Server's URL is unset | Account deleted; notice waits; subscriptions not cancelled until delivered |

---

## 14. Turning it on

**Once per environment — the customer hostname** (`b2b-auth.staging.synvya.com`, then `b2b-auth.synvya.com`):
1. In Route 53, add an `A` alias record for the hostname pointing at that environment's Keycast load balancer, the same as `auth.*`. Nothing else is needed to route it: the wildcard certificate covers the name, and the HTTPS listener forwards every hostname to Keycast, which refuses any not in `ALLOWED_TENANT_DOMAINS`.
2. Set `CUSTOMER_TENANT_DOMAIN` for that environment in `scripts/load-secrets.sh` and merge it. The merge deploys, and Keycast creates the customer tenant at startup.
3. Give the hostname to the orders app; it sends its Keycast calls there.
4. Once Synvya Server has the deletion endpoint (§9), set `SYNVYA_SERVER_DELETION_URL`. The deploy does not write it yet, so it has to be added to `scripts/load-secrets.sh`.

**Before turning it on in production — the WAF.** Staging and production have different rules (`ec2-deployment.md` §10), and these are made by hand in the AWS console, on `synvya-production-keycast-waf`:
1. Add a rate-based rule for `/api/auth/magic-link`, which sends email like the routes that already have one. Check that their 10 requests per minute per IP suits it: customers behind one shared network count as one IP.
2. Add `AWSManagedRulesAmazonIpReputationList`.
3. Decide on `AWSManagedRulesCommonRuleSet` and `AWSManagedRulesKnownBadInputsRuleSet`, which staging has. Check real order sizes first: the common rules block request bodies over 8 KB, and orders are encrypted through `/api/nostr`.

**Once per merchant — the approved list:** `POST /api/admin/customer-origins` on the owner hostname with `{ "origin": "https://orders.example.com", "merchant_name": "Example Coffee", "merchant_pubkey": "<hex or npub>" }`. `merchant_pubkey` is required, and a missing or invalid one gets 400. Check it: customers signing in through that app can only send orders to this key. It works at once, with no deploy, and fails until the customer hostname is set. There is no screen for it yet. A merchant not on the list gets 400 on sign-in requests and no email is sent. Posting the same origin again with another key adds that merchant to the origin's list; to replace a key, post the new one and `DELETE` the old one with its `merchant_pubkey`. Customers already signed in keep the merchant they were granted until revoked.

---

## 15. Buyer teams

A buyer account is a team in the customer tenant with its own key. Members order as the team: the team key signs and seals every order, through Keycast. The design is [buyer-team-keys.md](https://github.com/Synvya/docs/blob/main/02-auth-and-identity/architecture/buyer-team-keys.md); the routes Synvya Server and the buyer app use are listed in [store-api-contract.md](https://github.com/Synvya/docs/blob/main/06-domains-and-services/specs/store-api-contract.md) §12.8.

**Reality:** built on `synvya/buyer-teams` (2026-11-16), not merged. Migration `20261116000000_add_buyer_teams.sql`.

**Data.** A team is a `teams` row in the customer tenant with one `stored_keys` row, generated and encrypted by Keycast like any stored key. `team_users.role` is `admin`, `orderer` or `viewer` (the migration widens the check; `admin` and `member` stay valid for owner teams, and the owner routes refuse `orderer` and `viewer`). A member's grant is an `authorizations` row on the team key with `member_pubkey` set. `team_signing_activity` records each signature and encryption under such a grant: the grant, the team key, the member, the method and the event kind. Grants with no member (restaurant staff, support) write nothing there.

**Customer routes**, on the customer hostname with the Bearer session from §3.3. Each path is in `is_customer_route` by itself; the generic `/api/teams/*` and `/api/invitations/*` routes still answer 404 there.

| Route | Who | Body or query | Answer |
|---|---|---|---|
| `GET /api/customer/teams` | Any buyer | — | `{ teams: [{ team_pubkey, name, role, joined_at }] }` |
| `POST /api/customer/teams` | Any buyer; becomes the first `admin` | `{ name? }` | `{ team_pubkey, name, role: "admin" }` |
| `GET /api/customer/teams/members` | A member | `?team_pubkey=` | `{ team_pubkey, name, members: [{ pubkey, email, role, joined_at }] }` |
| `POST /api/customer/teams/invite` | Team `admin` | `{ team_pubkey, email, role, app_url }` | `{ invitation: { email, role, expires_at } }`. Emails `app_url` with `team_invite=<token>` added; `app_url` must be on the approved list (§10) |
| `POST /api/customer/teams/accept` | The invited email, signed in | `{ token }` | `{ team_pubkey, name, role }`. 404 `invitation_not_found` for an unknown, accepted, withdrawn or expired invitation |
| `GET /api/customer/teams/invitations` | Team `admin` | `?team_pubkey=` | `{ invitations: [{ id, email, role, invited_by_email, created_at, expires_at }] }`, newest first. Pending only: not accepted, not withdrawn, not past `expires_at`. 403 `forbidden` for a member who is not an `admin`; 404 `not_found` for a team the caller is not on |
| `POST /api/customer/teams/invitations/withdraw` | Team `admin` | `{ team_pubkey, invitation_id }` | `{ withdrawn: true }`. Sets `team_invitations.revoked_at`, so the link answers 404 at accept, and logs `invitation_withdrawn` in `customer_team_events` in the same transaction. 404 `invitation_not_found` for an invitation that is not pending on this team; 403 `forbidden` for a member who is not an `admin`. No fresh confirmation |
| `POST /api/customer/teams/role` | Team `admin` | `{ team_pubkey, member_pubkey, role }` | Echo. 409 `last_admin` for the last admin |
| `POST /api/customer/teams/remove` | Team `admin`, or the member to leave | `{ team_pubkey, member_pubkey }` | `{ removed, revoked_grants }`. 409 `last_admin` for the last admin |
| `POST /api/customer/teams/grant` | A member | `{ team_pubkey, client_id, redirect_uri, scope, merchant_pubkey? }` | `{ team_pubkey, role, permission, session_token, expires_in, authorization: { bunker_url } }` |
| `GET /api/customer/session` | Any buyer; called by Synvya Server with the buyer's Bearer token | — | `{ pubkey, email }`: the session's personal key and email. 401 for a missing, forged or expired token, or one of another tenant. The server makes its own buyer session from the answer |
| `POST /api/customer/confirmations/:token` | The member who asked for the change | — | `{ confirmation_id, action, confirmed_at }`. 404 `not_found` for another member's session, no session or an unknown token; 410 `confirmation_expired` for a used or expired one. See "Fresh confirmation" below |
| `POST /api/customer/confirmations/:token/renew` | The member the expired link was sent to | — | 201 `{ confirmation_id, expires_at }`: a new confirmation bound to the same change, with its link mailed. 404 `not_found` as above; 409 `confirmation_unexpired` while the link still works; 409 `confirmation_used` once it was used, expired or not |

**The invitation preview** (designed 2026-12-11, signed off by the owner 2026-12-11, built 2026-12-11 in `preview_team_invitation`, `api/src/api/http/buyer_teams.rs`; stores walks round 3, finding 46). Today the customer hostname has no preview, so the buyer app learns that an invitation was used, withdrawn or has expired only after the invitee signs in and accepts. The owner tenant's `/api/invitations/preview` stays closed here, because `is_customer_route` keeps the generic `/api/invitations/*` routes off the customer hostname.

| Route | Who | Query | Answer |
|---|---|---|---|
| `GET /api/customer/teams/invitations/preview` | Anyone with the link; no session | `?token=` | `{ name, role, inviter_name, expires_at }`: the team's name, the buyer role, who invited, and when the link ends. 404 `invitation_not_found` for an unknown, accepted, withdrawn or expired invitation, or one of another tenant: one answer for every case |

- The path is added to `is_customer_route`, with public CORS like the other customer routes.
- It reads `TeamInvitationRepository::find_valid_by_token`, filters on the customer tenant and on a buyer role, as `accept_team_invitation` does, and changes nothing.
- It names no email. The invitee's email stays out of an answer that needs no session.
- The token is 32 random bytes, so the route maps nothing. It counts against the per-IP limit of the email routes, so a script cannot probe it fast.
- `auth-identity`'s `BuyerTeamsClient` gets `previewInvitation(token)`. The buyer app's `/team-invitations` page reads it before sign-in and shows "This invitation was used, withdrawn or has expired." from the link alone (stage 190 of todo-stores.md).
- Tests: a pending invitation answers its preview; an accepted, a withdrawn and an expired one answer 404 `invitation_not_found`; an owner-tenant token answers 404; the route answers 404 on the owner hostname.

**Codes.** Every refusal of a `/api/customer/teams*` route carries a `code` beside `error`, in Keycast's flat body; the statuses are unchanged. The codes and their cases are the table "The codes of the buyer app's team routes" in [store-api-contract.md](https://github.com/Synvya/docs/blob/main/06-domains-and-services/specs/store-api-contract.md) §12.8. Two refusals the table does not list: 409 `invitation_pending` (invite, the email already has a pending invitation) and 429 `rate_limited` (invite). A server failure answers 500 `internal_error`. Each route answers 404 `not_found` on any hostname but the customer one. Code: the `Refusal` type in `api/src/api/http/buyer_teams.rs`, which maps the shared `ApiError` to the common codes; Keycast's `ApiError` and the admin routes are unchanged. The `last_admin` refusal keeps the message `last_admin` beside `code: "last_admin"`.

The invitation routes are `list_team_invitations` and `withdraw_team_invitation` in `api/src/api/http/buyer_teams.rs`; the queries are `BuyerTeamRepository::list_pending_invitations` and `withdraw_invitation`. No migration: a withdrawal uses the existing `revoked_at` column, as the owner tenant's withdrawal does.

**Fresh confirmation** (BSP-14; [store-api-contract.md](https://github.com/Synvya/docs/blob/main/06-domains-and-services/specs/store-api-contract.md) §14.5). `invite`, `role` and `remove` change who orders as the team, so each needs a confirmation from the member who asks, even though a script on the buyer app's page could hold the session. Migration `20261118000000_add_fresh_confirmations.sql`; code `api/src/api/http/confirmations.rs`.

1. After the caller's role and the body pass, a request with no usable confirmation answers 428 `{ error, code: "confirmation_required", confirmation_id, expires_at }` and changes nothing. Keycast emails the member `<origin>/confirm/keycast/<token>`: `<origin>` is the request's `Origin` when it is in `ALLOWED_ORIGINS`, otherwise the first entry. The dev sender logs `[DEV EMAIL] Confirmation link for <email> to <what>: <link>`.
2. The buyer app calls `POST /api/customer/confirmations/:token` with the member's Bearer session.
3. The app sends the same request again with `X-Synvya-Confirmation: <confirmation_id>`. It runs only if the confirmation is confirmed, unspent, unexpired, the same member's and bound to the same method, path and body (SHA-256 of `METHOD \n path \n body`); the run spends it. Anything else answers 428 again.
4. A request with the same member, action and digest as an open (unspent, unexpired) confirmation reuses it. A confirmed one runs the request and is spent, whatever id the header carries. An unconfirmed one answers 428 with its own id and `expires_at`, and Keycast sends no new email (log event `fresh_confirmation_reused`). Only a request with no open confirmation makes a new row and a new email. The buyer app sends the held change again each time its tab gets focus back, so without this rule the page held a newer id than the link the member used. Migration `20261211000000_fresh_confirmations_open_index.sql` indexes the open rows for this lookup.

A confirmation lasts 10 minutes from the 428 and is used once. When the link expired before the member used it, the app calls `POST /api/customer/confirmations/:token/renew` with the expired token and the same session. Keycast adds a row with the same member, action and digest, mails its link as in step 1 (the same email words, from the stored action), and leaves the expired row as it is. The renewal counts against the per-IP and per-email limits of the email routes (`confirmation_renew`). The table `fresh_confirmations` keeps the token's SHA-256 only. `accept`, `grant` and the reads need none, and the admin routes Synvya Server calls need none.

**Admin routes**, on the owner hostname, full admin (Synvya Server signs with NIP-98). They act on the customer tenant.

| Route | Body or query | Answer |
|---|---|---|
| `POST /api/admin/customer-teams` | `{ name?, admin_email? \| admin_pubkey? }`; neither makes a team with no member | `{ team_pubkey, name, admin_pubkey }` |
| `GET /api/admin/customer-teams` | `?email=` or `?pubkey=` | `{ pubkey, teams: [...] }` |
| `GET /api/admin/customer-teams/:team_pubkey/members` | — | As the customer route |
| `POST /api/admin/customer-teams/:team_pubkey/admins` | `{ email \| pubkey }` | `{ team_pubkey, admin_pubkey }`. Adds the person or raises them to `admin`: a store invitation accepted, or the support restore. The server writes the audit record |
| `DELETE /api/admin/customer-teams/:team_pubkey/members/:member_pubkey` | — | `{ removed: true, revoked_grants }`. Removes the member and revokes their grants: a buyer account closed. The last admin may go only when no other member remains (409 `last_admin` otherwise), so the team is left empty with its key |
| `DELETE /api/admin/customer-teams/:team_pubkey` | — | `{ deleted: true }`; 409 while the team has members |

**The grant on the team key.** `/api/customer/teams/grant`, or `/api/auth/magic-link/verify` with `team_pubkey` beside the grant fields, checks the caller's role:

- `admin` or `orderer`: `commerce_envelope` for the merchant, with `sent_by` set to the member's personal key. The policy is the team's own, one for each merchant and member.
- `viewer`: `decrypt_only`. It reads the replies and sends nothing.
- anyone else: 403, and nothing is created. On verify, an email with no account is refused before an account is made; the link is used up, as for any refused grant.

The merchant comes from the approved list, by the session's origin on the grant route and by the link's origin on verify (§10). The answer's `session_token` names the grant, so `/api/nostr` signs with the team key; `get_public_key` answers the team key.

**`sent_by`.** On a team grant, `commerce_envelope` encrypts an envelope only if its content, the payload as JSON, holds `extensions["openmarkets:sent_by"].pubkey` equal to the member's personal key in lowercase hex. A missing, malformed or different value is refused. Personal grants (the orders app) do not check it.

**Revocation.** Removing a member, making a member a `viewer`, or the member deleting their account revokes their grants on the team key at once (the RPC cache and the signer are told, as in §7). Deleting an account is never refused: if the person was the last `admin`, the team is left with no admin until the admin route restores one.

## 16. A buyer team's inbox relays

A buyer team's key publishes a `kind:10050` (NIP-17 inbox relays), so a store's reply to the team goes where the team reads. Open Markets sends a reply to the recipient's `kind:10050` ([inbound-messages.md](https://github.com/Synvya/docs/blob/main/01-core-platform/architecture/inbound-messages.md) §4.9, stage 136 of todo-stores.md). Keycast publishes it because Keycast holds the team key; no grant gains the right to sign it, so no member's app can move the team's inbox.

**When.** When a team is made (`make_team`: the customer route and the admin route), with the key still in memory, and by a sweep at start that publishes for every customer-tenant team whose published list differs from the configured one. A team made before this section gets its event from the first sweep. A changed list reaches every team at the next start.

**The event.** `kind:10050`, content empty, one `["relay", <url>]` tag per entry of `CUSTOMER_TEAM_INBOX_RELAYS`, signed by the team key. It is replaceable, so a republish replaces it.

**Two lists.** `CUSTOMER_TEAM_INBOX_RELAYS` is what the event names: the relay URLs a buyer app and a store's server can reach. The event is published to `BUNKER_RELAYS`, the relays Keycast itself can reach. They differ on a local stack (`ws://relay.local.synvya.com:7777` named, `ws://host.docker.internal:7777` reached); on staging and production they are the same relays. Unset, Keycast publishes nothing and the sweep does nothing.

**The record.** `customer_team_inbox` (`stored_key_id` primary key, `relays` as published, comma-joined, `event_id`, `published_at`). A team whose row holds the configured list is skipped, so the sweep decrypts a team key only when the list changed or the team has never been published. Migration `20261124000000_add_customer_team_inbox.sql`; code `api/src/team_inbox.rs`.

**Failure.** Publishing is best effort and never fails the team's creation. A publish that no relay accepts writes no row, so the next start tries again, and a warning names the team key.

## 17. Removing test people from a local customer tenant

Synvya. Each local run of `make b2b-walks` signs in new people (`walk-buyer-<stamp>@example.test`, `walk-invited-<stamp>@example.test`, `walk-colleague-<stamp>@example.test`) and closes their buyer accounts. Their users, keys and sign-in tokens stay in the customer tenant. This command removes them inside Keycast's own code, never with `psql` (issue #109).

**The command.** `keycast --purge-test-customers <pattern> [--dry-run]`, run where the binary and `DATABASE_URL` are, such as `docker exec keycast-unified ./keycast --purge-test-customers 'walk-*@example.test'` (the binary is `/app/keycast`, not on the container's `PATH`). It runs and exits; it does not start the service.

**What it refuses.** It exits with an error and changes nothing when:

- `NODE_ENV` is `staging` or `production`;
- `CUSTOMER_TENANT_DOMAIN` is unset, or the customer tenant does not exist;
- the pattern does not end in `@example.test`, or holds a character other than a lowercase letter, a digit, `.`, `-`, `+` or `*` before the `@`. `*` matches any run of characters.

**What it removes.** For each customer-tenant user whose email matches, in email order:

- A person who is still a member of any team is kept, and the line names the team count. A closed buyer account has no members, so its people are removed. A colleague still on an open team is left for the walk that removes them.
- Every other person is removed with `UserRepository::delete_customer_account`, one transaction each: the account-deleted log, the deletion notice for Synvya Server, the sign-in tokens, the grants, the OAuth authorizations, the personal key and the user.
- `--dry-run` prints the same lines and removes nothing.

It prints one line per person (`removed <email>`, `kept <email>: on <n> teams`, or `would remove <email>`) and then the counts. A person's failure is printed and the next person is tried; the exit code is 1 when any failed.

**The running service.** The command runs in its own process, so it cannot tell the running signer or the HTTP RPC cache. The people it removes are closed accounts, and the signer drops an authorization whose row is gone when it next reloads.

**The walk.** `team-skills/scripts/b2b-walks.sh` runs it at the end of a run with `walk-*-<stamp>@example.test`, so it removes only that run's people.

**The owner tenant's walk people** (designed 2026-12-11, signed off by the owner 2026-12-11, built 2026-12-11 in `api/src/test_staff.rs`; stage 197 (c) of todo-stores.md). The store walks invite staff in the owner tenant (`walk-manager@example.test`, `walk-manager-2@example.test`). They stay on the store's team after a round, so the purge above, which reads the customer tenant and keeps a team member, cannot remove them.

- A second flag, `keycast --purge-test-staff <pattern> [--dry-run]`, acts on the owner tenant, the tenant of `ALLOWED_TENANT_DOMAINS` that is not `CUSTOMER_TENANT_DOMAIN`. It has the same refusals and the same pattern rule.
- For each matching person, in email order: a person who is the last `admin` of a team is kept, and the line names the team, because the team would be left with no admin. Every other person is removed from each team first, with the owner team route's own removal (their grants on the team keys are revoked and `owner_team_events` logs `removed` with `by_support`, actor the server key of `SERVER_NSEC`). Then `UserRepository::delete_account` removes the person, in one transaction each. The command does not tell a running signer: a revoked grant leaves it when it next reloads the authorizations.
- `ALLOWED_TENANT_DOMAINS` must name exactly one owner tenant; any other count is refused. The local access hosts `localhost`, `127.0.0.1` and `host.docker.internal` do not count: a local stack allows them so that containers reach Keycast, and nobody signs in there.
- The lines are `removed <email>: from <n> teams`, `kept <email>: last admin of <team>`, or `would remove <email>`, then the counts.
- The end of a store walks round runs it with `walk-*@example.test`. A seeded walk person on a team is not named `walk-*` and is kept by the pattern, not by the rule.
- Tests: a matching manager on a store's team is removed from the team and then deleted, with a `removed` event; a matching last admin is kept; a person who does not match is untouched; `--dry-run` changes nothing; the customer tenant is never read.

**Tests.** The pattern check accepts `walk-*@example.test` and refuses another domain, an uppercase letter, `%`, `_` and an empty local part; the pattern becomes a `LIKE` with `_` escaped. An integration test removes a matching closed person with their key and tokens, keeps a matching person who is on a team, leaves a person who does not match, and changes nothing under `--dry-run`.

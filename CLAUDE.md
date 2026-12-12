# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Keycast is a secure remote signing and permissions system for teams using Nostr. It provides NIP-46 remote signing, team-based key management, and flexible permissions policies. The project consists of:

**Rust workspace crates:**
- **keycast**: Unified binary (main.rs) - runs API + Signer in single process
- **api**: HTTP API library - team management, authentication, OAuth 2.0 (library only, no binary)
- **core**: Shared business logic, database models, encryption, permissions system
- **signer**: NIP-46 signer library - handles multiple bunker connections
- **cluster-hashring**: Redis-backed cluster coordination with consistent hashing (Pub/Sub)

**Client libraries:**
- **keycast-login**: TypeScript/JavaScript OAuth client with storage abstraction
- **keycast_flutter**: Dart/Flutter OAuth client (separate repo: keycast_flutter_demo)

**Frontend:**
- **web**: SvelteKit frontend application (uses Bun for package management)

## Development Commands

### Prerequisites

1. **PostgreSQL** - Install locally or use Docker:
   ```bash
   docker run -d --name postgres -p 5432:5432 \
     -e POSTGRES_PASSWORD=password \
     -e POSTGRES_DB=keycast \
     postgres:16
   ```

2. **Redis** - Required for cluster coordination:
   ```bash
   docker run -d --name redis -p 6379:6379 redis:7
   ```

3. **Master encryption key**:
   ```bash
   bun run key:generate
   ```

4. **Database setup**:
   ```bash
   bun run db:reset  # Creates tables and runs migrations
   ```

### Running Dev Server

```bash
# Run unified binary (API + Signer) with hot reload
bun run dev          # http://localhost:3000

# Run web frontend separately
bun run dev:web      # https://localhost:5173
```

**Note:** The unified binary runs both the HTTP API and NIP-46 signer in a single process for optimal performance.

### Building

```bash
# Build unified binary
bun run build        # Produces: target/release/keycast

# Build web frontend
bun run build:web    # Produces: web/build/
```

### Testing

```bash
# Run Rust tests (OAuth integration tests)
cd api && cargo test

# Run individual test files
cd api && cargo test --test oauth_integration_test
cd api && cargo test --test oauth_unit_test
```

## Architecture

### Authentication System

All API authentication uses **UCAN tokens** (Bearer token or `keycast_session` cookie).

**Authentication Methods**:
1. **Email/Password**: Login/register sets UCAN session cookie
2. **OAuth Flow**: Third-party apps receive UCAN token via `/api/oauth/token`

**Authentication Architecture**:
- Email login/register creates user in `users` table and stores encrypted keys in `personal_keys`
- Returns UCAN session token (set as `keycast_session` HttpOnly cookie)
- UCAN contains: tenant_id, email, redirect_origin, bunker_pubkey
- OAuth authorizations (`oauth_authorizations`) are created via:
  - Third-party OAuth flow: `/api/oauth/token` creates authorization when app exchanges code
  - Manual bunker creation: User explicitly creates bunker via `/user/bunker/create`
- Each authorization has its own bunker keypair (derived via HKDF) and connection secret
- All authenticated API requests use UCAN Bearer token or session cookie
- Backend validates UCAN signature and extracts user pubkey

**Permission Model**:
- **Whitelist** (VITE_ALLOWED_PUBKEYS): Can create teams, full admin access
- **Team Membership**: Can view teams they belong to, role-based permissions (admin/member)
- **Personal Keys**: Can manage their own OAuth authorizations

**Key Types**:
- Regular `Authorization`: Team-managed keys with separate bunker keypair and user signing key
- `OAuthAuthorization`: Personal user keys where the user's own keypair acts as both bunker and signer

### Database & Encryption

- PostgreSQL database with SQLx for compile-time query verification
- AES-256-GCM row-level encryption for all private keys (encrypted at rest, decrypted only when used)
- Supports file-based key manager (default) or GCP KMS (`USE_GCP_KMS=true`)
- Database migrations in `database/migrations/`

Key tables:
- `users`: Nostr public keys
- `teams`: Team containers
- `team_users`: Team membership with roles (admin/member)
- `stored_keys`: Encrypted Nostr keypairs managed by teams
- `policies`: Named permission sets
- `permissions`: Custom permission configurations (JSON)
- `policy_permissions`: Links policies to permissions
- `authorizations`: NIP-46 remote signing credentials for team keys
- `oauth_authorizations`: OAuth-based personal auth with NIP-46 support (supports multi-device: each approval creates new authorization, uses `revoked_at` for soft-delete)

### Custom Permissions System

Custom permissions implement the `CustomPermission` trait (`core/src/traits.rs`) with three methods:
- `can_sign(&self, event: &UnsignedEvent) -> bool`
- `can_encrypt(&self, plaintext: &str, pubkey: &str) -> bool`
- `can_decrypt(&self, ciphertext: &str, pubkey: &str) -> bool`

When adding a new custom permission:
1. Create implementation in `core/src/custom_permissions/`
2. Add to `AVAILABLE_PERMISSIONS` in `core/src/custom_permissions/mod.rs`
3. Add to `AVAILABLE_PERMISSIONS` in `web/src/lib/types.ts`
4. Add case to `to_custom_permission()` in `core/src/types/permission.rs`

Existing permissions:
- `allowed_kinds`: Restrict signing/encryption by Nostr event kind
- `content_filter`: Filter events by content regex patterns
- `encrypt_to_self`: Restrict encryption/decryption to user's own pubkey
- `commerce_envelope`: Let an orders app encrypt kind 1327 orders to one merchant and sign kind 13 seals, nothing else

### Signer Daemon Architecture

The unified binary (`keycast/src/main.rs`) runs both the HTTP API and NIP-46 signer daemon:
- Single process handles all active authorizations (both team and OAuth)
- Loads all authorizations on startup into in-memory HashMap (bunker_pubkey -> handler)
- Connects to all configured relays for all authorizations
- Routes incoming NIP-46 requests to appropriate authorization based on recipient pubkey
- Validates requests against policy permissions before signing/encrypting/decrypting
- Supports both regular team authorizations and OAuth personal authorizations

### API Routes Structure

Key endpoints (see `api/src/api/http/routes.rs`):

**Authentication (First-Party)**:
- `/api/auth/register`: Register with email/password, optional nsec import, sets UCAN session cookie
- `/api/auth/login`: Login with email/password, sets UCAN session cookie
- `/api/auth/logout`: Clears session cookie
- CORS: Restrictive (ALLOWED_ORIGINS env var)

**Customer accounts (customer tenant only)**:
- `/api/auth/magic-link`: Email a sign-in link. Same answer for any email; creates nothing
- `/api/auth/magic-link/verify`: Sign in with the link's token. Creates the account and key on the first click and returns the session as a Bearer token (no cookie)
- `/api/nostr`: Signing under the `commerce_envelope` permission
- All other `/api` routes return 404 on the customer hostname (`customer_tenant_guard`). A new customer route must be added to `is_customer_route`
- `/api/customer/account`: Delete the account. Only the session from a `delete_account` link (requested with `purpose` on `/api/auth/magic-link`) can do it
- `/api/customer/authorizations` and `/api/customer/authorizations/revoke`: The account page's list of apps, and revoking one
- `/api/customer/session`: The session's personal key and email. Synvya Server calls it once with the buyer's Bearer token to make its own buyer session
- `/api/customer/teams` and `/api/customer/teams/{members,invite,accept,role,remove,grant}`: Buyer teams, each with its own key; the grant is on the team key. `/api/customer/teams/invitations` (`GET`, team admin) lists the pending invitations and `/api/customer/teams/invitations/withdraw` (`POST`, team admin, no confirmation) withdraws one (sets `revoked_at`, logs `invitation_withdrawn` in `customer_team_events`). `/api/customer/teams/invitations/preview?token=` (`GET`, no session, per-IP limit) answers a pending invitation's team name, role, inviter name and expiry, and 404 `invitation_not_found` for any other token. A customer account deletion (`UserRepository::delete_customer_account`) logs one `account_deleted` per buyer team, the member as actor, before the memberships go. Server-side counterparts are `/api/admin/customer-teams*`. Every refusal of a customer team route carries `code` beside `error` (the local `Refusal` type in `buyer_teams.rs`; the shared `ApiError` stays uncoded). See `docs/synvya/customer-accounts.md` §15
- `/api/customer/confirmations/:token`: Synvya. `invite`, `role` and `remove` answer 428 `confirmation_required` until the member confirms through an emailed link and sends the request again with `X-Synvya-Confirmation` (`api/src/api/http/confirmations.rs`, customer-accounts.md §15). `/api/customer/confirmations/:token/renew` mails a new link, bound to the same change, for an expired one. `GET /api/customer/confirmations/:token/preview` (no session, per-IP limit) answers `{ action, member_email, state, expires_at }` before sign-in: the email masked (`e***@domain`), `state` one of `open`, `used`, `expired` (used wins over expired); 404 `not_found` for an unknown token. It only reads the row
- `/api/admin/owner-team-events`: Synvya, on the owner hostname. The owner tenant's team change log (`owner_team_events`: `added`, `joined`, `removed`, `invited`, `invitation_withdrawn`, `account_deleted`, with the team's stored keys, the member's key (null on an invitation) and email, the role, the actor and `by_support`), read by Synvya Server for the store's staff records. Support or full admin. Written by the team member routes, the invitation create, withdraw and accept, support access, and an owner-tenant account deletion (`UserRepository::delete_account`: one `account_deleted` per team, the member as actor, before the memberships go) (`api/src/api/http/owner_team_events.rs`, `core/src/repositories/owner_team_events.rs`)
- `/api/customer/display-name`: Synvya. `GET` and `PUT`, the buyer's own display name, with the body, answer and rules of `/api/user/display-name`. Bearer session only; 404 on any other tenant. Buyer-team member rows return it as `display_name`
- CORS: Permissive (each merchant's orders app is its own origin)
- Allowed app origins are rows in `customer_app_origins`, each with its merchant list in `customer_app_origin_merchants` (a grant may name only a listed merchant), managed with `/api/admin/customer-origins` on another hostname. Adding a merchant needs no deploy

**OAuth (Third-Party)**:
- `/api/oauth/authorize`: OAuth authorization flow (GET shows approval page, POST processes approval)
- `/api/oauth/token`: Exchange authorization code for bunker URL with PKCE
- `/api/oauth/poll?state={state}`: Poll for authorization code (iOS PWA pattern). Returns HTTP 200 with code when ready, HTTP 202 if pending, HTTP 404 if expired
- CORS: Permissive (any origin)

**User Management (UCAN Auth Required)**:
- `/api/user/oauth-authorizations`: List personal OAuth authorizations
- `/api/user/oauth-authorizations/:id`: Revoke authorization
- `/api/user/bunker`: Get personal NIP-46 bunker URL (legacy)
- `/api/user/staff-challenge/sign`: Synvya. Signs the staff challenge with the person's key for a session whose origin is in `STAFF_CHALLENGE_ORIGINS` (`api/src/api/http/staff_challenge.rs`)
- `/api/user/display-name`: Synvya. `GET` and `PUT` `{"display_name": string | null}`, the person's own display name (trimmed, 1 to 80 characters, no control characters; empty or `null` clears it). Every team-member list returns it as `display_name` beside `email` (`api/src/api/http/display_name.rs`). Not on the customer hostname: a buyer uses `/api/customer/display-name`

**Team Management (UCAN Auth Required)**:
- `/api/teams/*`: Team CRUD, member management, key management, policies
- Requires whitelist or team membership

### Environment Variables

Required (set in `.env` or docker-compose):
- `DATABASE_URL`: PostgreSQL connection string (e.g., `postgres://postgres:password@localhost/keycast`)
- `POSTGRES_PASSWORD`: PostgreSQL password (for docker-compose)
- `ALLOWED_ORIGINS`: Comma-separated CORS origins (e.g., `https://app.keycast.com,http://localhost:5173`)
- `SERVER_NSEC`: Server Nostr secret key for signing UCANs (hex 64 chars or nsec bech32). Generate with `openssl rand -hex 32`. Used for server-signed session tokens for users without personal keys yet.
- `DOMAIN`: Domain name for production deployment (docker-compose only)

Optional:
- `REDIS_URL`: Redis connection string for cluster coordination (required in production)
- `REDIS_KEY_PREFIX`: Optional prefix for all Redis keys (e.g., `keycast` → `keycast:oauth_poll:...`). Useful for multi-app GCP Memorystore deployments.
- `MASTER_KEY_PATH`: Path to master encryption key file (default: `./master.key`)
- `USE_GCP_KMS`: Use Google Cloud KMS instead of file-based encryption (default: `false`)
- `USE_VALKEY_IAM`: Enable GCP IAM authentication for Memorystore Valkey (default: `false`). When enabled, uses Workload Identity to obtain access tokens for Redis authentication. Tokens are cached and refreshed automatically before expiry.
- `BUNKER_RELAYS`: Comma-separated relay URLs for NIP-46 communication (required, no default)
- `RUST_LOG`: Log level configuration (default: `info`)
- `SQLX_POOL_SIZE`: Database connection pool size (should match Cloud Run concurrency, default: `50`)
- `VITE_ALLOWED_PUBKEYS`: Comma-separated pubkeys for whitelist access (web frontend)
- `ENABLE_EXAMPLES`: Enable `/examples` directory serving (default: `false`, set to `true` for development)
- `DISABLE_WEB_UI`: Disable the SvelteKit web frontend (default: `false`). When `true`, non-API requests return 404 or redirect to `WEB_UI_REDIRECT_URL`. Use for deployments (e.g. Synvya) where end users should not access a keycast personal UI. `/api/*`, `/.well-known/*`, `/health*`, `/verify-email` (plus the `/_app/*` static assets it needs), and the server-rendered `/api/oauth/authorize` approval page remain available.
- `WEB_UI_REDIRECT_URL`: When `DISABLE_WEB_UI=true`, redirect non-API requests to this URL (e.g. `https://synvya.com`). If unset, non-API requests return 404.
- `ALLOWED_TENANT_DOMAINS`: Comma-separated hostnames that may serve a tenant. Any other `Host` is refused with 400, including tenants already in the database. Required in `docker-compose.synvya.yml`. When unset, tenants are auto-provisioned from any well-formed `Host`.
- `CUSTOMER_TENANT_DOMAIN`: Hostname of the customer tenant (passwordless accounts). Created at startup. Customer accounts are off while it is unset.
- `CUSTOMER_TOKEN_EXPIRY_SECONDS`: Synvya. The customer tenant's session length (default `36000`, 10 hours): the sign-in session, the grant's token and the team grant's token. The owner tenant keeps `TOKEN_EXPIRY_SECONDS` (default 24 hours).
- `RATE_LIMIT_IP_PER_HOUR`: Requests per IP per hour on endpoints that send email or call KMS (default: `60`). Applies only where a load balancer sets `X-Forwarded-For`.
- `MAGIC_LINK_EMAIL_WINDOW_SECONDS`, `MAGIC_LINK_EMAIL_HOURLY_LIMIT`: The per-email limits on email sign-in links (defaults `60` and `5`). A local stack relaxes them (for example `0` and `1000`) so test buyers can sign in again and again. A value looser than the default refuses to start when `NODE_ENV` is `staging` or `production`.
- `STAFF_CHALLENGE_ORIGINS`: Synvya. Exact origins whose sessions may call `POST /api/user/staff-challenge/sign`, which signs Synvya Server's staff challenge (kind 27235, tags `challenge_id`, `nonce`, `person_pubkey`, `expires_at`, built by Keycast) with the person's own key, with no OAuth authorization for the origin. Unset signs nothing. An `http` entry refuses to start when `NODE_ENV` is `staging` or `production`, unless `ALLOW_LOCALHOST_ORIGINS=true` (staging, for a local app against staging); an `http` entry must name `localhost` or a host under `local.synvya.com`. See `docs/synvya/staff-challenge.md`.
- `SYNVYA_SERVER_DELETION_URL`: Synvya Server's endpoint for customer account deletions. Keycast POSTs the deleted pubkey, signed with NIP-98 using `SERVER_NSEC`, and retries until acknowledged. Notices wait in `customer_deletion_notices` while it is unset.
- `ALLOW_LOCALHOST_ORIGINS`: Trust any `http://localhost` origin for CORS (default: `false`). Development and staging only; never production.
- `PASSWORD_RESET_BASE_URL`: Base URL used when constructing password reset links in emails (default: `BASE_URL`). Set when the reset page is hosted on a different domain than `BASE_URL` — e.g. Synvya sets this to `https://account.synvya.com` in production and `https://account.staging.synvya.com` in staging, so the link points at the Synvya-hosted reset form that POSTs to keycast's `/api/auth/reset-password`.

Development (`.env` in `/web`):
- `VITE_ALLOWED_PUBKEYS`: Comma-separated pubkeys for dev access

## Nostr Protocol Integration

- Uses `nostr-sdk` crate (from git, specific revision) with NIP-04, NIP-44, NIP-46, NIP-49, NIP-59 support
- NIP-46 remote signing: Clients connect via bunker URLs (`bunker://<pubkey>?relay=<relay>&secret=<secret>`)
- HTTP RPC (`/api/nostr`): REST endpoint that mirrors NIP-46 methods for low-latency signing (uses UCAN auth)

## Deployment

Production runs on Google Cloud Run as service `keycast` with `min-instances=3` to ensure the NIP-46 signer runs continuously.

### Deploy to Production

```bash
bun run deploy  # or: pnpm run deploy:gcp
```

This runs Cloud Build which:
1. Builds Docker image
2. Pushes to Artifact Registry
3. Deploys to Cloud Run
4. Runs smoke tests

### Architecture

- **Service:** `keycast` (Cloud Run, us-central1)
- **URL:** https://login.divine.video
- **Database:** Cloud SQL PostgreSQL (`keycast-db-plus`) with PgBouncer connection pooling
- **Cache/Coordination:** Redis (Memorystore) for cluster hashring coordination
- **Secrets:** GCP Secret Manager

### View Logs

```bash
# View recent logs
pnpm run logs

# Stream logs continuously
pnpm run logs:watch

# Or via gcloud directly
gcloud logging read 'resource.type=cloud_run_revision AND resource.labels.service_name=keycast' \
  --limit=50 --project=openvine-co --format='value(jsonPayload.fields.message)'
```

## Notes

- All sensitive keys are encrypted at rest with AES-256-GCM
- Master encryption key must be generated before first run (`bun run key:generate`)
- Database migrations run automatically during Cloud Build deployment (except 0001 initial schema)
- For local development or manual runs, use `tools/run-migrations.sh`
- Signer daemon monitors database for new/removed authorizations and adjusts connections accordingly
- Build issues on low-memory VMs: Need 2GB+ RAM for Vite build; may require swap space or retries
- Cloud Run uses `concurrency=50` (registration uses async bcrypt queue, enabling higher concurrency)

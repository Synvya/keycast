# Keycast EC2 Deployment — v2.1

Deploy Keycast on EC2 using Docker Compose. This is Synvya-specific infrastructure.

This document describes Keycast only. The Server is a separate service deployed to ECS/Fargate and exposed on `server.*`.

## 1. Scope

This document covers:

- Keycast deployment on EC2
- PostgreSQL and Redis for Keycast
- ALB, WAF, and DNS for `auth.staging.synvya.com` and `auth.synvya.com`, and for the customer hostnames `b2b-auth.staging.synvya.com` and `b2b-auth.synvya.com`
- GitHub Actions deployment of Keycast-specific changes

This document does not cover:

- Server deployment
- reservation or catalog APIs
- public Nostr discovery caching

## 2. Problem Statement

Keycast currently runs on Google Cloud Run with GCP-managed dependencies. Synvya infrastructure is on AWS, so Keycast needs an AWS-native deployment with:

- AWS KMS instead of GCP KMS
- AWS SES instead of SendGrid
- AWS-hosted runtime and secret management

EC2 + Docker Compose remains the chosen Keycast deployment target for now.

## 3. Goals and Non-Goals

### 3.1 Goals

- deploy Keycast on EC2 using Docker Compose
- maintain staging and production isolation
- expose Keycast on `auth.staging.synvya.com` and `auth.synvya.com`
- use AWS KMS and AWS SES
- protect email-triggering endpoints from bot abuse via AWS WAF

### 3.2 Non-Goals

- does not co-host the Server
- does not front the Server behind `auth.*`
- does not move Keycast to ECS yet

## 4. Environments

| | Staging | Production |
|---|---|---|
| Domain | `auth.staging.synvya.com` | `auth.synvya.com` |
| Runtime | EC2 + Docker Compose | EC2 + Docker Compose |
| PostgreSQL | containerized | containerized |
| Redis | containerized | containerized |
| ALB | `synvya-staging-keycast` | `synvya-production-keycast-alb` |
| Target group | `synvya-staging-keycast` | `synvya-production-keycast-alb` |
| Secrets path | `synvya/staging/keycast/*` | `synvya/production/keycast/*` |
| KMS key alias | `alias/keycast-master-key` | `alias/synvya-production-keycast-masterkey` |
| WAF Web ACL | `CreatedByALB-synvya-staging-keycast` | `synvya-production-keycast-waf` |

## 5. Service Boundary

| Host | Service | Purpose |
|---|---|---|
| `auth.staging.synvya.com` | Keycast | staging auth + signing RPC |
| `auth.synvya.com` | Keycast | production auth + signing RPC |
| `server.staging.synvya.com` | Server | staging business API |
| `server.synvya.com` | Server | production business API |

Keycast owns:

- `/api/auth/*`
- `/api/nostr`
- OAuth and user-facing Keycast routes
- its own `/health`

Keycast does not own:

- `/api/reservations/*`
- `/api/catalog/*`

## 6. Target Architecture

```text
Internet
   |
   v
Route 53
   |
   v
Dedicated Keycast ALB per environment
  - `synvya-staging-keycast`
  - `synvya-production-keycast-alb`
  - HTTPS 443 with wildcard certificate
   |
   v
AWS WAF on the Keycast ALB
  - `CreatedByALB-synvya-staging-keycast`
  - `synvya-production-keycast-waf`
   |
   v
auth.staging.synvya.com / auth.synvya.com
b2b-auth.staging.synvya.com / b2b-auth.synvya.com
   |
   v
EC2 instance
  - keycast (port 3000)
  - postgres
  - redis
  - migration job (runs once on deploy)
```

The Server is a separate service on ECS/Fargate and is not part of this stack.

## 7. Docker Compose

Keycast compose includes:

- `postgres`
- `redis`
- `migrate`
- `keycast`

It should not include a server or event-processor container.

**The `keycast` service stops in 30 seconds** (`stop_grace_period: 30s`, set
2026-11-30 in `docker-compose.synvya.yml` and the local `docker-compose.yml`).
On SIGTERM Keycast drains the API for up to 15 s (`keycast/src/main.rs`);
Docker's default of 10 s killed it part way, so a deploy or a restart cut off
signings in flight. `docker compose stop keycast` logs `Graceful shutdown
complete` when the drain finishes.

## 8. ALB Configuration

### 8.1 Target Group

| Environment | ALB | Target Group | Port | Health Check |
|---|---|---|---|---|
| Staging | `synvya-staging-keycast` | `synvya-staging-keycast` | `3000` | `GET /health` |
| Production | `synvya-production-keycast-alb` | `synvya-production-keycast-alb` | `3000` | `GET /health` |

### 8.2 Listener Rules

In both environments, HTTP 80 redirects to HTTPS, and the HTTPS 443 listener has only its default rule, which forwards every hostname and path to the Keycast target group. Keycast refuses any hostname not in `ALLOWED_TENANT_DOMAINS`, so a new hostname needs a DNS record but no listener rule.

There is no `/api/events/*` routing in the Keycast stack anymore.

## 9. Secrets

Keycast secrets live under:

- `synvya/staging/keycast/*`
- `synvya/production/keycast/*`

| Secret name | Description |
|---|---|
| `privatekey` | Server Nostr secret key (hex or nsec bech32) |
| `postgres-password` | PostgreSQL password — alphanumeric only, no special characters |
| `allowed-pubkeys` | Comma-separated admin pubkeys for whitelist access |

Do not load Server-specific secrets in the Keycast deployment. IAM roles are scoped to `synvya/{env}/keycast/*` only.

## 10. WAF

Each environment has a dedicated AWS WAF Web ACL associated with its dedicated Keycast ALB.

| Web ACL | Associated ALB |
|---|---|
| `CreatedByALB-synvya-staging-keycast` | `synvya-staging-keycast` |
| `synvya-production-keycast-waf` | `synvya-production-keycast-alb` |

### Rules

The two environments have different rules. A web ACL covers every hostname on its load balancer, including the customer hostname.

**Production — rate-based rules** (10 requests per 1 minute per IP, action: Block):

| Rule | URI path | Protects |
|---|---|---|
| `rate-limit-register` | `/api/auth/register` | Verification email |
| `rate-limit-forgot-password` | `/api/auth/forgot-password` | Password reset email |
| `rate-limit-claim` | `/claim` | Account claim email |

**Staging — managed rule groups:**

- `AWSManagedRulesAmazonIpReputationList` — known bot and scanner IPs
- `AWSManagedRulesCommonRuleSet` — common web attacks, and request bodies over 8 KB
- `AWSManagedRulesKnownBadInputsRuleSet` — request patterns known to be malicious

Neither environment has a WAF rule for `/api/auth/magic-link`, which also sends email. Keycast's own rate limits apply to it.

### Notes

- WAF is managed manually in the AWS console, not via CI/CD
- Default action is **Allow** — only matched rules block
- To test WAF on staging without blocking yourself, temporarily set rules to **Count** mode, verify metrics, then switch back to **Block**

## 11. CI/CD

Keycast CI/CD remains Keycast-specific:

1. build and test Keycast
2. deploy Keycast to the matching EC2 environment: build the images, print `sqlx migrate info`, run the migrations with `docker compose run --rm migrate`, and only then recreate the `keycast` container. A failed migration prints its error in the job log and leaves the running Keycast in place
3. verify Keycast health: `/health` within 60 seconds, or the job prints `docker compose ps -a` and the last 200 lines of the Keycast log

This workflow should not build or deploy the Server.

## 12. Monitoring

Monitor:

- Keycast health
- auth latency
- signing latency
- EC2 system metrics
- Postgres and Redis health

Do not mix Server alarms into this deployment document.

## 13. Relationship to ECS

- Keycast remains on EC2 + Docker Compose for now
- the Server is already targeted at ECS/Fargate + ECR
- if Keycast later moves to ECS, that should be documented separately

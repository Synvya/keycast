// ABOUTME: Fresh confirmations for the buyer team routes that change members or roles (BSP-14)
// ABOUTME: A 428 with an emailed link, the confirm, renew and preview routes, and the check of
// ABOUTME: the request sent again

//! Synvya. Store API contract §14.2, §14.3, §14.5 and §14.6 in the Synvya docs repo.
//!
//! A route that needs a confirmation calls [`require_confirmation`] once its caller is known to
//! be allowed to make the change. Without a usable confirmation it answers 428
//! `confirmation_required` and emails the acting member a link. The member opens the link in the
//! buyer app, which calls [`confirm`] with the member's session, then sends the same request again
//! with `X-Synvya-Confirmation: <confirmation_id>`. The confirmation is bound to the method, path
//! and body of that one request, expires 10 minutes after it is made, and is used once. A member
//! whose link expired asks [`renew`] for a new one bound to the same change. Before sign-in, the
//! page reads [`preview`] with no session: the action, the member's email masked, and whether
//! the link is open, used or expired.

use super::auth::app_url_is_allowed;
use super::routes::AuthState;
use crate::api::error::{ApiError, ApiResult};
use crate::api::tenant::TenantExtractor;
use crate::email_service::{EmailSender, EmailService};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use keycast_core::repositories::UserRepository;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

/// The header that carries a confirmation id on the request sent again.
pub const CONFIRMATION_HEADER: &str = "x-synvya-confirmation";
/// How long a confirmation lasts, from the 428 to the request sent again.
const LIFETIME_MINUTES: i64 = 10;
/// The longest confirmation id or token looked up; anything longer is not one.
const MAX_ID_LENGTH: usize = 128;

/// A change that needs a confirmation: who asks, what it is, and the request it is bound to.
pub struct ConfirmedChange<'a> {
    pub tenant_id: i64,
    pub member_pubkey: &'a str,
    /// The stored action name, such as `team_invite`. The email names it with [`what_for`].
    pub action: &'static str,
    pub method: &'a str,
    /// The path without its query.
    pub path: &'a str,
    pub body: &'a [u8],
}

/// SHA-256 of `METHOD \n path \n body`, in hex: what binds a confirmation to one request.
pub fn request_digest(method: &str, path: &str, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.to_uppercase().as_bytes());
    hasher.update(b"\n");
    hasher.update(path.as_bytes());
    hasher.update(b"\n");
    hasher.update(body);
    hex::encode(hasher.finalize())
}

/// The change in a few words for the email, from its stored action. A renewed link uses the
/// same words as the first.
pub fn what_for(action: &str) -> &'static str {
    match action {
        "team_invite" => "invite a team member",
        "team_role" => "change a team member's role",
        "team_remove" => "remove a team member",
        _ => "make a change to your buyer account",
    }
}

/// SHA-256 of a link token, in hex. The table keeps only this.
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

fn error_body(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "error": message, "code": code }))).into_response()
}

/// The origin the link opens on: the request's `Origin` when Keycast allows it, otherwise the
/// first entry of `ALLOWED_ORIGINS`.
fn link_origin(headers: &HeaderMap) -> Option<String> {
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if app_url_is_allowed(origin) {
            return Some(origin.trim_end_matches('/').to_string());
        }
    }
    std::env::var("ALLOWED_ORIGINS").ok().and_then(|list| {
        list.split(',')
            .map(|entry| entry.trim().trim_end_matches('/'))
            .find(|entry| !entry.is_empty())
            .map(str::to_string)
    })
}

/// `None` when an open confirmation of this member for exactly this change is confirmed; it is
/// now spent. An open one that is not confirmed yet is answered again, with no new email, so a
/// page that sends the held change again keeps the id whose link the member has. Only with no
/// open confirmation is a new one made and its link emailed. Store API contract §14.3.
pub async fn require_confirmation(
    pool: &PgPool,
    headers: &HeaderMap,
    change: &ConfirmedChange<'_>,
) -> ApiResult<Option<Response>> {
    let digest = request_digest(change.method, change.path, change.body);
    let named = headers
        .get(CONFIRMATION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|id| !id.is_empty() && id.len() <= MAX_ID_LENGTH)
        .unwrap_or("");

    // Spend a confirmed, unspent, unexpired row of this member for this request: the one the
    // header names when it is one of them, otherwise the first confirmed.
    let spent: Option<String> = sqlx::query_scalar(
        "UPDATE fresh_confirmations SET spent_at = NOW()
         WHERE id = (
             SELECT id FROM fresh_confirmations
              WHERE tenant_id = $1 AND member_pubkey = $2 AND action = $3 AND digest = $4
                AND confirmed_at IS NOT NULL AND spent_at IS NULL AND expires_at > NOW()
              ORDER BY (id = $5) DESC, confirmed_at
              LIMIT 1
              FOR UPDATE SKIP LOCKED
         ) AND spent_at IS NULL
         RETURNING id",
    )
    .bind(change.tenant_id)
    .bind(change.member_pubkey)
    .bind(change.action)
    .bind(&digest)
    .bind(named)
    .fetch_optional(pool)
    .await?;
    if spent.is_some() {
        return Ok(None);
    }

    let open: Option<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, expires_at FROM fresh_confirmations
          WHERE tenant_id = $1 AND member_pubkey = $2 AND action = $3 AND digest = $4
            AND confirmed_at IS NULL AND spent_at IS NULL AND expires_at > NOW()
          ORDER BY created_at
          LIMIT 1",
    )
    .bind(change.tenant_id)
    .bind(change.member_pubkey)
    .bind(change.action)
    .bind(&digest)
    .fetch_optional(pool)
    .await?;

    let (id, expires_at) = match open {
        Some((id, expires_at)) => {
            tracing::info!(
                event = "fresh_confirmation_reused",
                tenant_id = change.tenant_id,
                action = change.action,
                confirmation_id = %id,
                "Fresh confirmation still open; no new email"
            );
            (id, expires_at)
        }
        None => {
            let (id, token, expires_at) = insert_confirmation(
                pool,
                change.tenant_id,
                change.member_pubkey,
                change.action,
                &digest,
            )
            .await?;
            send_link(pool, headers, change, &token).await;
            tracing::info!(
                event = "fresh_confirmation_required",
                tenant_id = change.tenant_id,
                action = change.action,
                confirmation_id = %id,
                "Fresh confirmation required"
            );
            (id, expires_at)
        }
    };

    Ok(Some(
        (
            StatusCode::PRECONDITION_REQUIRED,
            Json(json!({
                "error": "Confirm this change from the link sent to your email",
                "code": "confirmation_required",
                "confirmation_id": id,
                "expires_at": expires_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            })),
        )
            .into_response(),
    ))
}

/// A new confirmation row with a fresh id and link token: `(id, token, expires_at)`.
async fn insert_confirmation(
    pool: &PgPool,
    tenant_id: i64,
    member_pubkey: &str,
    action: &str,
    digest: &str,
) -> ApiResult<(String, String, DateTime<Utc>)> {
    let id = random_hex(16);
    let token = random_hex(32);
    let expires_at = Utc::now() + Duration::minutes(LIFETIME_MINUTES);
    sqlx::query(
        "INSERT INTO fresh_confirmations
           (id, tenant_id, member_pubkey, action, digest, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(tenant_id)
    .bind(member_pubkey)
    .bind(action)
    .bind(digest)
    .bind(token_hash(&token))
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok((id, token, expires_at))
}

/// The link the member opens: `<origin>/confirm/keycast/<token>`, or `None` with no origin.
fn confirmation_link(headers: &HeaderMap, token: &str) -> Option<String> {
    let link = link_origin(headers).map(|origin| format!("{origin}/confirm/keycast/{token}"));
    if link.is_none() {
        tracing::error!("Fresh confirmation: no allowed origin to build the link on");
    }
    link
}

/// Email the link to the acting member, in the background. A failure is logged: the member can
/// send the request again for a new link.
async fn send_link(pool: &PgPool, headers: &HeaderMap, change: &ConfirmedChange<'_>, token: &str) {
    let Some(link) = confirmation_link(headers, token) else {
        return;
    };
    let email = match UserRepository::new(pool.clone())
        .get_email(change.member_pubkey, change.tenant_id)
        .await
    {
        Ok(email) => email,
        Err(e) => {
            tracing::warn!(
                "Fresh confirmation: the member has no email to send to: {}",
                e
            );
            return;
        }
    };
    let what = what_for(change.action);
    tokio::spawn(async move {
        match EmailService::new().await {
            Ok(service) => {
                if let Err(e) = service
                    .sender()
                    .send_confirmation_email(&email, &link, what)
                    .await
                {
                    tracing::error!("Fresh confirmation email failed: {}", e);
                }
            }
            Err(e) => tracing::error!("Failed to create email service: {}", e),
        }
    });
}

/// POST /api/customer/confirmations/{token} - the member who asked for a change confirms it with
/// their own session. Another member's session, no session and an unknown token are all 404, so
/// a token proves nothing to anyone else. A used or expired token is 410.
pub async fn confirm(
    tenant: TenantExtractor,
    State(auth_state): State<AuthState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    if !tenant.0.is_customer_tenant() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;
    let not_found = || error_body(StatusCode::NOT_FOUND, "not_found", "Confirmation not found");
    let expired = || {
        error_body(
            StatusCode::GONE,
            "confirmation_expired",
            "This confirmation was used or has expired",
        )
    };

    let Some(pubkey) = session_member(&headers, tenant_id).await else {
        return Ok(not_found());
    };
    if token.is_empty() || token.len() > MAX_ID_LENGTH {
        return Ok(not_found());
    }

    type Row = (String, String, String, DateTime<Utc>, Option<DateTime<Utc>>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, member_pubkey, action, expires_at, confirmed_at
         FROM fresh_confirmations WHERE token_hash = $1 AND tenant_id = $2",
    )
    .bind(token_hash(&token))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    let Some((id, member, action, expires_at, confirmed_at)) = row else {
        return Ok(not_found());
    };
    if member.trim() != pubkey {
        return Ok(not_found());
    }
    if confirmed_at.is_some() || expires_at <= Utc::now() {
        return Ok(expired());
    }

    let confirmed: Option<DateTime<Utc>> = sqlx::query_scalar(
        "UPDATE fresh_confirmations SET confirmed_at = NOW()
         WHERE id = $1 AND confirmed_at IS NULL AND expires_at > NOW()
         RETURNING confirmed_at",
    )
    .bind(&id)
    .fetch_optional(pool)
    .await?;
    let Some(confirmed_at) = confirmed else {
        return Ok(expired());
    };

    Ok(Json(json!({
        "confirmation_id": id,
        "action": action,
        "confirmed_at": confirmed_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    }))
    .into_response())
}

/// The pubkey of the request's Bearer session on this tenant, or `None`.
async fn session_member(headers: &HeaderMap, tenant_id: i64) -> Option<String> {
    let session = headers.get("Authorization")?.to_str().ok()?;
    let (pubkey, _, _, _) = crate::ucan_auth::validate_ucan_token(session, tenant_id)
        .await
        .ok()?;
    Some(pubkey)
}

/// Why a renewal is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum RenewRefusal {
    /// An unknown token, or another member's: 404 `not_found`.
    NotFound,
    /// The link still works: 409 `confirmation_unexpired`. The member uses it instead.
    Unexpired,
    /// The link was used, expired or not: 409 `confirmation_used`. The change it confirmed is
    /// spent; a new change asks for a new confirmation.
    Used,
}

/// The new confirmation a renewal makes.
#[derive(Debug)]
pub struct Renewed {
    pub confirmation_id: String,
    pub expires_at: DateTime<Utc>,
}

/// A new confirmation for the expired link `token`, bound to the same change: the same tenant,
/// member, action and request digest. Its link is mailed with `sender`, as the first was. The
/// expired row is left as it is, so only the new confirmation can be used.
pub async fn renew_confirmation(
    pool: &PgPool,
    sender: &dyn EmailSender,
    headers: &HeaderMap,
    tenant_id: i64,
    member_pubkey: &str,
    token: &str,
) -> ApiResult<Result<Renewed, RenewRefusal>> {
    type Row = (String, String, String, DateTime<Utc>, Option<DateTime<Utc>>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT member_pubkey, action, digest, expires_at, confirmed_at
         FROM fresh_confirmations WHERE token_hash = $1 AND tenant_id = $2",
    )
    .bind(token_hash(token))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    let Some((member, action, digest, expires_at, confirmed_at)) = row else {
        return Ok(Err(RenewRefusal::NotFound));
    };
    if member.trim() != member_pubkey {
        return Ok(Err(RenewRefusal::NotFound));
    }
    // Used wins over expired: a used link is spent whatever its age.
    if confirmed_at.is_some() {
        return Ok(Err(RenewRefusal::Used));
    }
    if expires_at > Utc::now() {
        return Ok(Err(RenewRefusal::Unexpired));
    }

    // Each renewal sends an email, so it counts as the other email routes do.
    let email = UserRepository::new(pool.clone())
        .get_email(member_pubkey, tenant_id)
        .await?;
    let redis = crate::rate_limit::shared_redis();
    if !crate::rate_limit::allow_request(
        redis,
        "confirmation_renew",
        tenant_id,
        headers,
        Some(&email),
    )
    .await
    {
        return Err(ApiError::TooManyRequests);
    }

    let (id, new_token, expires_at) =
        insert_confirmation(pool, tenant_id, member_pubkey, &action, digest.trim()).await?;
    if let Some(link) = confirmation_link(headers, &new_token) {
        if let Err(e) = sender
            .send_confirmation_email(&email, &link, what_for(&action))
            .await
        {
            tracing::error!("Fresh confirmation email failed: {}", e);
        }
    }
    tracing::info!(
        event = "fresh_confirmation_renewed",
        tenant_id,
        action = %action,
        confirmation_id = %id,
        "Fresh confirmation renewed"
    );

    Ok(Ok(Renewed {
        confirmation_id: id,
        expires_at,
    }))
}

/// POST /api/customer/confirmations/{token}/renew - the member whose link expired asks for a new
/// one with their own session. 201 with the new confirmation, 404 as [`confirm`] answers it, 409
/// while the link still works or once it was used.
pub async fn renew(
    tenant: TenantExtractor,
    State(auth_state): State<AuthState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    if !tenant.0.is_customer_tenant() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let tenant_id = tenant.0.id;
    let not_found = || error_body(StatusCode::NOT_FOUND, "not_found", "Confirmation not found");
    let Some(pubkey) = session_member(&headers, tenant_id).await else {
        return Ok(not_found());
    };
    if token.is_empty() || token.len() > MAX_ID_LENGTH {
        return Ok(not_found());
    }

    let service = EmailService::new().await.map_err(ApiError::internal)?;
    let renewed = renew_confirmation(
        &auth_state.state.db,
        service.sender(),
        &headers,
        tenant_id,
        &pubkey,
        &token,
    )
    .await?;
    Ok(match renewed {
        Ok(renewed) => (
            StatusCode::CREATED,
            Json(json!({
                "confirmation_id": renewed.confirmation_id,
                "expires_at": renewed
                    .expires_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            })),
        )
            .into_response(),
        Err(RenewRefusal::NotFound) => not_found(),
        Err(RenewRefusal::Unexpired) => error_body(
            StatusCode::CONFLICT,
            "confirmation_unexpired",
            "This confirmation has not expired; use the link already sent",
        ),
        Err(RenewRefusal::Used) => error_body(
            StatusCode::CONFLICT,
            "confirmation_used",
            "This confirmation was already used",
        ),
    })
}

/// An email with only the first letter of its local part shown: `e***@example.com`. The whole
/// domain stays, so the reader can tell which of their addresses to sign in with.
pub fn mask_email(email: &str) -> String {
    let email = email.trim();
    match email.rsplit_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().map(String::from).unwrap_or_default();
            format!("{first}***@{domain}")
        }
        None => "***".to_string(),
    }
}

/// Where a confirmation link stands. Used wins over expired, as at renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Open,
    Used,
    Expired,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkState::Open => "open",
            LinkState::Used => "used",
            LinkState::Expired => "expired",
        }
    }
}

/// What a confirmation link is, read before sign-in.
#[derive(Debug)]
pub struct Preview {
    pub action: String,
    pub member_email: String,
    pub state: LinkState,
    pub expires_at: DateTime<Utc>,
}

/// The preview of the link `token` on this tenant, or `None` for an unknown token or a member
/// with no email. It only reads: the row is not confirmed, spent or renewed.
pub async fn preview_confirmation(
    pool: &PgPool,
    tenant_id: i64,
    token: &str,
) -> ApiResult<Option<Preview>> {
    if token.is_empty() || token.len() > MAX_ID_LENGTH {
        return Ok(None);
    }
    type Row = (String, String, DateTime<Utc>, Option<DateTime<Utc>>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT member_pubkey, action, expires_at, confirmed_at
         FROM fresh_confirmations WHERE token_hash = $1 AND tenant_id = $2",
    )
    .bind(token_hash(token))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    let Some((member, action, expires_at, confirmed_at)) = row else {
        return Ok(None);
    };
    let email = match UserRepository::new(pool.clone())
        .get_email(member.trim(), tenant_id)
        .await
    {
        Ok(email) if !email.trim().is_empty() => email,
        Ok(_) => return Ok(None),
        Err(e) => {
            tracing::warn!("Confirmation preview: no email for the member: {}", e);
            return Ok(None);
        }
    };
    let state = if confirmed_at.is_some() {
        LinkState::Used
    } else if expires_at <= Utc::now() {
        LinkState::Expired
    } else {
        LinkState::Open
    };
    Ok(Some(Preview {
        action,
        member_email: mask_email(&email),
        state,
        expires_at,
    }))
}

/// GET /api/customer/confirmations/{token}/preview - what a confirmation link is, read by the
/// page before the member signs in. No session. 200 with the action, the member's email masked,
/// the state and the expiry; 404 `not_found` for an unknown token. Counts against the per-IP
/// limit before the lookup, so a refusal says nothing about the token.
pub async fn preview(
    tenant: TenantExtractor,
    State(auth_state): State<AuthState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    if !tenant.0.is_customer_tenant() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let tenant_id = tenant.0.id;
    let redis = crate::rate_limit::shared_redis();
    if !crate::rate_limit::allow_request(redis, "confirmation_preview", tenant_id, &headers, None)
        .await
    {
        return Ok(error_body(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests. Please try again later.",
        ));
    }
    let Some(preview) = preview_confirmation(&auth_state.state.db, tenant_id, &token).await? else {
        return Ok(error_body(
            StatusCode::NOT_FOUND,
            "not_found",
            "Confirmation not found",
        ));
    };
    Ok(Json(json!({
        "action": preview.action,
        "member_email": preview.member_email,
        "state": preview.state.as_str(),
        "expires_at": preview
            .expires_at
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    }))
    .into_response())
}

/// Shorthand for the routes: the request's body parsed as JSON, or a 400.
pub fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|e| ApiError::bad_request(format!("Invalid body: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_binds_method_path_and_body() {
        let base = request_digest("POST", "/api/customer/teams/role", b"{\"role\":\"viewer\"}");
        assert_eq!(base.len(), 64);
        assert_eq!(
            base,
            request_digest("post", "/api/customer/teams/role", b"{\"role\":\"viewer\"}")
        );
        assert_ne!(
            base,
            request_digest(
                "POST",
                "/api/customer/teams/remove",
                b"{\"role\":\"viewer\"}"
            )
        );
        assert_ne!(
            base,
            request_digest("POST", "/api/customer/teams/role", b"{\"role\":\"admin\"}")
        );
    }

    #[test]
    fn a_masked_email_keeps_the_first_letter_and_the_domain() {
        assert_eq!(
            mask_email("elena@wildflour.invalid"),
            "e***@wildflour.invalid"
        );
        assert_eq!(mask_email(" x@a.example "), "x***@a.example");
        assert_eq!(mask_email("@a.example"), "***@a.example");
        assert_eq!(mask_email("not-an-email"), "***");
        assert_eq!(mask_email("é.lan@ex.example"), "é***@ex.example");
    }

    #[test]
    fn a_token_is_kept_as_its_sha256() {
        assert_eq!(
            token_hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

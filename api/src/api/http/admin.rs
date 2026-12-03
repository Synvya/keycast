// ABOUTME: Admin endpoints for preloaded accounts, claim token generation, and support admin management
// ABOUTME: Used for Vine import and support workflows

use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration, Utc};
use nostr_sdk::{FromBech32, Keys};
use serde::{Deserialize, Serialize};

use secrecy::ExposeSecret;

use super::routes::AuthState;
use super::teams::forget_revoked_bunkers;
use crate::api::error::{ApiError, ApiResult};
use crate::api::extractors::UcanAuth;
use crate::handlers::http_rpc_handler::invalidate_handlers_for_bunker;
use crate::state::{get_key_manager, get_secret_pool};
use keycast_core::bunker_key::derive_bunker_keys;
use keycast_core::metrics::METRICS;
use keycast_core::repositories::{add_member_logged, remove_member_logged, OwnerTeamEvent};
use keycast_core::repositories::{
    AuthorizationRepository, ClaimTokenRepository, OAuthAuthorizationRepository, PolicyRepository,
    RestaurantKeySummary, StoredKeyRepository, TeamRepository, TeamSearchResult, UserRepository,
};
use keycast_core::repositories::{CustomerAppOrigin, CustomerAppOriginRepository, MerchantRemoval};
use keycast_core::types::authorization::Authorization;
use keycast_core::types::claim_token::generate_claim_token;

/// Admin token expiry in days (30 days for long-lived admin tokens)
const ADMIN_TOKEN_EXPIRY_DAYS: i64 = 30;

/// Preloaded user signing token expiry in days
const PRELOAD_TOKEN_EXPIRY_DAYS: i64 = 30;

/// Redis key for the support admins set
pub const SUPPORT_ADMINS_KEY: &str = "support_admins";

/// Default expiry for support-issued authorizations (§8.2 of support-users.md).
const DEFAULT_SUPPORT_AUTH_EXPIRY_HOURS: i64 = 24;

/// Server-enforced ceiling on support-issued authorization lifetime.
const MAX_SUPPORT_AUTH_EXPIRY_HOURS: i64 = 24 * 7;

/// Full admin: has admin_role == "full" in UCAN, or pubkey in ALLOWED_PUBKEYS whitelist.
/// Full admins can access all admin endpoints including token generation and user preloading.
pub fn is_full_admin(auth: &UcanAuth) -> bool {
    if auth.admin_role.as_deref() == Some("full") {
        return true;
    }
    // Backwards compat: existing tokens without admin_role that have pubkey in whitelist
    if let Ok(allowed_pubkeys) = std::env::var("ALLOWED_PUBKEYS") {
        if !allowed_pubkeys.is_empty() {
            let allowed: Vec<&str> = allowed_pubkeys.split(',').map(|s| s.trim()).collect();
            if allowed.contains(&auth.pubkey.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Support admin or above: pubkey is in Redis support_admins set, or a full admin.
/// Support admins can access user lookup and read-only support tools.
pub async fn is_support_admin(auth: &UcanAuth) -> bool {
    if is_full_admin(auth) {
        return true;
    }
    if auth.admin_role.as_deref() == Some("support") {
        return true;
    }
    // Check Redis
    if let Ok(state) = crate::state::get_keycast_state() {
        if let Some(redis) = &state.redis {
            match redis.sismember(SUPPORT_ADMINS_KEY, &auth.pubkey).await {
                Ok(true) => return true,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!("Redis SISMEMBER failed for support admin check: {}", e);
                }
            }
        }
    }
    false
}

/// Determine the admin role string for a user (for status response).
async fn admin_role_for(auth: &UcanAuth) -> Option<&str> {
    if is_full_admin(auth) {
        Some("full")
    } else if is_support_admin(auth).await {
        Some("support")
    } else {
        None
    }
}

/// Get server keys from SERVER_NSEC environment variable
fn get_server_keys() -> Result<Keys, ApiError> {
    let server_nsec = std::env::var("SERVER_NSEC")
        .map_err(|_| ApiError::Internal("SERVER_NSEC not configured".to_string()))?;
    Keys::parse(&server_nsec).map_err(|e| ApiError::Internal(format!("Invalid SERVER_NSEC: {}", e)))
}

// ============================================================================
// GET /api/admin/status - Check if current user is admin
// ============================================================================

#[derive(Debug, Serialize)]
pub struct AdminStatusResponse {
    pub is_admin: bool,
    /// "full", "support", or null
    pub role: Option<String>,
}

/// Check if the current user has admin privileges.
/// Returns { is_admin: true/false, role: "full"|"support"|null }.
pub async fn get_admin_status(
    _tenant: crate::api::tenant::TenantExtractor,
    auth: UcanAuth,
) -> ApiResult<Json<AdminStatusResponse>> {
    let role = admin_role_for(&auth).await;
    Ok(Json(AdminStatusResponse {
        is_admin: role.is_some(),
        role: role.map(String::from),
    }))
}

// ============================================================================
// GET /api/admin/token - Generate admin API token
// ============================================================================

#[derive(Debug, Serialize)]
pub struct AdminTokenResponse {
    pub token: String,
    pub expires_at: String,
}

/// Generate a long-lived admin API token for use in scripts.
/// Requires the user to be logged in and be in the ALLOWED_PUBKEYS whitelist.
pub async fn get_admin_token(
    tenant: crate::api::tenant::TenantExtractor,
    auth: UcanAuth,
) -> ApiResult<Json<AdminTokenResponse>> {
    let tenant_id = tenant.0.id;

    if !is_full_admin(&auth) {
        tracing::warn!(
            "Admin token request denied for pubkey: {}",
            &auth.pubkey[..8]
        );
        return Err(ApiError::forbidden("Admin access required"));
    }

    let server_keys = get_server_keys()?;
    let user_pubkey = nostr_sdk::PublicKey::from_hex(&auth.pubkey)
        .map_err(|e| ApiError::bad_request(format!("Invalid pubkey: {}", e)))?;

    let token = generate_admin_ucan(&user_pubkey, tenant_id, &server_keys).await?;
    let expires_at = Utc::now() + Duration::days(ADMIN_TOKEN_EXPIRY_DAYS);

    tracing::info!("Admin token generated for pubkey: {}", &auth.pubkey[..8]);

    Ok(Json(AdminTokenResponse {
        token,
        expires_at: expires_at.to_rfc3339(),
    }))
}

/// Generate admin UCAN token (server-signed, for admin's pubkey)
async fn generate_admin_ucan(
    admin_pubkey: &nostr_sdk::PublicKey,
    tenant_id: i64,
    server_keys: &Keys,
) -> Result<String, ApiError> {
    use crate::ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial};
    use serde_json::json;
    use ucan::builder::UcanBuilder;

    let server_key_material = NostrKeyMaterial::from_keys(server_keys.clone());
    let admin_did = nostr_pubkey_to_did(admin_pubkey);

    let facts = json!({
        "tenant_id": tenant_id,
        "redirect_origin": "admin",
        "admin": true,
        "admin_role": "full",
    });

    let expiry_seconds = ADMIN_TOKEN_EXPIRY_DAYS * 24 * 3600;

    let ucan = UcanBuilder::default()
        .issued_by(&server_key_material)
        .for_audience(&admin_did)
        .with_lifetime(expiry_seconds as u64)
        .with_fact(facts)
        .build()
        .map_err(|e| ApiError::Internal(format!("Failed to build UCAN: {}", e)))?
        .sign()
        .await
        .map_err(|e| ApiError::Internal(format!("Failed to sign UCAN: {}", e)))?;

    ucan.encode()
        .map_err(|e| ApiError::Internal(format!("Failed to encode UCAN: {}", e)))
}

// ============================================================================
// POST /api/admin/preload-user - Create preloaded user
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct PreloadUserRequest {
    pub vine_id: String,
    pub username: String,
    pub display_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PreloadUserResponse {
    pub pubkey: String,
    pub token: String,
}

/// Create a preloaded user and return a signing token.
/// Requires admin authentication (server-signed UCAN with admin in whitelist).
pub async fn preload_user(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Json(req): Json<PreloadUserRequest>,
) -> ApiResult<Json<PreloadUserResponse>> {
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;
    let key_manager = auth_state.state.key_manager.as_ref();

    if !is_full_admin(&auth) {
        tracing::warn!(
            "Preload user request denied for pubkey: {}",
            &auth.pubkey[..8]
        );
        return Err(ApiError::forbidden("Admin access required"));
    }

    let server_keys = get_server_keys()?;

    // Check if vine_id already exists (idempotent)
    let user_repo = UserRepository::new(pool.clone());
    if let Some(existing_pubkey) = user_repo
        .find_pubkey_by_vine_id(&req.vine_id, tenant_id)
        .await?
    {
        let existing_user_pubkey = nostr_sdk::PublicKey::from_hex(&existing_pubkey)
            .map_err(|e| ApiError::Internal(format!("Invalid stored pubkey: {}", e)))?;

        let token =
            generate_preload_ucan(&existing_user_pubkey, tenant_id, &server_keys, &auth.pubkey)
                .await?;

        tracing::info!(
            "Returning existing preloaded user for vine_id '{}': {}",
            req.vine_id,
            &existing_pubkey[..8]
        );

        return Ok(Json(PreloadUserResponse {
            pubkey: existing_pubkey,
            token,
        }));
    }

    // Check if username already exists (different vine_id but same username)
    if user_repo
        .find_pubkey_by_username(&req.username, tenant_id)
        .await?
        .is_some()
    {
        return Err(ApiError::conflict(format!(
            "User with username {} already exists",
            req.username
        )));
    }

    // Generate new keypair
    let keys = Keys::generate();
    let pubkey = keys.public_key();
    let pubkey_hex = pubkey.to_hex();

    // Encrypt secret key
    let secret_bytes = keys.secret_key().to_secret_bytes();
    let encrypted_secret = key_manager
        .encrypt(&secret_bytes)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed to encrypt secret: {}", e)))?;

    // Create preloaded user
    user_repo
        .create_preloaded_user(
            &pubkey_hex,
            tenant_id,
            &req.vine_id,
            &req.username,
            req.display_name.as_deref(),
            &encrypted_secret,
        )
        .await?;

    // Claim username on divine-name-server (best-effort, don't fail preload)
    if crate::divine_names::is_enabled() {
        match crate::divine_names::claim_username(&keys, &req.username, None).await {
            Ok(response) if response.ok => {
                tracing::info!("Username '{}' claimed on divine-name-server", req.username);
            }
            Ok(response) => {
                tracing::warn!(
                    "Username '{}' claim failed: {}",
                    req.username,
                    response.error.unwrap_or_default()
                );
            }
            Err(e) => {
                tracing::warn!("divine-name-server error for '{}': {}", req.username, e);
            }
        }
    }

    let token = generate_preload_ucan(&pubkey, tenant_id, &server_keys, &auth.pubkey).await?;

    tracing::info!(
        "Preloaded user created: vine_id={}, username={}, pubkey={}",
        req.vine_id,
        req.username,
        &pubkey_hex[..8]
    );

    Ok(Json(PreloadUserResponse {
        pubkey: pubkey_hex,
        token,
    }))
}

// ============================================================================
// POST /api/admin/user-token - Get signing token for existing preloaded user
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct UserTokenRequest {
    pub pubkey: String,
}

#[derive(Debug, Serialize)]
pub struct UserTokenResponse {
    pub token: String,
}

/// Get a signing token for an existing preloaded (unclaimed) user.
/// Requires admin authentication. Only works for users who have not claimed their account.
pub async fn get_user_token(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Json(req): Json<UserTokenRequest>,
) -> ApiResult<Json<UserTokenResponse>> {
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    if !is_full_admin(&auth) {
        tracing::warn!(
            "User token request denied for pubkey: {}",
            &auth.pubkey[..8]
        );
        return Err(ApiError::forbidden("Admin access required"));
    }

    let user_pubkey = nostr_sdk::PublicKey::from_hex(&req.pubkey)
        .map_err(|e| ApiError::bad_request(format!("Invalid pubkey: {}", e)))?;

    // Check user exists and is unclaimed
    let user_repo = UserRepository::new(pool.clone());
    let is_unclaimed = user_repo.is_unclaimed(&req.pubkey, tenant_id).await?;

    match is_unclaimed {
        None => {
            return Err(ApiError::not_found(format!(
                "User with pubkey {} not found",
                &req.pubkey[..8]
            )));
        }
        Some(false) => {
            return Err(ApiError::forbidden(
                "Cannot generate token for claimed user",
            ));
        }
        Some(true) => {} // User exists and is unclaimed, proceed
    }

    let server_keys = get_server_keys()?;
    let token = generate_preload_ucan(&user_pubkey, tenant_id, &server_keys, &auth.pubkey).await?;

    tracing::info!(
        "User token generated for pubkey: {} by admin: {}",
        &req.pubkey[..8],
        &auth.pubkey[..8]
    );

    Ok(Json(UserTokenResponse { token }))
}

/// Generate UCAN for preloaded user signing (server-signed, for user's pubkey)
async fn generate_preload_ucan(
    user_pubkey: &nostr_sdk::PublicKey,
    tenant_id: i64,
    server_keys: &Keys,
    admin_pubkey_hex: &str,
) -> Result<String, ApiError> {
    use crate::ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial};
    use serde_json::json;
    use ucan::builder::UcanBuilder;

    let server_key_material = NostrKeyMaterial::from_keys(server_keys.clone());
    let user_did = nostr_pubkey_to_did(user_pubkey);

    // No bunker_pubkey = preloaded user mode (detected in nostr_rpc.rs)
    let facts = json!({
        "tenant_id": tenant_id,
        "redirect_origin": "preload",
        "issued_by_admin": admin_pubkey_hex,
    });

    let expiry_seconds = PRELOAD_TOKEN_EXPIRY_DAYS * 24 * 3600;

    let ucan = UcanBuilder::default()
        .issued_by(&server_key_material)
        .for_audience(&user_did)
        .with_lifetime(expiry_seconds as u64)
        .with_fact(facts)
        .build()
        .map_err(|e| ApiError::Internal(format!("Failed to build UCAN: {}", e)))?
        .sign()
        .await
        .map_err(|e| ApiError::Internal(format!("Failed to sign UCAN: {}", e)))?;

    ucan.encode()
        .map_err(|e| ApiError::Internal(format!("Failed to encode UCAN: {}", e)))
}

// ============================================================================
// POST /api/admin/claim-tokens - Generate claim link
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct CreateClaimTokenRequest {
    pub vine_id: String,
}

#[derive(Debug, Serialize)]
pub struct CreateClaimTokenResponse {
    pub claim_url: String,
    pub expires_at: String,
}

// ============================================================================
// GET /api/admin/claim-tokens?pubkey=... - Check existing valid claim token
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct GetClaimTokenQuery {
    pub pubkey: String,
}

#[derive(Debug, Serialize)]
pub struct GetClaimTokenResponse {
    pub has_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

pub async fn get_claim_token(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    axum::extract::Query(query): axum::extract::Query<GetClaimTokenQuery>,
) -> ApiResult<Json<GetClaimTokenResponse>> {
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Admin access required"));
    }

    let claim_token_repo = ClaimTokenRepository::new(pool.clone());
    let token = claim_token_repo
        .find_valid_by_user_pubkey(&query.pubkey, tenant_id)
        .await?;

    match token {
        Some(ct) => {
            let app_url =
                std::env::var("APP_URL").unwrap_or_else(|_| "http://localhost:3000".to_string());
            let claim_url = format!("{}/api/claim?token={}", app_url, ct.token);

            Ok(Json(GetClaimTokenResponse {
                has_token: true,
                claim_url: Some(claim_url),
                expires_at: Some(ct.expires_at.to_rfc3339()),
            }))
        }
        None => Ok(Json(GetClaimTokenResponse {
            has_token: false,
            claim_url: None,
            expires_at: None,
        })),
    }
}

/// Generate a claim link for a preloaded user.
/// Requires support admin or above.
pub async fn create_claim_token(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Json(req): Json<CreateClaimTokenRequest>,
) -> ApiResult<Json<CreateClaimTokenResponse>> {
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    if !is_support_admin(&auth).await {
        tracing::warn!(
            "Claim token request denied for pubkey: {}",
            &auth.pubkey[..8]
        );
        return Err(ApiError::forbidden("Admin access required"));
    }

    // Find user by vine_id
    let user_repo = UserRepository::new(pool.clone());
    let user_pubkey = user_repo
        .find_pubkey_by_vine_id(&req.vine_id, tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError::not_found(format!("User with vine_id {} not found", req.vine_id))
        })?;

    // Check user is unclaimed
    let is_unclaimed = user_repo.is_unclaimed(&user_pubkey, tenant_id).await?;
    if is_unclaimed != Some(true) {
        return Err(ApiError::conflict("User has already claimed their account"));
    }

    // Generate claim token
    let token = generate_claim_token();
    let claim_token_repo = ClaimTokenRepository::new(pool.clone());
    let claim_token = claim_token_repo
        .create(&token, &user_pubkey, Some(&auth.pubkey), tenant_id)
        .await?;

    // Build claim URL
    let app_url = std::env::var("APP_URL").unwrap_or_else(|_| "http://localhost:3000".to_string());
    let claim_url = format!("{}/api/claim?token={}", app_url, token);

    tracing::info!(
        "Claim token created for vine_id={}, by admin={}",
        req.vine_id,
        &auth.pubkey[..8]
    );

    Ok(Json(CreateClaimTokenResponse {
        claim_url,
        expires_at: claim_token.expires_at.to_rfc3339(),
    }))
}

// ============================================================================
// POST /api/admin/claim-tokens/batch - Generate claim links in bulk
// ============================================================================

/// Maximum number of vine_ids allowed in a single batch request
const BATCH_CLAIM_LIMIT: usize = 100;

#[derive(Debug, Deserialize)]
pub struct BatchCreateClaimTokensRequest {
    pub vine_ids: Vec<String>,
    /// If provided, send claim links to this email address for all tokens
    pub delivery_email: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BatchClaimTokenEntry {
    pub vine_id: String,
    pub claim_url: String,
    pub expires_at: String,
}

#[derive(Debug, Serialize)]
pub struct BatchSkippedEntry {
    pub vine_id: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct BatchCreateClaimTokensResponse {
    pub tokens: Vec<BatchClaimTokenEntry>,
    pub skipped: Vec<BatchSkippedEntry>,
    pub errors: Vec<String>,
}

pub async fn batch_create_claim_tokens(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Json(req): Json<BatchCreateClaimTokensRequest>,
) -> ApiResult<Json<BatchCreateClaimTokensResponse>> {
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    if !is_support_admin(&auth).await {
        tracing::warn!(
            "Batch claim token request denied for pubkey: {}",
            &auth.pubkey[..8]
        );
        return Err(ApiError::forbidden("Admin access required"));
    }

    // Validate delivery email if provided
    if let Some(ref email) = req.delivery_email {
        if !email.contains('@') || email.len() < 3 {
            return Err(ApiError::bad_request("Invalid delivery_email format"));
        }
    }

    // Dedup vine_ids to prevent creating multiple tokens for the same user
    let mut seen = std::collections::HashSet::new();
    let vine_ids: Vec<String> = req
        .vine_ids
        .into_iter()
        .filter(|id| seen.insert(id.clone()))
        .collect();

    if vine_ids.is_empty() {
        return Err(ApiError::bad_request("vine_ids must not be empty"));
    }

    if vine_ids.len() > BATCH_CLAIM_LIMIT {
        return Err(ApiError::bad_request(format!(
            "vine_ids exceeds maximum batch size of {}",
            BATCH_CLAIM_LIMIT
        )));
    }

    let app_url = std::env::var("APP_URL").unwrap_or_else(|_| "http://localhost:3000".to_string());
    let user_repo = UserRepository::new(pool.clone());
    let claim_token_repo = ClaimTokenRepository::new(pool.clone());

    // Create email service once outside the loop
    let email_service = if req.delivery_email.is_some() {
        match crate::email_service::EmailService::new().await {
            Ok(svc) => Some(svc),
            Err(e) => {
                tracing::error!("Failed to create email service: {}", e);
                None
            }
        }
    } else {
        None
    };

    let mut tokens = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();

    for vine_id in &vine_ids {
        // Find user by vine_id
        let user_pubkey = match user_repo.find_pubkey_by_vine_id(vine_id, tenant_id).await {
            Ok(Some(pk)) => pk,
            Ok(None) => {
                skipped.push(BatchSkippedEntry {
                    vine_id: vine_id.clone(),
                    reason: "user not found".to_string(),
                });
                continue;
            }
            Err(e) => {
                errors.push(format!("vine_id {}: database error: {}", vine_id, e));
                continue;
            }
        };

        // Skip already-claimed users
        match user_repo.is_unclaimed(&user_pubkey, tenant_id).await {
            Ok(Some(true)) => {} // unclaimed - proceed
            Ok(_) => {
                skipped.push(BatchSkippedEntry {
                    vine_id: vine_id.clone(),
                    reason: "already claimed".to_string(),
                });
                continue;
            }
            Err(e) => {
                errors.push(format!(
                    "vine_id {}: failed to check claim status: {}",
                    vine_id, e
                ));
                continue;
            }
        }

        // Skip if user already has a valid (unexpired, unused) claim token
        match claim_token_repo
            .find_valid_by_user_pubkey(&user_pubkey, tenant_id)
            .await
        {
            Ok(Some(_)) => {
                skipped.push(BatchSkippedEntry {
                    vine_id: vine_id.clone(),
                    reason: "valid claim token already exists".to_string(),
                });
                continue;
            }
            Ok(None) => {} // no existing token - proceed
            Err(e) => {
                errors.push(format!(
                    "vine_id {}: failed to check existing tokens: {}",
                    vine_id, e
                ));
                continue;
            }
        }

        // Generate and persist claim token
        let token = generate_claim_token();
        let claim_token = match claim_token_repo
            .create(&token, &user_pubkey, Some(&auth.pubkey), tenant_id)
            .await
        {
            Ok(ct) => ct,
            Err(e) => {
                errors.push(format!(
                    "vine_id {}: failed to create token: {}",
                    vine_id, e
                ));
                continue;
            }
        };

        // Pre-fill the recipient's email on the claim form when we know it.
        // Convenience only — the user can edit it, and claim_post does not
        // enforce a match. See docs/synvya/admin-user-provisioning.md.
        let claim_url = match &req.delivery_email {
            Some(email) => format!(
                "{}/api/claim?token={}&email={}",
                app_url,
                token,
                urlencoding::encode(email)
            ),
            None => format!("{}/api/claim?token={}", app_url, token),
        };

        // Send email if requested
        if let (Some(email), Some(svc)) = (&req.delivery_email, &email_service) {
            // Best-effort kind-0 fetch for the preloaded account so the email
            // can show the restaurant's display name + logo on the claim card.
            // Falls back to the plain layout on any failure.
            let relays = keycast_core::types::authorization::Authorization::get_bunker_relays();
            let profile = crate::nostr_profile::fetch_profile_metadata(&user_pubkey, &relays).await;
            let account_display_name = profile.as_ref().and_then(|p| p.display_name.as_deref());
            let account_picture = profile.as_ref().and_then(|p| p.picture.as_deref());

            if let Err(e) = svc
                .send_claim_email(email, &claim_url, account_display_name, account_picture)
                .await
            {
                tracing::warn!(
                    "Failed to send claim email for vine_id={} to {}: {}",
                    vine_id,
                    email,
                    e
                );
                errors.push(format!("vine_id {}: email delivery failed: {}", vine_id, e));
            }
        } else if req.delivery_email.is_some() && email_service.is_none() {
            errors.push(format!("vine_id {}: email service unavailable", vine_id));
        }

        tokens.push(BatchClaimTokenEntry {
            vine_id: vine_id.clone(),
            claim_url,
            expires_at: claim_token.expires_at.to_rfc3339(),
        });
    }

    tracing::info!(
        "Batch claim tokens: generated={}, skipped={}, errors={}, by admin={}",
        tokens.len(),
        skipped.len(),
        errors.len(),
        &auth.pubkey[..8]
    );

    Ok(Json(BatchCreateClaimTokensResponse {
        tokens,
        skipped,
        errors,
    }))
}

// ============================================================================
// GET /api/admin/claim-tokens/stats - Aggregate claim token statistics
// ============================================================================

#[derive(Debug, Serialize)]
pub struct ClaimTokenStatsResponse {
    pub total_generated: i64,
    pub total_claimed: i64,
    pub total_expired: i64,
    pub total_pending: i64,
}

pub async fn get_claim_token_stats(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
) -> ApiResult<Json<ClaimTokenStatsResponse>> {
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Admin access required"));
    }

    let claim_token_repo = ClaimTokenRepository::new(pool.clone());
    let stats = claim_token_repo.get_stats(tenant_id).await?;

    Ok(Json(ClaimTokenStatsResponse {
        total_generated: stats.total_generated,
        total_claimed: stats.total_claimed,
        total_expired: stats.total_expired,
        total_pending: stats.total_pending,
    }))
}

// ============================================================================
// GET /api/admin/user-lookup?q=<email_or_pubkey> - Look up user details
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct UserLookupQuery {
    pub q: String,
}

#[derive(Debug, Serialize)]
pub struct UserLookupResponse {
    pub results: Vec<UserLookupDetails>,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct UserLookupDetails {
    pub pubkey: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub vine_id: Option<String>,
    pub has_personal_key: bool,
    pub active_sessions: i64,
    pub created_at: String,
    pub last_active: Option<String>,
}

/// Look up users by email, username, vine_id, or pubkey. Available to support admins and above.
/// Returns multiple results for username searches (case-insensitive, dot/hyphen normalized).
pub async fn get_user_lookup(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    axum::extract::Query(query): axum::extract::Query<UserLookupQuery>,
) -> ApiResult<Json<UserLookupResponse>> {
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Admin access required"));
    }

    let q = query.q.trim();
    if q.is_empty() {
        return Err(ApiError::bad_request("Query parameter 'q' is required"));
    }

    let user_repo = UserRepository::new(pool.clone());
    let mut users = user_repo.find_users_for_admin(q, tenant_id).await?;

    // Divine name server fallback: if no results and query looks like a username
    if users.is_empty()
        && !q.contains('@')
        && !q.starts_with("npub")
        && q.len() != 64
        && crate::divine_names::is_enabled()
    {
        if let Ok(Some(hex_pubkey)) = crate::divine_names::lookup_by_name(q).await {
            users = user_repo
                .find_users_for_admin(&hex_pubkey, tenant_id)
                .await?;
        }
    }

    let oauth_repo = OAuthAuthorizationRepository::new(pool.clone());
    let total = users.len();
    let mut results = Vec::with_capacity(total);

    for details in users {
        let sessions = oauth_repo
            .list_active_sessions(&details.pubkey, tenant_id)
            .await
            .unwrap_or_default();

        let last_active = sessions
            .iter()
            .filter_map(|s| s.5.as_deref())
            .max()
            .map(String::from);

        results.push(UserLookupDetails {
            pubkey: details.pubkey,
            email: details.email,
            email_verified: details.email_verified,
            username: details.username,
            display_name: details.display_name,
            vine_id: details.vine_id,
            has_personal_key: details.has_personal_key,
            active_sessions: sessions.len() as i64,
            created_at: details.created_at.to_rfc3339(),
            last_active,
        });
    }

    Ok(Json(UserLookupResponse { results, total }))
}

// ============================================================================
// GET /api/admin/team-lookup?q=<name> - Search teams by name
// ============================================================================

/// Maximum number of teams returned by `team-lookup`. Tight enough to render
/// inline in a picker without scroll; loose enough to disambiguate when many
/// restaurants share a common word (e.g. "pizza").
const TEAM_LOOKUP_LIMIT: i64 = 25;

/// Minimum query length before the server runs the search. Shorter queries
/// would match too many teams to be useful in a picker.
const TEAM_LOOKUP_MIN_QUERY_LEN: usize = 2;

#[derive(Debug, Deserialize)]
pub struct TeamLookupQuery {
    /// Case-insensitive substring of the team name. Required.
    pub q: String,
}

#[derive(Debug, Serialize)]
pub struct TeamLookupResponse {
    pub results: Vec<TeamLookupCandidate>,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct TeamLookupCandidate {
    pub id: i32,
    pub name: String,
    /// Emails of admins on the team (deduped). May be empty if no admin has
    /// an email on file. Useful for disambiguating same-named restaurants.
    pub admin_emails: Vec<String>,
    /// `true` if the team has at least one stored key. A team with no stored
    /// key is not eligible for `POST /admin/teams/:id/support-access`; the
    /// client should surface this so support agents see why.
    pub has_stored_key: bool,
    /// Name + pubkey of each stored key belonging to the team.
    pub restaurant_keys: Vec<RestaurantKeySummary>,
    pub created_at: String,
}

impl From<TeamSearchResult> for TeamLookupCandidate {
    fn from(row: TeamSearchResult) -> Self {
        Self {
            id: row.id,
            name: row.name,
            admin_emails: row.admin_emails,
            has_stored_key: row.has_stored_key,
            restaurant_keys: row.restaurant_keys.0,
            created_at: row.created_at.to_rfc3339(),
        }
    }
}

/// Look up teams by case-insensitive name substring. Available to support
/// admins and above. Tenant-scoped. Returns up to 25 candidates with admin
/// emails and provisioning status to drive the Restaurant app's
/// "Open another restaurant" search picker.
pub async fn get_team_lookup(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    axum::extract::Query(query): axum::extract::Query<TeamLookupQuery>,
) -> ApiResult<Json<TeamLookupResponse>> {
    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Support admin access required"));
    }

    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    let q = query.q.trim();
    if q.len() < TEAM_LOOKUP_MIN_QUERY_LEN {
        return Err(ApiError::bad_request(format!(
            "Query 'q' must be at least {} characters",
            TEAM_LOOKUP_MIN_QUERY_LEN
        )));
    }

    let team_repo = TeamRepository::new(pool.clone());
    let rows = team_repo
        .search_by_name(tenant_id, q, TEAM_LOOKUP_LIMIT)
        .await
        .map_err(|e| ApiError::internal(format!("Team search failed: {}", e)))?;

    let results: Vec<TeamLookupCandidate> = rows.into_iter().map(Into::into).collect();
    let total = results.len();

    Ok(Json(TeamLookupResponse { results, total }))
}

// ============================================================================
// GET /api/admin/team-names - Lean (id, name) listing of every team in tenant
// ============================================================================

#[derive(Debug, Serialize)]
pub struct TeamNameRow {
    pub id: i32,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct TeamNamesResponse {
    pub teams: Vec<TeamNameRow>,
    pub total: usize,
}

/// Return every team in the caller's tenant as a bare (id, name) pair, ordered
/// by name. Support admin only. No pagination — the call is intended for
/// pickers / pre-populated dropdowns and the tenant-scoped count is bounded
/// in practice (today's tenants ≪ 1000 teams). If that changes, add a
/// `?limit` / `?cursor` pair on the same shape as `team-lookup`.
pub async fn get_team_names(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
) -> ApiResult<Json<TeamNamesResponse>> {
    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Support admin access required"));
    }

    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    let rows: Vec<(i32, String)> = sqlx::query_as(
        "SELECT id, name
         FROM teams
         WHERE tenant_id = $1
         ORDER BY name ASC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ApiError::internal(format!("Team names listing failed: {}", e)))?;

    let teams: Vec<TeamNameRow> = rows
        .into_iter()
        .map(|(id, name)| TeamNameRow { id, name })
        .collect();
    let total = teams.len();

    Ok(Json(TeamNamesResponse { teams, total }))
}

// ============================================================================
// GET /api/admin/teams/:id/members - Membership listing for a specific team
// ============================================================================

#[derive(Debug, Serialize)]
pub struct TeamMember {
    pub user_pubkey: String,
    /// Coalesced display name: prefers `users.display_name` (added in
    /// migration 0004), falls back to `users.username` (initial schema),
    /// `null` if neither is set or the user record is missing in this
    /// tenant. Surfaced as a single field instead of forcing every
    /// consumer (CLI + UI) to re-implement the same fallback.
    pub name: Option<String>,
    /// `null` if the user record has no email on file (e.g. a user added by
    /// pubkey alone via support tooling).
    pub email: Option<String>,
    /// `'admin'` or `'member'` — the only values `team_users.role` accepts
    /// per the CHECK constraint in migration 0001.
    pub role: String,
    pub joined_at: String,
}

#[derive(Debug, Serialize)]
pub struct TeamMembersResponse {
    pub team_id: i32,
    pub team_name: String,
    pub members: Vec<TeamMember>,
    pub total: usize,
}

/// Row shape returned by the `team_users` ⨝ `users` lookup in
/// `get_team_members`. Lives outside the function so the type doesn't
/// blow the clippy::type_complexity budget (a tuple of String /
/// Option<String> / chrono types exceeds the default threshold of 250).
#[derive(sqlx::FromRow)]
struct TeamMemberRow {
    user_pubkey: String,
    name: Option<String>,
    email: Option<String>,
    role: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

/// Return every member (admin + non-admin) of a single team. Support admin
/// only. Tenant-scoped — the team must belong to the caller's tenant or the
/// route returns 404. Read-only; does not write to `team_users` /
/// `authorizations` (contrast with `/admin/teams/:id/support-access` which
/// grants the caller membership as a side effect). Membership lookups are
/// rare enough that no pagination is required; if a team accumulates
/// hundreds of members add a `?role=` filter rather than pagination.
pub async fn get_team_members(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Path(team_id): Path<i32>,
) -> ApiResult<Json<TeamMembersResponse>> {
    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Support admin access required"));
    }

    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    let team_row: Option<(i32, String)> =
        sqlx::query_as("SELECT id, name FROM teams WHERE id = $1 AND tenant_id = $2")
            .bind(team_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| ApiError::internal(format!("Team lookup failed: {}", e)))?;

    let (team_id, team_name) = match team_row {
        Some(row) => row,
        None => return Err(ApiError::not_found("Team not found")),
    };

    let member_rows: Vec<TeamMemberRow> = sqlx::query_as::<_, TeamMemberRow>(
        "SELECT
             tu.user_pubkey,
             COALESCE(u.display_name, u.username) AS name,
             u.email,
             tu.role,
             tu.created_at
         FROM team_users tu
         LEFT JOIN users u ON u.pubkey = tu.user_pubkey AND u.tenant_id = $2
         WHERE tu.team_id = $1
         ORDER BY
            CASE tu.role WHEN 'admin' THEN 0 ELSE 1 END,
            tu.created_at ASC",
    )
    .bind(team_id)
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ApiError::internal(format!("Member lookup failed: {}", e)))?;

    let members: Vec<TeamMember> = member_rows
        .into_iter()
        .map(|row| TeamMember {
            user_pubkey: row.user_pubkey,
            name: row.name,
            email: row.email,
            role: row.role,
            joined_at: row.created_at.to_rfc3339(),
        })
        .collect();
    let total = members.len();

    Ok(Json(TeamMembersResponse {
        team_id,
        team_name,
        members,
        total,
    }))
}

// ============================================================================
// GET /api/admin/user-teams?pubkey=<hex> - Teams, restaurant keys, and authorizations
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct UserTeamsQuery {
    pub pubkey: String,
}

#[derive(Debug, Serialize)]
pub struct UserTeamsResponse {
    pub teams: Vec<AdminTeamDetails>,
}

#[derive(Debug, Serialize)]
pub struct AdminTeamDetails {
    pub id: i32,
    pub name: String,
    pub role: String,
    pub joined_at: String,
    pub restaurant_keys: Vec<AdminRestaurantKey>,
}

#[derive(Debug, Serialize)]
pub struct AdminRestaurantKey {
    pub id: i32,
    pub name: String,
    pub pubkey: String,
    pub created_at: String,
    pub authorizations: Vec<AdminAuthorization>,
}

#[derive(Debug, Serialize)]
pub struct AdminAuthorization {
    pub id: i32,
    pub label: Option<String>,
    pub bunker_public_key: String,
    pub relays: Vec<String>,
    pub connected_client_pubkey: Option<String>,
    pub connected_at: Option<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub revoked_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(sqlx::FromRow)]
struct AuthorizationRow {
    id: i32,
    label: Option<String>,
    bunker_public_key: String,
    relays: String,
    connected_client_pubkey: Option<String>,
    connected_at: Option<chrono::DateTime<chrono::Utc>>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    revoked_reason: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

/// Return all teams the user is a member of, with the team-owned stored (restaurant)
/// keys and their authorizations. Support admin only. Tenant-scoped.
pub async fn get_user_teams(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    axum::extract::Query(query): axum::extract::Query<UserTeamsQuery>,
) -> ApiResult<Json<UserTeamsResponse>> {
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Admin access required"));
    }

    let pubkey = query.pubkey.trim().to_lowercase();
    if pubkey.len() != 64 || !pubkey.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request("pubkey must be a 64-char hex string"));
    }

    // Teams the user belongs to (tenant-scoped)
    let team_rows: Vec<(i32, String, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT t.id, t.name, tu.role, tu.created_at
         FROM teams t
         INNER JOIN team_users tu ON tu.team_id = t.id
         WHERE tu.user_pubkey = $1 AND t.tenant_id = $2
         ORDER BY tu.created_at ASC",
    )
    .bind(&pubkey)
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ApiError::Internal(format!("Failed to load teams: {}", e)))?;

    let mut teams = Vec::with_capacity(team_rows.len());

    for (team_id, team_name, role, joined_at) in team_rows {
        // Stored (restaurant) keys owned by this team
        let key_rows: Vec<(i32, String, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT id, name, pubkey, created_at
             FROM stored_keys
             WHERE team_id = $1 AND tenant_id = $2
             ORDER BY created_at ASC",
        )
        .bind(team_id)
        .bind(tenant_id)
        .fetch_all(pool)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed to load stored keys: {}", e)))?;

        let mut restaurant_keys = Vec::with_capacity(key_rows.len());

        for (key_id, key_name, key_pubkey, key_created_at) in key_rows {
            let auth_rows: Vec<AuthorizationRow> = sqlx::query_as(
                "SELECT id, label, bunker_public_key, relays, connected_client_pubkey,
                        connected_at, expires_at, revoked_at, revoked_reason,
                        created_at, updated_at
                 FROM authorizations
                 WHERE stored_key_id = $1 AND tenant_id = $2
                 ORDER BY created_at ASC",
            )
            .bind(key_id)
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|e| ApiError::Internal(format!("Failed to load authorizations: {}", e)))?;

            let authorizations = auth_rows
                .into_iter()
                .map(|row| {
                    let relays: Vec<String> = serde_json::from_str(&row.relays).unwrap_or_default();
                    AdminAuthorization {
                        id: row.id,
                        label: row.label,
                        bunker_public_key: row.bunker_public_key,
                        relays,
                        connected_client_pubkey: row.connected_client_pubkey,
                        connected_at: row.connected_at.map(|d| d.to_rfc3339()),
                        expires_at: row.expires_at.map(|d| d.to_rfc3339()),
                        revoked_at: row.revoked_at.map(|d| d.to_rfc3339()),
                        revoked_reason: row.revoked_reason,
                        created_at: row.created_at.to_rfc3339(),
                        updated_at: row.updated_at.to_rfc3339(),
                    }
                })
                .collect();

            restaurant_keys.push(AdminRestaurantKey {
                id: key_id,
                name: key_name,
                pubkey: key_pubkey,
                created_at: key_created_at.to_rfc3339(),
                authorizations,
            });
        }

        teams.push(AdminTeamDetails {
            id: team_id,
            name: team_name,
            role,
            joined_at: joined_at.to_rfc3339(),
            restaurant_keys,
        });
    }

    Ok(Json(UserTeamsResponse { teams }))
}

// ============================================================================
// POST /api/admin/authorizations/:id/revoke - Soft-delete a team authorization
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct RevokeAuthorizationRequest {
    /// Optional free-text reason (e.g. "superseded", "admin_revoke", "client_revoke").
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RevokeAuthorizationResponse {
    pub revoked: bool,
    pub authorization_id: i32,
}

/// Soft-delete a team authorization by setting `revoked_at = NOW()` and
/// notifying the signer daemon so it drops the in-memory handler.
/// Support admin only; tenant-scoped.
pub async fn revoke_authorization(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Path(authorization_id): Path<i32>,
    Json(req): Json<RevokeAuthorizationRequest>,
) -> ApiResult<Json<RevokeAuthorizationResponse>> {
    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Admin access required"));
    }

    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let repo = keycast_core::repositories::AuthorizationRepository::new(pool.clone());
    let bunker_pubkey = repo
        .revoke(tenant_id, authorization_id, reason)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed to revoke authorization: {}", e)))?;

    let Some(bunker_pubkey) = bunker_pubkey else {
        // Either not found in this tenant, or already revoked.
        return Err(ApiError::not_found(
            "Authorization not found or already revoked",
        ));
    };

    // Stop serving it from the HTTP RPC cache
    invalidate_handlers_for_bunker(&auth_state.state.http_handler_cache, &bunker_pubkey);

    // Notify the signer daemon to drop the in-memory handler. If the channel
    // send fails, the DB write still stands; a daemon restart will pick up the
    // revoked state on next lazy load.
    if let Some(tx) = &auth_state.auth_tx {
        use keycast_core::authorization_channel::AuthorizationCommand;
        if let Err(e) = tx
            .send(AuthorizationCommand::Remove {
                bunker_pubkey: bunker_pubkey.clone(),
            })
            .await
        {
            tracing::warn!(
                "Failed to notify signer of revocation for {}: {}",
                bunker_pubkey,
                e
            );
        }
    }

    tracing::info!(
        "Authorization {} revoked by admin {} (tenant {}, reason: {:?})",
        authorization_id,
        &auth.pubkey[..8.min(auth.pubkey.len())],
        tenant_id,
        reason,
    );

    Ok(Json(RevokeAuthorizationResponse {
        revoked: true,
        authorization_id,
    }))
}

// ============================================================================
// POST /api/admin/teams/:id/support-access — JIT membership on a team
// ============================================================================

#[derive(Debug, Default, Deserialize)]
pub struct GrantSupportAccessRequest {
    /// Optional policy id; defaults to the team's first policy ("All Access").
    #[serde(default)]
    pub policy_id: Option<i32>,
    /// Optional human-readable suffix for audit clarity. The server always
    /// prefixes with `support:{caller_pubkey_hex}` regardless of input — the
    /// prefix is the source of truth for the release endpoint's filter.
    #[serde(default)]
    pub label: Option<String>,
    /// Optional authorization lifetime in hours. Defaults to 24, capped at 168.
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct GrantSupportAccessResponse {
    pub team_id: i32,
    pub stored_key_pubkey: String,
    pub authorization: Authorization,
    pub bunker_url: String,
}

/// Add the calling support admin as a `member` of the team (idempotent — admin
/// rows are preserved), mint a fresh authorization against the team's stored
/// key, and return the bunker URL. See `docs/synvya/support-users.md` §3.2.
pub async fn grant_team_support_access(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Path(team_id): Path<i32>,
    Json(req): Json<GrantSupportAccessRequest>,
) -> ApiResult<Json<GrantSupportAccessResponse>> {
    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Support admin access required"));
    }

    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;
    let caller = &auth.pubkey;

    let team_repo = TeamRepository::new(pool.clone());
    team_repo
        .find(tenant_id, team_id)
        .await
        .map_err(|_| ApiError::not_found("Team not found"))?;

    let key_repo = StoredKeyRepository::new(pool.clone());
    let stored_keys = key_repo
        .list_by_team(tenant_id, team_id)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to load stored keys: {}", e)))?;

    let stored_key = stored_keys.into_iter().next().ok_or_else(|| {
        ApiError::bad_request(
            "team has no stored key — the agent who created it must finish provisioning first",
        )
    })?;

    let policy_repo = PolicyRepository::new(pool.clone());
    let policy_id = match req.policy_id {
        Some(id) => {
            if !policy_repo
                .exists_for_team(team_id, id)
                .await
                .map_err(|e| ApiError::internal(format!("Failed to verify policy: {}", e)))?
            {
                return Err(ApiError::not_found("Policy not found for this team"));
            }
            id
        }
        None => {
            policy_repo
                .list_by_team(team_id)
                .await
                .map_err(|e| ApiError::internal(format!("Failed to load policies: {}", e)))?
                .into_iter()
                .next()
                .ok_or_else(|| ApiError::internal("Team has no policies"))?
                .id
        }
    };

    if !team_repo
        .is_member(team_id, caller)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to check membership: {}", e)))?
    {
        // Synvya: on the team change log, so the store sees that support joined.
        add_member_logged(
            pool,
            &OwnerTeamEvent {
                tenant_id,
                team_id,
                action: "added",
                member_pubkey: caller,
                role: Some("member"),
                actor_pubkey: Some(caller),
                by_support: true,
            },
        )
        .await
        .map_err(|e| ApiError::internal(format!("Failed to add support member: {}", e)))?;
    }

    let secret_pool = get_secret_pool().map_err(|e| ApiError::internal(e.to_string()))?;
    let secret_pair = secret_pool
        .get()
        .await
        .ok_or_else(|| ApiError::internal("Secret pool exhausted".to_string()))?;
    let connection_secret = secret_pair.secret;
    let secret_hash = secret_pair.hash;

    let key_manager = get_key_manager().map_err(|e| ApiError::internal(e.to_string()))?;
    let decrypted_stored_key = key_manager
        .decrypt(&stored_key.secret_key)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to decrypt stored key: {}", e)))?;
    let stored_key_secret = nostr_sdk::SecretKey::from_slice(&decrypted_stored_key)
        .map_err(|e| ApiError::internal(format!("Invalid stored key: {}", e)))?;
    let bunker_keys = derive_bunker_keys(&stored_key_secret, &secret_hash);

    let relays = serde_json::json!(Vec::<String>::new());

    let hours = req
        .expires_in_hours
        .unwrap_or(DEFAULT_SUPPORT_AUTH_EXPIRY_HOURS)
        .clamp(1, MAX_SUPPORT_AUTH_EXPIRY_HOURS);
    let expires_at = Utc::now() + Duration::hours(hours);

    let label = match req
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(suffix) => format!("support:{} ({})", caller, suffix),
        None => format!("support:{}", caller),
    };

    let auth_repo = AuthorizationRepository::new(pool.clone());
    // The support admin holds it: removing them from the team revokes it.
    let authorization = auth_repo
        .create_for_member(
            tenant_id,
            stored_key.id,
            policy_id,
            &secret_hash,
            &bunker_keys.public_key().to_hex(),
            &relays,
            None,
            Some(expires_at),
            Some(&label),
            Some(caller.as_str()),
        )
        .await
        .map_err(|e| ApiError::internal(format!("Failed to create authorization: {}", e)))?;

    let bunker_url = Authorization::generate_bunker_url(
        &bunker_keys.public_key().to_hex(),
        connection_secret.expose_secret(),
    );

    if let Some(tx) = &auth_state.auth_tx {
        use keycast_core::authorization_channel::AuthorizationCommand;
        if let Err(e) = tx
            .send(AuthorizationCommand::Upsert {
                bunker_pubkey: bunker_keys.public_key().to_hex(),
                tenant_id,
                is_oauth: false,
            })
            .await
        {
            tracing::warn!(
                "Failed to notify signer of support-access grant for {}: {}",
                bunker_keys.public_key().to_hex(),
                e
            );
        }
    }

    tracing::info!(
        "Support access granted: team={} support_admin={} authorization={}",
        team_id,
        &caller[..8.min(caller.len())],
        authorization.id,
    );

    Ok(Json(GrantSupportAccessResponse {
        team_id,
        stored_key_pubkey: stored_key.pubkey.clone(),
        authorization,
        bunker_url,
    }))
}

// ============================================================================
// DELETE /api/admin/teams/:id/support-access — release JIT membership
// ============================================================================

#[derive(Debug, Serialize)]
pub struct ReleaseSupportAccessResponse {
    pub team_id: i32,
    pub revoked_authorizations: usize,
    pub removed_membership: bool,
}

/// Revoke the calling support admin's active authorizations on the team
/// (identified by the `support:{caller}` label prefix) and remove their
/// `member` row. Admin rows are preserved. See §3.3.
pub async fn release_team_support_access(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Path(team_id): Path<i32>,
) -> ApiResult<Json<ReleaseSupportAccessResponse>> {
    if !is_support_admin(&auth).await {
        return Err(ApiError::forbidden("Support admin access required"));
    }

    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;
    let caller = &auth.pubkey;

    let team_repo = TeamRepository::new(pool.clone());
    team_repo
        .find(tenant_id, team_id)
        .await
        .map_err(|_| ApiError::not_found("Team not found"))?;

    let auth_repo = AuthorizationRepository::new(pool.clone());
    let active = auth_repo
        .find_active_support_for_caller(tenant_id, team_id, caller)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to load support authorizations: {}", e)))?;

    let mut revoked_count = 0usize;
    for (auth_id, bunker_pubkey) in &active {
        let bunker_pubkey_revoked = auth_repo
            .revoke(tenant_id, *auth_id, Some("support_session_end"))
            .await
            .map_err(|e| ApiError::internal(format!("Failed to revoke authorization: {}", e)))?;

        if bunker_pubkey_revoked.is_none() {
            // Already revoked between the lookup and now — skip the daemon notify.
            continue;
        }
        revoked_count += 1;

        invalidate_handlers_for_bunker(&auth_state.state.http_handler_cache, bunker_pubkey);

        if let Some(tx) = &auth_state.auth_tx {
            use keycast_core::authorization_channel::AuthorizationCommand;
            if let Err(e) = tx
                .send(AuthorizationCommand::Remove {
                    bunker_pubkey: bunker_pubkey.clone(),
                })
                .await
            {
                tracing::warn!(
                    "Failed to notify signer of support-access release for {}: {}",
                    bunker_pubkey,
                    e
                );
            }
        }
    }

    let mut removed_membership = false;
    match team_repo.get_member(team_id, caller).await {
        Ok(member) if matches!(member.role, keycast_core::types::user::TeamUserRole::Member) => {
            // Synvya: on the team change log, so the store sees that support left.
            let revoked = remove_member_logged(
                pool,
                &OwnerTeamEvent {
                    tenant_id,
                    team_id,
                    action: "removed",
                    member_pubkey: caller,
                    role: None,
                    actor_pubkey: Some(caller),
                    by_support: true,
                },
            )
            .await
            .map_err(|e| ApiError::internal(format!("Failed to remove member: {}", e)))?;
            forget_revoked_bunkers(&auth_state, revoked.as_deref().unwrap_or_default()).await;
            removed_membership = true;
        }
        Ok(_) => {
            // Caller is admin (e.g., they created this team) — leave the row.
        }
        Err(_) => {
            // No membership row (idempotent re-call) — nothing to remove.
        }
    }

    tracing::info!(
        "Support access released: team={} support_admin={} revoked={}",
        team_id,
        &caller[..8.min(caller.len())],
        revoked_count,
    );

    Ok(Json(ReleaseSupportAccessResponse {
        team_id,
        revoked_authorizations: revoked_count,
        removed_membership,
    }))
}

// ============================================================================
// Support Admin Management (Redis-backed)
// ============================================================================

#[derive(Debug, Serialize)]
pub struct SupportAdminEntry {
    pub pubkey: String,
    pub email: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SupportAdminsResponse {
    pub admins: Vec<SupportAdminEntry>,
}

/// List all support admins with email info. Full admin only.
pub async fn list_support_admins(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
) -> ApiResult<Json<SupportAdminsResponse>> {
    if !is_full_admin(&auth) {
        return Err(ApiError::forbidden("Full admin access required"));
    }

    let state = crate::state::get_keycast_state()
        .map_err(|_| ApiError::Internal("State not initialized".to_string()))?;

    let redis = state
        .redis
        .as_ref()
        .ok_or_else(|| ApiError::Internal("Redis not available".to_string()))?;

    let pubkeys: Vec<String> = redis
        .smembers(SUPPORT_ADMINS_KEY)
        .await
        .map_err(|e| ApiError::Internal(format!("Redis error: {}", e)))?;

    // Look up emails for all pubkeys in one query
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT pubkey, email FROM users WHERE pubkey = ANY($1) AND tenant_id = $2")
            .bind(&pubkeys)
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .unwrap_or_default();

    let email_map: std::collections::HashMap<String, Option<String>> = rows.into_iter().collect();

    let admins = pubkeys
        .into_iter()
        .map(|pk| SupportAdminEntry {
            email: email_map.get(&pk).cloned().flatten(),
            pubkey: pk,
        })
        .collect();

    Ok(Json(SupportAdminsResponse { admins }))
}

#[derive(Debug, Deserialize)]
pub struct AddSupportAdminRequest {
    /// npub1..., 64-char hex pubkey, or email address
    pub identifier: String,
}

#[derive(Debug, Serialize)]
pub struct AddSupportAdminResponse {
    pub pubkey: String,
    pub added: bool,
}

/// Add a support admin by pubkey, npub, or email. Full admin only.
pub async fn add_support_admin(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Json(req): Json<AddSupportAdminRequest>,
) -> ApiResult<Json<AddSupportAdminResponse>> {
    if !is_full_admin(&auth) {
        return Err(ApiError::forbidden("Full admin access required"));
    }

    let identifier = req.identifier.trim();
    if identifier.is_empty() {
        return Err(ApiError::bad_request("Identifier is required"));
    }

    // Resolve identifier to hex pubkey
    let pubkey_hex = resolve_identifier(identifier, &auth_state, tenant.0.id).await?;

    let state = crate::state::get_keycast_state()
        .map_err(|_| ApiError::Internal("State not initialized".to_string()))?;

    let redis = state
        .redis
        .as_ref()
        .ok_or_else(|| ApiError::Internal("Redis not available".to_string()))?;

    let added: i64 = redis
        .sadd(SUPPORT_ADMINS_KEY, &pubkey_hex)
        .await
        .map_err(|e| ApiError::Internal(format!("Redis error: {}", e)))?;

    tracing::info!(
        "Support admin added: {} (by admin {})",
        &pubkey_hex[..8],
        &auth.pubkey[..8]
    );

    Ok(Json(AddSupportAdminResponse {
        pubkey: pubkey_hex,
        added: added > 0,
    }))
}

/// Remove a support admin by pubkey. Full admin only.
pub async fn remove_support_admin(
    _tenant: crate::api::tenant::TenantExtractor,
    auth: UcanAuth,
    Path(pubkey): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    if !is_full_admin(&auth) {
        return Err(ApiError::forbidden("Full admin access required"));
    }

    let state = crate::state::get_keycast_state()
        .map_err(|_| ApiError::Internal("State not initialized".to_string()))?;

    let redis = state
        .redis
        .as_ref()
        .ok_or_else(|| ApiError::Internal("Redis not available".to_string()))?;

    let removed: i64 = redis
        .srem(SUPPORT_ADMINS_KEY, &pubkey)
        .await
        .map_err(|e| ApiError::Internal(format!("Redis error: {}", e)))?;

    tracing::info!(
        "Support admin removed: {} (by admin {})",
        &pubkey[..std::cmp::min(8, pubkey.len())],
        &auth.pubkey[..8]
    );

    Ok(Json(serde_json::json!({
        "removed": removed > 0,
    })))
}

/// Resolve an identifier (npub, hex pubkey, or email) to a hex pubkey.
async fn resolve_identifier(
    identifier: &str,
    auth_state: &AuthState,
    tenant_id: i64,
) -> Result<String, ApiError> {
    // npub1... -> decode bech32
    if identifier.starts_with("npub1") {
        let pubkey = nostr_sdk::PublicKey::from_bech32(identifier)
            .map_err(|e| ApiError::bad_request(format!("Invalid npub: {}", e)))?;
        return Ok(pubkey.to_hex());
    }

    // 64-char hex -> validate as pubkey
    if identifier.len() == 64 && identifier.chars().all(|c| c.is_ascii_hexdigit()) {
        nostr_sdk::PublicKey::from_hex(identifier)
            .map_err(|e| ApiError::bad_request(format!("Invalid hex pubkey: {}", e)))?;
        return Ok(identifier.to_string());
    }

    // Contains @ -> email lookup
    if identifier.contains('@') {
        let pool = &auth_state.state.db;
        let user_repo = UserRepository::new(pool.clone());
        let pubkey = user_repo
            .find_pubkey_by_email(identifier, tenant_id)
            .await
            .map_err(|e| ApiError::Internal(format!("Database error: {}", e)))?
            .ok_or_else(|| {
                ApiError::not_found(format!("No user found with email: {}", identifier))
            })?;
        return Ok(pubkey);
    }

    Err(ApiError::bad_request(
        "Identifier must be an npub, 64-char hex pubkey, or email address",
    ))
}

/// DELETE /admin/users/:pubkey
///
/// Delete a person's login account from the operator side — a rejected
/// sign-up whose impostor should not keep a login, or a mistaken sign-up the
/// person asked us to remove (Synvya sign-up approval PRD, 2026-09-11). Full
/// admin only.
///
/// Refuses with 409 while the person still belongs to a team: a restaurant is
/// deleted from its own settings, which leaves the team first, and this route
/// must never be the thing that strands one. 404 when there is no such user.
/// Everything else mirrors the self-service `DELETE /user/account`: the same
/// repository call, the same signer-daemon notice, the same metric.
pub async fn delete_user(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Path(pubkey): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    if !is_full_admin(&auth) {
        return Err(ApiError::forbidden("Full admin access required"));
    }
    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;

    let pubkey = pubkey.trim().to_lowercase();
    if pubkey.len() != 64 || !pubkey.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request("pubkey must be a 64-char hex string"));
    }

    let team_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM team_users tu
         INNER JOIN teams t ON t.id = tu.team_id
         WHERE tu.user_pubkey = $1 AND t.tenant_id = $2",
    )
    .bind(&pubkey)
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .map_err(|e| ApiError::Internal(format!("Failed to check teams: {}", e)))?;
    if team_count > 0 {
        return Err(ApiError::conflict(
            "User still belongs to a team; delete the restaurant first",
        ));
    }

    let user_repo = UserRepository::new(pool.clone());
    let result = user_repo
        .delete_account(&pubkey, tenant_id)
        .await
        .map_err(|e| match e {
            keycast_core::repositories::RepositoryError::NotFound(_) => {
                ApiError::not_found("User not found")
            }
            other => ApiError::Internal(format!("Failed to delete user: {}", other)),
        })?;

    for bunker_pubkey in &result.bunker_pubkeys {
        invalidate_handlers_for_bunker(&auth_state.state.http_handler_cache, bunker_pubkey);
    }

    if let Some(tx) = &auth_state.auth_tx {
        use keycast_core::authorization_channel::AuthorizationCommand;
        for bunker_pubkey in &result.bunker_pubkeys {
            if let Err(e) = tx
                .send(AuthorizationCommand::Remove {
                    bunker_pubkey: bunker_pubkey.clone(),
                })
                .await
            {
                tracing::warn!("Failed to notify signer daemon of bunker removal: {}", e);
            }
        }
    }

    METRICS.inc_account_deleted();

    tracing::info!(
        event = "admin_user_deleted",
        tenant_id = tenant_id,
        user = &pubkey[..8],
        admin = &auth.pubkey[..8],
        teams_removed = result.teams_removed,
        "User deleted by admin"
    );

    Ok(Json(serde_json::json!({
        "deleted": true,
        "teams_removed": result.teams_removed,
    })))
}

// ============================================================================
// /api/admin/customer-origins - the merchants' orders apps on the customer tenant
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct AddCustomerOriginRequest {
    pub origin: String,
    pub merchant_name: String,
    /// Hex or npub. Defaults to empty so a missing key gets the same 400 as an invalid one.
    #[serde(default)]
    pub merchant_pubkey: String,
    /// The origin's own name, for the sign-in email. Optional: a one-merchant origin uses the
    /// merchant's name.
    #[serde(default)]
    pub origin_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RemoveCustomerOriginRequest {
    pub origin: String,
    /// Hex or npub. Given: take only this merchant off the origin's list. Omitted: remove the
    /// origin with all its merchants.
    #[serde(default)]
    pub merchant_pubkey: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RemoveCustomerOriginResponse {
    pub removed: bool,
}

/// The customer tenant's id. These routes run on another hostname, since the customer hostname
/// has no admin routes.
pub(super) async fn customer_tenant_id(pool: &sqlx::PgPool) -> ApiResult<i64> {
    let domain = crate::api::tenant::customer_tenant_domain()
        .ok_or_else(|| ApiError::bad_request("CUSTOMER_TENANT_DOMAIN is not set"))?;
    crate::api::tenant::get_tenant_by_domain(pool, &domain)
        .await
        .map(|tenant| tenant.id)
        .map_err(Into::into)
}

/// Reduce a URL to its origin, refusing anything that is not a plain web origin.
fn normalize_app_origin(origin: &str) -> ApiResult<String> {
    let url = nostr_sdk::Url::parse(origin.trim())
        .map_err(|_| ApiError::bad_request("Invalid origin"))?;
    // Synvya: a local stack's apps are http names under local.synvya.com, as
    // the staff challenge allows them, away from a deployment or with
    // ALLOW_LOCALHOST_ORIGINS=true.
    let node_env = std::env::var("NODE_ENV").unwrap_or_default();
    let deployment = node_env == "staging" || node_env == "production";
    let allow_localhost = std::env::var("ALLOW_LOCALHOST_ORIGINS").is_ok_and(|v| v == "true");
    let synvya_local = (!deployment || allow_localhost)
        && url
            .host_str()
            .is_some_and(|h| h.ends_with(".local.synvya.com"));
    let is_local = matches!(url.host_str(), Some("localhost") | Some("127.0.0.1")) || synvya_local;
    let allowed_scheme = url.scheme() == "https" || (url.scheme() == "http" && is_local);
    let is_only_an_origin = url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();

    if allowed_scheme && is_only_an_origin {
        Ok(url.origin().ascii_serialization())
    } else {
        Err(ApiError::bad_request(
            "Invalid origin: use https://orders.example.com",
        ))
    }
}

/// Read a merchant's key, given as hex or npub, as hex.
fn normalize_merchant_pubkey(pubkey: &str) -> ApiResult<String> {
    let pubkey = pubkey.trim();
    nostr_sdk::PublicKey::from_hex(pubkey)
        .or_else(|_| nostr_sdk::PublicKey::from_bech32(pubkey))
        .map(|pubkey| pubkey.to_hex())
        .map_err(|_| ApiError::bad_request("Invalid merchant_pubkey: use hex or npub"))
}

/// GET /api/admin/customer-origins
pub async fn list_customer_origins(
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
) -> ApiResult<Json<Vec<CustomerAppOrigin>>> {
    if !is_full_admin(&auth) {
        return Err(ApiError::forbidden("Admin access required"));
    }
    let pool = &auth_state.state.db;
    let tenant_id = customer_tenant_id(pool).await?;
    let origins = CustomerAppOriginRepository::new(pool.clone())
        .list(tenant_id)
        .await?;
    Ok(Json(origins))
}

/// POST /api/admin/customer-origins - put a merchant on an origin's list, approving the origin
/// if it is new. Takes effect at once. Merchants already on the list stay.
pub async fn add_customer_origin(
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Json(req): Json<AddCustomerOriginRequest>,
) -> ApiResult<Json<CustomerAppOrigin>> {
    if !is_full_admin(&auth) {
        return Err(ApiError::forbidden("Admin access required"));
    }
    let origin = normalize_app_origin(&req.origin)?;
    let merchant_name = req.merchant_name.trim();
    if merchant_name.is_empty() {
        return Err(ApiError::bad_request("merchant_name is required"));
    }
    let merchant_pubkey = normalize_merchant_pubkey(&req.merchant_pubkey)?;
    let origin_name = match req.origin_name.as_deref().map(str::trim) {
        Some("") => return Err(ApiError::bad_request("origin_name must not be empty")),
        other => other,
    };

    let pool = &auth_state.state.db;
    let tenant_id = customer_tenant_id(pool).await?;
    let added = CustomerAppOriginRepository::new(pool.clone())
        .add_merchant(
            tenant_id,
            &origin,
            &merchant_pubkey,
            merchant_name,
            origin_name,
        )
        .await?;
    Ok(Json(added))
}

/// DELETE /api/admin/customer-origins - stop new grants for one merchant of an origin, or stop
/// new sign-ins from the origin altogether.
pub async fn remove_customer_origin(
    State(auth_state): State<AuthState>,
    auth: UcanAuth,
    Json(req): Json<RemoveCustomerOriginRequest>,
) -> ApiResult<Json<RemoveCustomerOriginResponse>> {
    if !is_full_admin(&auth) {
        return Err(ApiError::forbidden("Admin access required"));
    }
    let origin = normalize_app_origin(&req.origin)?;
    let merchant_pubkey = req
        .merchant_pubkey
        .as_deref()
        .map(normalize_merchant_pubkey)
        .transpose()?;
    let pool = &auth_state.state.db;
    let tenant_id = customer_tenant_id(pool).await?;
    let repo = CustomerAppOriginRepository::new(pool.clone());

    let removed = match merchant_pubkey {
        None => repo.remove(tenant_id, &origin).await?,
        Some(merchant_pubkey) => {
            match repo
                .remove_merchant(tenant_id, &origin, &merchant_pubkey)
                .await?
            {
                MerchantRemoval::Removed => true,
                MerchantRemoval::NotListed => false,
                MerchantRemoval::LastMerchant => {
                    return Err(ApiError::conflict(
                        "This is the origin's only merchant: remove the origin instead",
                    ))
                }
            }
        }
    };
    Ok(Json(RemoveCustomerOriginResponse { removed }))
}

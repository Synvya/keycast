use crate::api::types::*;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};

use nostr_sdk::prelude::*;

use sqlx::PgPool;

use super::routes::AuthState;
use crate::api::error::{ApiError, ApiResult};
use crate::api::extractors::UcanAuth;
use crate::handlers::http_rpc_handler::invalidate_handlers_for_bunker;
use crate::state::{get_key_manager, get_secret_pool};
use keycast_core::authorization_channel::AuthorizationCommand;
use keycast_core::custom_permissions::{allowed_kinds::AllowedKindsConfig, AVAILABLE_PERMISSIONS};
use keycast_core::repositories::{
    add_member_logged, record_owner_team_invitation, remove_member_logged,
    withdraw_invitation_logged, AuthorizationRepository, OwnerTeamEvent, OwnerTeamInvitationEvent,
    PolicyRepository, StoredKeyRepository, TeamRepository, UserRepository,
};
use keycast_core::types::authorization::{Authorization, AuthorizationWithRelations};
use keycast_core::types::policy::PolicyWithPermissions;
use keycast_core::types::stored_key::PublicStoredKey;
use keycast_core::types::team::{KeyWithRelations, Team, TeamWithRelations};
use keycast_core::types::user::{TeamUser, TeamUserRole};

/// Fetch the Redis `support_admins` set as a `HashSet`. Returns `None` when
/// state or Redis is unavailable; callers should treat that as "no enrichment
/// possible" and fall back to default `is_support_member: false` on responses.
async fn fetch_support_admin_set() -> Option<std::collections::HashSet<String>> {
    let state = crate::state::get_keycast_state().ok()?;
    let redis = state.redis.as_ref()?;
    match redis.smembers(super::admin::SUPPORT_ADMINS_KEY).await {
        Ok(v) => Some(v.into_iter().collect()),
        Err(e) => {
            tracing::warn!("Redis SMEMBERS support_admins failed: {}", e);
            None
        }
    }
}

/// Stamp `is_support_member: true` on each `TeamUser` whose pubkey appears in
/// the supplied `support_admins` set. Pure function — exposed for unit tests.
pub(crate) fn mark_support_members(
    team_users: &mut [TeamUser],
    support_set: &std::collections::HashSet<String>,
) {
    for tu in team_users.iter_mut() {
        if support_set.contains(&tu.user_pubkey) {
            tu.is_support_member = true;
        }
    }
}

pub async fn list_teams(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
) -> ApiResult<Json<Vec<TeamWithRelations>>> {
    let tenant_id = tenant.0.id;

    let user_pubkey = PublicKey::from_hex(&user_pubkey_hex)
        .map_err(|_| ApiError::bad_request("Invalid pubkey"))?;

    let user_repo = UserRepository::new(pool.clone());
    let user = user_repo
        .find_by_pubkey(tenant_id, &user_pubkey)
        .await
        .map_err(|_| ApiError::not_found("User not found"))?;

    let mut teams_with_relations = user.teams(&pool, tenant_id).await?;

    if !teams_with_relations.is_empty() {
        if let Some(set) = fetch_support_admin_set().await {
            for twr in teams_with_relations.iter_mut() {
                mark_support_members(&mut twr.team_users, &set);
            }
        }
    }

    Ok(Json(teams_with_relations))
}

pub async fn create_team(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    auth: UcanAuth,
    Json(request): Json<CreateTeamRequest>,
) -> ApiResult<Json<TeamWithRelations>> {
    let tenant_id = tenant.0.id;
    let user_pubkey_hex = &auth.pubkey;
    let user_pubkey = PublicKey::from_hex(user_pubkey_hex)
        .map_err(|_| ApiError::bad_request("Invalid pubkey"))?;
    let user_repo = UserRepository::new(pool.clone());

    let can_create_first_team = user_repo
        .count_team_memberships(tenant_id, &user_pubkey)
        .await?
        == 0;

    let is_full = super::admin::is_full_admin(&auth);
    let is_support = !is_full && super::admin::is_support_admin(&auth).await;

    if !is_full && !is_support && !can_create_first_team {
        tracing::warn!(
            "Team creation denied for non-admin pubkey: {}",
            user_pubkey_hex
        );
        return Err(ApiError::forbidden(
            "Team creation is restricted to authorized users. Contact admin for access.",
        ));
    }

    let allowed_kinds_config = serde_json::to_value(AllowedKindsConfig::default())
        .map_err(|_| ApiError::bad_request("Couldn't serialize allowed kinds config"))?;

    let team_repo = TeamRepository::new(pool.clone());
    let team_with_relations = team_repo
        .create_with_admin(
            tenant_id,
            &request.name,
            user_pubkey_hex,
            allowed_kinds_config,
        )
        .await?;

    if is_support {
        tracing::info!(
            "Team created by support admin: team_id={} support_admin={} name={}",
            team_with_relations.team.id,
            &user_pubkey_hex[..8.min(user_pubkey_hex.len())],
            request.name,
        );
    }

    Ok(Json(team_with_relations))
}

pub async fn get_team(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path(team_id): Path<i32>,
) -> ApiResult<Json<TeamWithRelations>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let team_repo = TeamRepository::new(pool.clone());
    let mut team_with_relations = team_repo
        .find_with_relations(tenant_id, team_id)
        .await
        .map_err(|_| ApiError::not_found("Team not found"))?;

    if let Some(set) = fetch_support_admin_set().await {
        mark_support_members(&mut team_with_relations.team_users, &set);
    }

    Ok(Json(team_with_relations))
}

pub async fn update_team(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Json(request): Json<UpdateTeamRequest>,
) -> ApiResult<Json<Team>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, request.id, tenant_id).await?;

    let team_repo = TeamRepository::new(pool.clone());
    let team = team_repo
        .update(tenant_id, request.id, &request.name)
        .await
        .map_err(|_| ApiError::not_found("Team not found"))?;

    Ok(Json(team))
}

pub async fn delete_team(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path(team_id): Path<i32>,
) -> ApiResult<StatusCode> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let team_repo = TeamRepository::new(pool.clone());
    team_repo
        .delete(tenant_id, team_id)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to delete team: {}", e)))?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn add_user(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path(team_id): Path<i32>,
    Json(request): Json<AddTeammateRequest>,
) -> ApiResult<Json<TeamUser>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;
    if !request.role.is_owner_team_role() {
        return Err(ApiError::bad_request("role must be admin or member"));
    }

    let new_user_pubkey = PublicKey::from_hex(&request.user_pubkey)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let user_repo = UserRepository::new(pool.clone());
    let team_repo = TeamRepository::new(pool.clone());

    // Verify the user isn't already a member of the team
    if team_repo
        .is_member(team_id, &new_user_pubkey.to_hex())
        .await?
    {
        return Err(ApiError::BadRequest(
            "User already a member of this team".to_string(),
        ));
    }

    // Ensure user exists (creates if not)
    user_repo
        .find_or_create(tenant_id, &new_user_pubkey)
        .await?;

    // Add the team membership, on the team change log (Synvya: owner_team_events)
    let member_hex = new_user_pubkey.to_hex();
    let mut team_user = add_member_logged(
        &pool,
        &OwnerTeamEvent {
            tenant_id,
            team_id,
            action: "added",
            member_pubkey: &member_hex,
            role: Some(request.role.as_str()),
            actor_pubkey: Some(&user_pubkey_hex),
            by_support: false,
        },
    )
    .await?;

    if let Some(set) = fetch_support_admin_set().await {
        mark_support_members(std::slice::from_mut(&mut team_user), &set);
    }

    Ok(Json(team_user))
}

/// Stop revoked grants at once: drop each from the HTTP RPC cache and from the signer. The
/// database write stands if the signer cannot be told; a restart loads the revoked state.
pub(crate) async fn forget_revoked_bunkers(auth_state: &AuthState, bunker_pubkeys: &[String]) {
    for bunker_pubkey in bunker_pubkeys {
        invalidate_handlers_for_bunker(&auth_state.state.http_handler_cache, bunker_pubkey);
        if let Some(tx) = &auth_state.auth_tx {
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
    }
}

/// Remove a member. The grants they hold on the team's keys are revoked with the membership.
pub async fn remove_user(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path((team_id, user_pubkey)): Path<(i32, String)>,
) -> ApiResult<StatusCode> {
    let pool = auth_state.state.db.clone();
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let removed_user_pubkey =
        PublicKey::from_hex(&user_pubkey).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let team_repo = TeamRepository::new(pool.clone());

    // Check if the user is deleting themselves
    if user_pubkey_hex == removed_user_pubkey.to_hex() {
        // At least one admin has to remain in the team
        let remaining_admin_count = team_repo
            .count_other_admins(team_id, &removed_user_pubkey.to_hex())
            .await?;

        if remaining_admin_count == 0 {
            return Err(ApiError::forbidden(
                "Cannot delete the last admin from the team.",
            ));
        }
    }

    // Remove the team membership, on the team change log (Synvya: owner_team_events)
    let member_hex = removed_user_pubkey.to_hex();
    let revoked = remove_member_logged(
        &pool,
        &OwnerTeamEvent {
            tenant_id,
            team_id,
            action: "removed",
            member_pubkey: &member_hex,
            role: None,
            actor_pubkey: Some(&user_pubkey_hex),
            by_support: false,
        },
    )
    .await?;
    if let Some(revoked) = revoked {
        forget_revoked_bunkers(&auth_state, &revoked).await;
        tracing::info!(
            "Grants revoked on member removal: team={} member={} count={}",
            team_id,
            &member_hex[..8],
            revoked.len()
        );
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn add_key(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path(team_id): Path<i32>,
    Json(request): Json<AddKeyRequest>,
) -> ApiResult<Json<PublicStoredKey>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let keys =
        Keys::parse(&request.secret_key).map_err(|e| ApiError::bad_request(e.to_string()))?;

    // Encrypt the secret key
    let key_manager = get_key_manager().map_err(|e| ApiError::internal(e.to_string()))?;
    let encrypted_secret = key_manager
        .encrypt(keys.secret_key().as_secret_bytes())
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let key_repo = StoredKeyRepository::new(pool.clone());
    let key = key_repo
        .create(
            tenant_id,
            team_id,
            &request.name,
            &keys.public_key().to_hex(),
            &encrypted_secret,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(key.into()))
}

pub async fn remove_key(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path((team_id, pubkey)): Path<(i32, String)>,
) -> ApiResult<StatusCode> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let removed_stored_key_public_key =
        PublicKey::from_hex(&pubkey).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let key_repo = StoredKeyRepository::new(pool.clone());
    key_repo
        .delete_by_pubkey(tenant_id, team_id, &removed_stored_key_public_key.to_hex())
        .await
        .map_err(|_| ApiError::not_found("Key not found"))?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_key(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path((team_id, pubkey)): Path<(i32, String)>,
) -> ApiResult<Json<KeyWithRelations>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let stored_key_public_key =
        PublicKey::from_hex(&pubkey).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let team_repo = TeamRepository::new(pool.clone());
    let key_repo = StoredKeyRepository::new(pool.clone());
    let policy_repo = PolicyRepository::new(pool.clone());
    let auth_repo = AuthorizationRepository::new(pool.clone());

    let team = team_repo
        .find(tenant_id, team_id)
        .await
        .map_err(|_| ApiError::not_found("Team not found"))?;

    let stored_key = key_repo
        .find_by_pubkey(tenant_id, team_id, &stored_key_public_key.to_hex())
        .await
        .map_err(|_| ApiError::not_found("Stored key not found"))?;

    let authorizations = auth_repo
        .find_by_stored_key(tenant_id, stored_key.id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let mut complete_authorizations = Vec::new();

    for auth in authorizations {
        let policy = policy_repo
            .find(auth.policy_id)
            .await
            .map_err(|_| ApiError::not_found("Policy not found"))?;

        complete_authorizations.push(AuthorizationWithRelations {
            authorization: auth.clone(),
            policy,
            // bunker URL is only available at creation time (secret is now hashed)
            bunker_connection_string: None,
        });
    }

    Ok(Json(KeyWithRelations {
        team,
        stored_key: stored_key.into(),
        authorizations: complete_authorizations,
    }))
}

pub async fn add_authorization(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path((team_id, pubkey)): Path<(i32, String)>,
    Json(request): Json<AddAuthorizationRequest>,
) -> ApiResult<Json<AuthorizationCreatedResponse>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let stored_key_public_key =
        PublicKey::from_hex(&pubkey).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let key_repo = StoredKeyRepository::new(pool.clone());
    let policy_repo = PolicyRepository::new(pool.clone());
    let auth_repo = AuthorizationRepository::new(pool.clone());

    let stored_key = key_repo
        .find_by_pubkey(tenant_id, team_id, &stored_key_public_key.to_hex())
        .await
        .map_err(|_| ApiError::not_found("Stored key not found"))?;

    // Verify policy exists and belongs to this team
    if !policy_repo
        .exists_for_team(team_id, request.policy_id)
        .await?
    {
        return Err(ApiError::not_found("Policy not found"));
    }

    // Get pre-computed (secret, hash) from pool - instant, no waiting for bcrypt
    let secret_pool = get_secret_pool().map_err(|e| ApiError::internal(e.to_string()))?;
    let secret_pair = secret_pool
        .get()
        .await
        .ok_or_else(|| ApiError::internal("Secret pool exhausted".to_string()))?;
    let connection_secret = secret_pair.secret;
    let secret_hash = secret_pair.hash;

    // Derive bunker keys from stored_key secret using HKDF with secret_hash as entropy
    // This avoids an extra KMS call at runtime - the signer can re-derive using the same inputs
    let key_manager = get_key_manager().map_err(|e| ApiError::internal(e.to_string()))?;
    let decrypted_stored_key = key_manager
        .decrypt(&stored_key.secret_key)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to decrypt stored key: {}", e)))?;
    let stored_key_secret = nostr_sdk::SecretKey::from_slice(&decrypted_stored_key)
        .map_err(|e| ApiError::internal(format!("Invalid stored key: {}", e)))?;
    let bunker_keys =
        keycast_core::bunker_key::derive_bunker_keys(&stored_key_secret, &secret_hash);

    let relays =
        serde_json::to_value(&request.relays).map_err(|e| ApiError::bad_request(e.to_string()))?;

    // Synvya: an unlabelled grant is the caller's own signing session, so it names the caller as
    // its holder and removing them from the team revokes it. A labelled grant is handed to a
    // delegate (the always-on server's bunker, an operator tool) and outlives whoever minted it.
    let holder = match request.label {
        None => Some(user_pubkey_hex.as_str()),
        Some(_) => None,
    };

    // Create authorization
    let authorization = auth_repo
        .create_for_member(
            tenant_id,
            stored_key.id,
            request.policy_id,
            &secret_hash,
            &bunker_keys.public_key().to_hex(),
            &relays,
            request.max_uses,
            request.expires_at,
            request.label.as_deref(),
            holder,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    // Generate bunker URL - only available at creation time (secret is hashed for storage)
    let bunker_url = Authorization::generate_bunker_url(
        &bunker_keys.public_key().to_hex(),
        connection_secret.expose_secret(),
    );

    Ok(Json(AuthorizationCreatedResponse {
        authorization,
        bunker_url,
    }))
}

pub async fn delete_authorization(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path((team_id, pubkey, auth_id)): Path<(i32, String, i32)>,
) -> ApiResult<StatusCode> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let stored_key_public_key =
        PublicKey::from_hex(&pubkey).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let key_repo = StoredKeyRepository::new(pool.clone());
    let auth_repo = AuthorizationRepository::new(pool.clone());

    // Verify stored key exists and belongs to this team
    let stored_key = key_repo
        .find_by_pubkey(tenant_id, team_id, &stored_key_public_key.to_hex())
        .await
        .map_err(|_| ApiError::not_found("Stored key not found"))?;

    // Delete the authorization
    let deleted = auth_repo
        .delete_for_stored_key(tenant_id, auth_id, stored_key.id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    if !deleted {
        return Err(ApiError::not_found("Authorization not found"));
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn add_policy(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path(team_id): Path<i32>,
    Json(request): Json<CreatePolicyRequest>,
) -> ApiResult<Json<PolicyWithPermissions>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    // Filter to valid permission identifiers
    let permission_configs: Vec<(String, serde_json::Value)> = request
        .permissions
        .into_iter()
        .filter(|p| {
            if AVAILABLE_PERMISSIONS.contains(&p.identifier.as_str()) {
                true
            } else {
                tracing::warn!("Skipping unknown permission identifier: {}", p.identifier);
                false
            }
        })
        .map(|p| (p.identifier, p.config))
        .collect();

    let policy_repo = PolicyRepository::new(pool.clone());
    let policy_with_permissions = policy_repo
        .create_with_permissions(team_id, &request.name, permission_configs)
        .await?;

    Ok(Json(policy_with_permissions))
}

pub async fn verify_admin<'a>(
    pool: &'a PgPool,
    pubkey_hex: &'a str,
    team_id: i32,
    tenant_id: i64,
) -> ApiResult<()> {
    if is_full_admin_by_pubkey(pubkey_hex) {
        return Ok(());
    }

    let pubkey =
        PublicKey::from_hex(pubkey_hex).map_err(|_| ApiError::bad_request("Invalid pubkey"))?;

    let user_repo = UserRepository::new(pool.clone());
    match user_repo.is_team_admin(tenant_id, &pubkey, team_id).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(ApiError::forbidden(
            "You are not authorized to access this team",
        )),
        Err(_) => Err(ApiError::auth("Failed to verify admin status")),
    }
}

fn is_full_admin_by_pubkey(pubkey_hex: &str) -> bool {
    if let Ok(allowed_pubkeys) = std::env::var("ALLOWED_PUBKEYS") {
        if !allowed_pubkeys.is_empty() {
            let allowed: Vec<&str> = allowed_pubkeys.split(',').map(|s| s.trim()).collect();
            return allowed.contains(&pubkey_hex);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Team invitation handlers
// ---------------------------------------------------------------------------

use keycast_core::repositories::TeamInvitationRepository;
use keycast_core::types::team_invitation::{
    generate_invitation_token, InvitationListItem, InvitationPreview, MyInvitation, TeamInvitation,
};

#[derive(Debug, Deserialize)]
pub struct InviteRequest {
    pub email: String,
    pub role: TeamUserRole,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status")]
pub enum InviteResponse {
    #[serde(rename = "added")]
    Added { member: TeamUser },
    #[serde(rename = "invited")]
    Invited { invitation: InvitationListItem },
}

#[derive(Debug, Deserialize)]
pub struct AcceptInvitationRequest {
    pub token: String,
}

#[derive(Debug, Serialize)]
pub struct AcceptInvitationResponse {
    pub team_id: i32,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct PreviewQuery {
    pub token: String,
}

/// The base of the links a team email carries: the app the team lives in.
fn invite_base_url() -> String {
    std::env::var("INVITE_BASE_URL")
        .or_else(|_| std::env::var("BASE_URL"))
        .or_else(|_| std::env::var("APP_URL"))
        .unwrap_or_else(|_| "http://localhost:5173".to_string())
}

/// What a team email says about the team and the admin who sent it.
struct TeamEmailContext {
    /// The admin's name as the invitation list shows it.
    inviter_name: String,
    /// The admin as the email shows them: display name, else email, else `inviter_name`.
    inviter_label: String,
    /// The team's kind-0 display name, else its handle.
    team_display_name: String,
    team_picture: Option<String>,
}

async fn team_email_context(
    pool: &PgPool,
    tenant_id: i64,
    team_id: i32,
    admin_pubkey: &str,
) -> ApiResult<TeamEmailContext> {
    let user_repo = UserRepository::new(pool.clone());
    let team_repo = TeamRepository::new(pool.clone());
    let inviter_name = resolve_display_name(pool, admin_pubkey, tenant_id).await;

    // The admin's email is the most useful fallback when no display name exists.
    let inviter_real_display: Option<String> =
        sqlx::query_as::<_, (Option<String>, Option<String>)>(
            "SELECT display_name, username FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(admin_pubkey)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .and_then(|(dn, un)| {
            dn.filter(|s| !s.is_empty())
                .or_else(|| un.filter(|s| !s.is_empty()))
        });
    let inviter_email_opt = user_repo.get_email(admin_pubkey, tenant_id).await.ok();
    let inviter_label = inviter_real_display
        .or(inviter_email_opt)
        .unwrap_or_else(|| inviter_name.clone());

    let team = team_repo.find(tenant_id, team_id).await?;

    // The team's primary stored key, for the kind-0 profile lookup.
    let team_key_pubkey: Option<String> = sqlx::query_scalar(
        "SELECT pubkey FROM stored_keys
         WHERE tenant_id = $1 AND team_id = $2
         ORDER BY id ASC
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(team_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::internal(format!("Failed to load team key: {}", e)))?;

    // Best-effort kind-0 fetch so the email can show the team's real display
    // name and avatar (same as the accept page). Falls back to the DB handle.
    let profile = if let Some(ref pk) = team_key_pubkey {
        let relays = keycast_core::types::authorization::Authorization::get_bunker_relays();
        crate::nostr_profile::fetch_profile_metadata(pk, &relays).await
    } else {
        None
    };
    let team_display_name = profile
        .as_ref()
        .and_then(|p| p.display_name.clone())
        .unwrap_or_else(|| team.name.clone());
    let team_picture = profile.as_ref().and_then(|p| p.picture.clone());

    Ok(TeamEmailContext {
        inviter_name,
        inviter_label,
        team_display_name,
        team_picture,
    })
}

/// POST /api/teams/:id/invite
/// Invite a user to a team by email. If the user already exists, add them immediately.
/// Otherwise, create an invitation and send an email.
pub async fn invite_user(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path(team_id): Path<i32>,
    headers: axum::http::HeaderMap,
    Json(request): Json<InviteRequest>,
) -> ApiResult<Json<InviteResponse>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;
    if !request.role.is_owner_team_role() {
        return Err(ApiError::bad_request("role must be admin or member"));
    }

    // Normalize email
    let email = request.email.trim().to_lowercase();

    let redis = crate::rate_limit::shared_redis();
    if !crate::rate_limit::allow_request(redis, "team_invite", tenant_id, &headers, Some(&email))
        .await
    {
        return Err(ApiError::TooManyRequests);
    }

    // Basic email validation
    if !email.contains('@') || email.len() < 5 {
        return Err(ApiError::bad_request("Invalid email address"));
    }

    let role_str = request.role.as_str();
    let user_repo = UserRepository::new(pool.clone());
    let team_repo = TeamRepository::new(pool.clone());
    let invite_repo = TeamInvitationRepository::new(pool.clone());

    // Check if calling user is inviting themselves
    let caller_email: Option<String> =
        sqlx::query_scalar("SELECT email FROM users WHERE pubkey = $1 AND tenant_id = $2")
            .bind(&user_pubkey_hex)
            .bind(tenant_id)
            .fetch_optional(&pool)
            .await
            .map_err(|e| ApiError::internal(format!("Failed to look up caller email: {}", e)))?;

    if let Some(ref caller_email) = caller_email {
        if caller_email.to_lowercase() == email {
            return Err(ApiError::bad_request("Cannot invite yourself"));
        }
    }

    // Check if user with this email already exists
    let existing_pubkey = user_repo.find_pubkey_by_email(&email, tenant_id).await?;

    match existing_pubkey {
        Some(pubkey) => {
            // User exists — add directly
            if team_repo.is_member(team_id, &pubkey).await? {
                return Err(ApiError::conflict("Already a team member"));
            }

            // Ensure user record exists
            let pk = PublicKey::from_hex(&pubkey)
                .map_err(|_| ApiError::internal("Invalid stored pubkey"))?;
            user_repo.find_or_create(tenant_id, &pk).await?;

            let team_user = add_member_logged(
                &pool,
                &OwnerTeamEvent {
                    tenant_id,
                    team_id,
                    action: "added",
                    member_pubkey: &pubkey,
                    role: Some(role_str),
                    actor_pubkey: Some(&user_pubkey_hex),
                    by_support: false,
                },
            )
            .await?;

            // Synvya: tell the person, since nothing else does (team-invite-by-email.md).
            // Best effort: the membership is written either way.
            match team_email_context(&pool, tenant_id, team_id, &user_pubkey_hex).await {
                Ok(ctx) => {
                    let sign_in_url = format!("{}/sign-in", invite_base_url());
                    match crate::email_service::EmailService::new().await {
                        Ok(email_service) => {
                            if let Err(e) = email_service
                                .send_team_added_email(
                                    &email,
                                    &ctx.team_display_name,
                                    ctx.team_picture.as_deref(),
                                    &ctx.inviter_label,
                                    role_str,
                                    &sign_in_url,
                                )
                                .await
                            {
                                tracing::error!(
                                    "Failed to send team added email to {}: {}",
                                    email,
                                    e
                                );
                            }
                        }
                        Err(e) => tracing::error!("Failed to initialize email service: {}", e),
                    }
                }
                Err(e) => tracing::error!("Team added email not sent to {}: {:?}", email, e),
            }

            Ok(Json(InviteResponse::Added { member: team_user }))
        }
        None => {
            // User does not exist — create invitation
            if invite_repo
                .find_pending_by_email(team_id, &email)
                .await?
                .is_some()
            {
                return Err(ApiError::conflict(
                    "Invitation already pending for this email",
                ));
            }

            let token = generate_invitation_token();

            let invitation = invite_repo
                .create(
                    team_id,
                    tenant_id,
                    &email,
                    role_str,
                    &token,
                    &user_pubkey_hex,
                )
                .await?;
            // On the team change log (Synvya: owner_team_events). The invitation repository keeps
            // its own connection, so the log entry follows it.
            record_owner_team_invitation(
                &pool,
                &OwnerTeamInvitationEvent {
                    tenant_id,
                    team_id,
                    action: "invited",
                    email: &email,
                    role: role_str,
                    actor_pubkey: &user_pubkey_hex,
                },
            )
            .await?;

            let TeamEmailContext {
                inviter_name,
                inviter_label,
                team_display_name,
                team_picture,
            } = team_email_context(&pool, tenant_id, team_id, &user_pubkey_hex).await?;
            let invite_url = format!("{}/accept-invite?token={}", invite_base_url(), token);

            // Send invitation email
            match crate::email_service::EmailService::new().await {
                Ok(email_service) => {
                    if let Err(e) = email_service
                        .send_team_invite_email(
                            &email,
                            &team_display_name,
                            team_picture.as_deref(),
                            &inviter_label,
                            role_str,
                            invitation.expires_at,
                            &invite_url,
                        )
                        .await
                    {
                        tracing::error!("Failed to send team invite email to {}: {}", email, e);
                    }
                }
                Err(e) => {
                    tracing::error!("Failed to initialize email service: {}", e);
                }
            }

            let list_item = InvitationListItem {
                id: invitation.id,
                email: invitation.email,
                role: invitation.role,
                invited_by: inviter_name,
                created_at: invitation.created_at,
                expires_at: invitation.expires_at,
                accepted_at: invitation.accepted_at,
                revoked_at: invitation.revoked_at,
            };

            Ok(Json(InviteResponse::Invited {
                invitation: list_item,
            }))
        }
    }
}

/// GET /api/teams/:id/invitations
/// List all invitations for a team.
pub async fn list_invitations(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path(team_id): Path<i32>,
) -> ApiResult<Json<Vec<InvitationListItem>>> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    let invite_repo = TeamInvitationRepository::new(pool.clone());
    let invitations = invite_repo.list_by_team(team_id, tenant_id).await?;

    // Collect unique inviter pubkeys for batch display name resolution
    let mut items = Vec::with_capacity(invitations.len());
    for inv in invitations {
        let inviter_name = resolve_display_name(&pool, &inv.invited_by, tenant_id).await;
        items.push(InvitationListItem {
            id: inv.id,
            email: inv.email,
            role: inv.role,
            invited_by: inviter_name,
            created_at: inv.created_at,
            expires_at: inv.expires_at,
            accepted_at: inv.accepted_at,
            revoked_at: inv.revoked_at,
        });
    }

    Ok(Json(items))
}

/// DELETE /api/teams/:id/invitations/:invitation_id
/// Revoke a pending invitation.
pub async fn revoke_invitation(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Path((team_id, invitation_id)): Path<(i32, i32)>,
) -> ApiResult<StatusCode> {
    let tenant_id = tenant.0.id;
    verify_admin(&pool, &user_pubkey_hex, team_id, tenant_id).await?;

    // Withdraw it, on the team change log (Synvya: owner_team_events)
    if !withdraw_invitation_logged(&pool, tenant_id, team_id, invitation_id, &user_pubkey_hex)
        .await?
    {
        return Err(ApiError::not_found(
            "Invitation not found or already resolved",
        ));
    }

    Ok(StatusCode::NO_CONTENT)
}

/// GET /api/invitations/preview?token=...
/// Public endpoint — returns enough info to render the invite landing page.
pub async fn preview_invitation(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    axum::extract::Query(query): axum::extract::Query<PreviewQuery>,
) -> ApiResult<Json<InvitationPreview>> {
    let tenant_id = tenant.0.id;

    let invite_repo = TeamInvitationRepository::new(pool.clone());
    let invitation = invite_repo
        .find_valid_by_token(&query.token)
        .await?
        .ok_or_else(|| ApiError::not_found("Invitation not found or expired"))?;

    // Verify tenant match
    if invitation.tenant_id != tenant_id {
        return Err(ApiError::not_found("Invitation not found or expired"));
    }

    Ok(Json(preview_of(&pool, tenant_id, &invitation).await?))
}

/// The preview of one invitation: the team, its key, the role and who invited.
async fn preview_of(
    pool: &PgPool,
    tenant_id: i64,
    invitation: &TeamInvitation,
) -> ApiResult<InvitationPreview> {
    // Resolve team name
    let team_repo = TeamRepository::new(pool.clone());
    let team = team_repo.find(tenant_id, invitation.team_id).await?;

    // Resolve team's primary stored key pubkey (deterministic: earliest id wins).
    // `None` if the team has no stored keys — keeps field shape stable for clients.
    let team_key_pubkey: Option<String> = sqlx::query_scalar(
        "SELECT pubkey FROM stored_keys
         WHERE tenant_id = $1 AND team_id = $2
         ORDER BY id ASC
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(invitation.team_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::internal(format!("Failed to load team key: {}", e)))?;

    // Resolve inviter display name and email. The invitee reads the name, so a
    // known email beats the pubkey prefix when the inviter set no name.
    let user_repo = UserRepository::new(pool.clone());
    let invited_by_email = user_repo
        .get_email(&invitation.invited_by, tenant_id)
        .await
        .ok();
    let inviter_name = match (
        resolve_set_name(pool, &invitation.invited_by, tenant_id).await,
        invited_by_email.as_ref(),
    ) {
        (Some(name), _) => name,
        (None, Some(email)) if !email.is_empty() => email.clone(),
        (None, _) => pubkey_prefix(&invitation.invited_by),
    };

    Ok(InvitationPreview {
        team_name: team.name,
        team_key_pubkey,
        role: invitation.role.clone(),
        invited_by_display_name: inviter_name,
        invited_by_email,
        expires_at: invitation.expires_at,
        email: invitation.email.clone(),
    })
}

/// GET /api/invitations/mine
/// Synvya. The open invitations to the session's email, oldest first, each with its token for
/// `POST /api/invitations/accept`. An unverified email gets none: the token is what the
/// invitation email gives that address. Design: stores-onboarding.md in the Synvya docs repo.
pub async fn list_my_invitations(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
) -> ApiResult<Json<Vec<MyInvitation>>> {
    let tenant_id = tenant.0.id;
    let found: Option<(Option<String>, bool)> = sqlx::query_as(
        "SELECT email, email_verified FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&user_pubkey_hex)
    .bind(tenant_id)
    .fetch_optional(&pool)
    .await
    .map_err(|e| ApiError::internal(format!("Failed to load the user: {}", e)))?;
    let email = match found {
        Some((Some(email), true)) if !email.trim().is_empty() => email,
        _ => return Ok(Json(Vec::new())),
    };

    let invitations = TeamInvitationRepository::new(pool.clone())
        .list_open_for_email(tenant_id, &email)
        .await?;
    let mut items = Vec::with_capacity(invitations.len());
    for invitation in &invitations {
        items.push(MyInvitation {
            token: invitation.token.clone(),
            preview: preview_of(&pool, tenant_id, invitation).await?,
        });
    }
    Ok(Json(items))
}

/// POST /api/invitations/accept
/// Accept a team invitation. Requires authenticated session.
pub async fn accept_invitation(
    tenant: crate::api::tenant::TenantExtractor,
    State(pool): State<PgPool>,
    UcanAuth {
        pubkey: user_pubkey_hex,
        ..
    }: UcanAuth,
    Json(request): Json<AcceptInvitationRequest>,
) -> ApiResult<Json<AcceptInvitationResponse>> {
    let tenant_id = tenant.0.id;

    let invite_repo = TeamInvitationRepository::new(pool.clone());

    // Find valid invitation
    let invitation = invite_repo
        .find_valid_by_token(&request.token)
        .await?
        .ok_or_else(|| ApiError::not_found("Invitation not found or expired"))?;

    // Verify tenant match
    if invitation.tenant_id != tenant_id {
        return Err(ApiError::not_found("Invitation not found or expired"));
    }

    // Get the authenticated user's email
    let user_repo = UserRepository::new(pool.clone());
    let user_email: String = user_repo
        .get_email(&user_pubkey_hex, tenant_id)
        .await
        .map_err(|_| ApiError::bad_request("Could not retrieve your email address"))?;

    // Verify email match (case-insensitive)
    if user_email.to_lowercase() != invitation.email.to_lowercase() {
        return Err(ApiError::forbidden(
            "This invitation was sent to a different email address",
        ));
    }

    // Check if already a team member
    let team_repo = TeamRepository::new(pool.clone());
    if team_repo
        .is_member(invitation.team_id, &user_pubkey_hex)
        .await?
    {
        return Err(ApiError::conflict("You are already a member of this team"));
    }

    // Add to team, on the team change log (Synvya: owner_team_events)
    add_member_logged(
        &pool,
        &OwnerTeamEvent {
            tenant_id,
            team_id: invitation.team_id,
            action: "joined",
            member_pubkey: &user_pubkey_hex,
            role: Some(&invitation.role),
            actor_pubkey: Some(&user_pubkey_hex),
            by_support: false,
        },
    )
    .await?;

    // Mark invitation as accepted
    invite_repo
        .accept(&request.token, &user_pubkey_hex)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to mark invitation as accepted: {}", e)))?;

    Ok(Json(AcceptInvitationResponse {
        team_id: invitation.team_id,
        role: invitation.role,
    }))
}

/// Resolve a pubkey to a display name, falling back to truncated pubkey.
async fn resolve_display_name(pool: &PgPool, pubkey: &str, tenant_id: i64) -> String {
    resolve_set_name(pool, pubkey, tenant_id)
        .await
        .unwrap_or_else(|| pubkey_prefix(pubkey))
}

/// The display name or username the person set, if any.
pub(crate) async fn resolve_set_name(
    pool: &PgPool,
    pubkey: &str,
    tenant_id: i64,
) -> Option<String> {
    let result: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT display_name, username FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(pubkey)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .unwrap_or(None);

    match result {
        Some((Some(display_name), _)) if !display_name.is_empty() => Some(display_name),
        Some((_, Some(username))) if !username.is_empty() => Some(username),
        _ => None,
    }
}

pub(crate) fn pubkey_prefix(pubkey: &str) -> String {
    format!("{}…", &pubkey[..8.min(pubkey.len())])
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::HashSet;

    fn fake_team_user(pubkey: &str, role: TeamUserRole) -> TeamUser {
        let now = Utc::now();
        TeamUser {
            user_pubkey: pubkey.to_string(),
            team_id: 1,
            role,
            email: None,
            display_name: None,
            created_at: now,
            updated_at: now,
            is_support_member: false,
        }
    }

    #[test]
    fn mark_support_members_flags_only_pubkeys_in_set() {
        let support = "aaaa".to_string();
        let owner = "bbbb".to_string();
        let mut rows = vec![
            fake_team_user(&support, TeamUserRole::Member),
            fake_team_user(&owner, TeamUserRole::Admin),
        ];
        let set: HashSet<String> = [support.clone()].into_iter().collect();

        mark_support_members(&mut rows, &set);

        assert!(rows[0].is_support_member, "support pubkey must be flagged");
        assert!(
            !rows[1].is_support_member,
            "owner pubkey must NOT be flagged"
        );
    }

    #[test]
    fn mark_support_members_is_idempotent() {
        let pk = "cccc".to_string();
        let mut rows = vec![fake_team_user(&pk, TeamUserRole::Member)];
        let set: HashSet<String> = [pk.clone()].into_iter().collect();

        mark_support_members(&mut rows, &set);
        mark_support_members(&mut rows, &set);

        assert!(rows[0].is_support_member);
    }

    #[test]
    fn mark_support_members_empty_set_is_noop() {
        let mut rows = vec![fake_team_user("dddd", TeamUserRole::Admin)];
        let set: HashSet<String> = HashSet::new();

        mark_support_members(&mut rows, &set);

        assert!(!rows[0].is_support_member);
    }

    #[test]
    fn mark_support_members_does_not_clear_preexisting_flag() {
        // If a row was already marked (e.g. enriched upstream), a subsequent
        // pass with a smaller set must not unset it.
        let mut rows = vec![fake_team_user("eeee", TeamUserRole::Member)];
        rows[0].is_support_member = true;
        let set: HashSet<String> = HashSet::new();

        mark_support_members(&mut rows, &set);

        assert!(
            rows[0].is_support_member,
            "preexisting true flag must be preserved"
        );
    }
}

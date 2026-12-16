use axum::{
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post, put},
    Router,
};
use keycast_core::authorization_channel::AuthorizationSender;
use sqlx::PgPool;
use std::sync::Arc;

use crate::api::http::{
    admin, atproto, atproto_oauth, auth, buyer_teams, claim, confirmations, headless, magic_link,
    metrics, nostr_rpc, oauth, policies, teams,
};
use crate::state::KeycastState;
use axum::response::Json as AxumJson;
use serde_json::Value as JsonValue;

// State wrapper to pass state to auth handlers
#[derive(Clone)]
pub struct AuthState {
    pub state: Arc<KeycastState>,
    pub auth_tx: Option<AuthorizationSender>,
}

/// Build API routes - pure JSON endpoints, no HTML
/// Returns unrooted Router that can be nested at any path (e.g., /api, /v1, etc.)
pub fn api_routes(
    pool: PgPool,
    state: Arc<KeycastState>,
    auth_cors: tower_http::cors::CorsLayer,
    public_cors: tower_http::cors::CorsLayer,
    auth_tx: Option<AuthorizationSender>,
) -> Router {
    tracing::debug!("Building routes");

    let auth_state = AuthState { state, auth_tx };

    // Routes that need restricted CORS (first-party only + credentials)
    // These endpoints accept user credentials and must prevent phishing
    let first_party_routes = Router::new()
        .route("/auth/register", post(auth::register))
        .route("/auth/login", post(auth::login))
        .route("/oauth/login", post(oauth::oauth_login))
        .route("/oauth/register", post(oauth::oauth_register))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Logout route - restricted CORS with credentials
    // This endpoint clears the first-party session cookie, so it must use
    // auth_cors rather than wildcard public CORS.
    let logout_route = Router::new()
        .route("/auth/logout", post(auth::logout))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // verify_email needs auth_state for key_manager (to decrypt keys and issue UCAN)
    let verify_email_route = Router::new()
        .route("/auth/verify-email", post(auth::verify_email))
        .with_state(auth_state.clone());

    let email_routes = Router::new()
        .route("/auth/forgot-password", post(auth::forgot_password))
        .route("/auth/reset-password", post(auth::reset_password))
        .route("/auth/resend-verification", post(auth::resend_verification))
        .with_state(pool.clone());

    // Email-link sign-in: called from each merchant's orders app, so public CORS
    let magic_link_routes = Router::new()
        .route("/auth/magic-link", post(magic_link::request_magic_link))
        .route(
            "/auth/magic-link/verify",
            post(magic_link::verify_magic_link),
        )
        .route(
            "/customer/account",
            delete(magic_link::delete_customer_account),
        )
        .route(
            "/customer/authorizations",
            get(magic_link::list_customer_apps),
        )
        .route(
            "/customer/authorizations/revoke",
            post(magic_link::revoke_customer_app),
        )
        // Whose session this is, for Synvya Server's buyer session.
        .route("/customer/session", get(buyer_teams::customer_session))
        // Buyer teams. Each path is also in `is_customer_route`; the generic /teams routes
        // stay closed on the customer hostname.
        .route(
            "/customer/teams",
            get(buyer_teams::list_my_teams).post(buyer_teams::create_my_team),
        )
        .route(
            "/customer/teams/members",
            get(buyer_teams::list_my_team_members),
        )
        .route("/customer/teams/invite", post(buyer_teams::invite_member))
        .route(
            "/customer/teams/accept",
            post(buyer_teams::accept_team_invitation),
        )
        .route(
            "/customer/teams/role",
            post(buyer_teams::change_member_role),
        )
        .route("/customer/teams/remove", post(buyer_teams::remove_member))
        .route(
            "/customer/teams/invitations",
            get(buyer_teams::list_team_invitations),
        )
        .route(
            "/customer/teams/invitations/withdraw",
            post(buyer_teams::withdraw_team_invitation),
        )
        // Synvya: what an invitation is, from its link, before sign-in (no session).
        .route(
            "/customer/teams/invitations/preview",
            get(buyer_teams::preview_team_invitation),
        )
        // Synvya: the member confirms a team change that answered 428 (store API contract §14.5).
        .route(
            "/customer/confirmations/:token",
            post(confirmations::confirm),
        )
        // Synvya: a new link for an expired confirmation (store API contract §14.5).
        .route(
            "/customer/confirmations/:token/renew",
            post(confirmations::renew),
        )
        // Synvya: what a confirmation link is, before sign-in, with no session (§14.6).
        .route(
            "/customer/confirmations/:token/preview",
            get(confirmations::preview),
        )
        .route(
            "/customer/teams/grant",
            post(buyer_teams::grant_on_team_key),
        )
        // Synvya: the buyer's own display name, shown to teammates (display_name.rs)
        .route(
            "/customer/display-name",
            get(super::display_name::get_customer_display_name)
                .put(super::display_name::set_customer_display_name),
        )
        .layer(public_cors.clone())
        .with_state(auth_state.clone());

    // OAuth routes (no authentication required for initial authorize request)
    // Public CORS - third parties use authorization_code grant (never see passwords)
    let oauth_routes = Router::new()
        .route("/oauth/auth-status", get(oauth::auth_status))
        .route("/oauth/authorize", get(oauth::authorize_get))
        .route("/oauth/authorize", post(oauth::authorize_post))
        .route("/oauth/token", post(oauth::token))
        .route("/oauth/poll", get(oauth::poll)) // iOS PWA polling endpoint
        .route("/oauth/connect", post(oauth::connect_post))
        .layer(public_cors.clone())
        .with_state(auth_state.clone());

    let atproto_oauth_routes = Router::new()
        .route("/atproto/oauth/par", post(atproto_oauth::par))
        .route("/atproto/oauth/authorize", get(atproto_oauth::authorize))
        .route("/atproto/oauth/token", post(atproto_oauth::token))
        .layer(public_cors.clone())
        .with_state(pool.clone());

    // nostr-login connect routes (wildcard path to capture nostrconnect:// URI)
    let connect_routes = Router::new()
        .route("/connect/*nostrconnect", get(oauth::connect_get))
        .with_state(auth_state.clone());

    // Fast signing endpoint (needs AuthState for key_manager access)
    let signing_routes = Router::new()
        .route("/user/sign", post(auth::sign_event))
        .with_state(auth_state.clone());

    // NIP-46 RPC endpoint (OAuth access token auth, public CORS for third-party apps)
    let nostr_rpc_routes = Router::new()
        .route("/nostr", post(nostr_rpc::nostr_rpc))
        .with_state(auth_state.clone());

    // Protected user routes (authentication required via UCAN cookie)
    // Need auth_cors (restricted origins + credentials) since they use cookies
    let user_routes = Router::new()
        .route("/user/bunker", get(auth::get_bunker_url))
        .route("/user/pubkey", get(auth::get_pubkey))
        .route("/user/account", get(auth::get_account_status))
        .route("/user/profile", get(auth::get_profile))
        .route("/user/atproto/status", get(atproto::atproto_status))
        .route("/user/sessions", get(auth::list_sessions))
        .route("/user/permissions", get(auth::list_permissions))
        .route("/user/sessions/disconnect", post(auth::disconnect_client))
        .route("/user/atproto/enable", post(atproto::enable_atproto))
        .route("/user/atproto/disable", post(atproto::disable_atproto))
        .route(
            "/user/verify-password",
            post(auth::verify_password_for_export),
        )
        .route("/user/change-password", post(auth::change_password))
        .layer(auth_cors.clone())
        .with_state(pool.clone());

    let internal_service_routes = Router::new()
        .route(
            "/internal/atproto/state",
            post(atproto::internal_sync_atproto),
        )
        .with_state(pool.clone());

    // Profile update route needs auth_state for key access (divine-name-server NIP-98 auth)
    let profile_update_routes = Router::new()
        .route("/user/profile", post(auth::update_profile))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Bunker routes (need AuthState for key_manager and auth_tx)
    let bunker_routes = Router::new()
        .route("/user/bunker/create", post(auth::create_bunker))
        .route("/user/sessions/revoke", post(auth::revoke_session))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Account deletion - public CORS so third-party OAuth apps can delete accounts
    // UCAN as Bearer (native / third-party apps) or as the session cookie
    // (the Synvya web apps). Auth CORS: a credentialed browser request needs
    // an echoed origin, which the public policy's `*` cannot give — that was
    // "Failed to fetch" on every restaurant deletion until 2026-09-08.
    let account_delete_route = Router::new()
        .route("/user/account", delete(auth::delete_account))
        .with_state(auth_state.clone());

    // Key export route (needs AuthState for key_manager)
    let key_export_routes = Router::new()
        .route("/user/export-key", post(auth::export_key))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Synvya: the staff challenge, signed with the person's key for a session
    // whose origin is in STAFF_CHALLENGE_ORIGINS (staff_challenge.rs)
    let staff_challenge_route = Router::new()
        .route(
            "/user/staff-challenge/sign",
            post(super::staff_challenge::sign_staff_challenge),
        )
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Synvya: the person's own display name, shown to teammates (display_name.rs)
    let display_name_route = Router::new()
        .route(
            "/user/display-name",
            get(super::display_name::get_display_name).put(super::display_name::set_display_name),
        )
        .layer(auth_cors.clone())
        .with_state(pool.clone());

    // Change key route (needs AuthState for key_manager and auth_tx)
    let change_key_route = Router::new()
        .route("/user/change-key", post(auth::change_key))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // NIP-05 discovery route (public, no auth required)
    let discovery_route = Router::new()
        .route("/.well-known/nostr.json", get(nostr_discovery_public))
        .with_state(pool.clone());

    // Policy discovery routes (public, no auth required)
    let policy_routes = Router::new()
        .route("/policies", get(policies::list_policies))
        .route("/policies/:slug", get(policies::get_policy))
        .with_state(pool.clone());

    // Headless auth routes (embedded flow for web + native mobile apps)
    // Public CORS - token exchange still requires PKCE for security
    let headless_routes = Router::new()
        .route("/headless/register", post(headless::headless_register))
        .route("/headless/login", post(headless::headless_login))
        .route("/headless/authorize", post(headless::headless_authorize))
        .with_state(auth_state.clone());

    // Admin routes (for preloaded accounts and claim tokens)
    // Restricted CORS - requires UCAN auth with ALLOWED_PUBKEYS whitelist
    let admin_routes = Router::new()
        .route("/admin/status", get(admin::get_admin_status))
        .route("/admin/token", get(admin::get_admin_token))
        .route("/admin/preload-user", post(admin::preload_user))
        .route("/admin/user-token", post(admin::get_user_token))
        .route(
            "/admin/claim-tokens",
            get(admin::get_claim_token).post(admin::create_claim_token),
        )
        .route(
            "/admin/claim-tokens/batch",
            post(admin::batch_create_claim_tokens),
        )
        .route(
            "/admin/claim-tokens/stats",
            get(admin::get_claim_token_stats),
        )
        .route("/admin/user-lookup", get(admin::get_user_lookup))
        .route("/admin/user-teams", get(admin::get_user_teams))
        .route("/admin/team-lookup", get(admin::get_team_lookup))
        // Lean (id, name) listing of all teams in the tenant — no pagination,
        // intended for pickers. Registered BEFORE `/admin/teams/:id/members`
        // because axum matches routes in declared order; the static path must
        // come first to avoid `:id` swallowing the literal "names".
        .route("/admin/team-names", get(admin::get_team_names))
        .route("/admin/teams/:id/members", get(admin::get_team_members))
        .route(
            "/admin/authorizations/:id/revoke",
            post(admin::revoke_authorization),
        )
        .route(
            "/admin/teams/:id/support-access",
            post(admin::grant_team_support_access).delete(admin::release_team_support_access),
        )
        .route(
            "/admin/support-admins",
            get(admin::list_support_admins).post(admin::add_support_admin),
        )
        .route(
            "/admin/support-admins/:pubkey",
            delete(admin::remove_support_admin),
        )
        // Operator-side account deletion (sign-up approval). Refuses while the
        // person still belongs to a team.
        .route("/admin/users/:pubkey", delete(admin::delete_user))
        .route(
            "/admin/customer-origins",
            get(admin::list_customer_origins)
                .post(admin::add_customer_origin)
                .delete(admin::remove_customer_origin),
        )
        // Buyer teams in the customer tenant, for Synvya Server
        .route(
            "/admin/customer-teams",
            get(buyer_teams::admin_list_customer_teams).post(buyer_teams::admin_create_team),
        )
        .route(
            "/admin/customer-teams/:team_pubkey",
            delete(buyer_teams::admin_delete_team),
        )
        .route(
            "/admin/customer-teams/:team_pubkey/members",
            get(buyer_teams::admin_list_team_members),
        )
        .route(
            "/admin/customer-teams/:team_pubkey/admins",
            post(buyer_teams::admin_add_team_admin),
        )
        .route(
            "/admin/customer-teams/:team_pubkey/members/:member_pubkey",
            delete(buyer_teams::admin_remove_team_member),
        )
        // The team change log and the signing log, for Synvya Server's account activity and
        // support lookups
        .route(
            "/admin/customer-team-events",
            get(buyer_teams::admin_list_team_events),
        )
        // Synvya: the owner tenant's team change log, for the store's staff records
        .route(
            "/admin/owner-team-events",
            get(super::owner_team_events::list_events),
        )
        .route(
            "/admin/customer-signing-activity/:event_id",
            get(buyer_teams::admin_get_signing_activity),
        )
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Claim routes (public, accessed via email link)
    // Users claim preloaded accounts by setting email/password
    let claim_routes = Router::new()
        .route("/claim", get(claim::claim_get).post(claim::claim_post))
        .with_state(auth_state.clone());

    // Prometheus metrics endpoint (public, no auth required)
    // Uses in-memory atomic counters - no database access needed
    let metrics_route = Router::new().route("/metrics", get(metrics::metrics));

    // API documentation route (public)
    let docs_route = Router::new().route("/docs/openapi.json", get(openapi_spec));

    // Protected team routes (authentication required)
    let team_routes = Router::new()
        .route("/teams", get(teams::list_teams))
        .route("/teams", post(teams::create_team))
        .route("/teams/:id", get(teams::get_team))
        .route("/teams/:id", put(teams::update_team))
        .route("/teams/:id", delete(teams::delete_team))
        .route("/teams/:id/users", post(teams::add_user))
        .route("/teams/:id/keys", post(teams::add_key))
        .route("/teams/:id/keys/:pubkey", get(teams::get_key))
        .route("/teams/:id/keys/:pubkey", delete(teams::remove_key))
        .route(
            "/teams/:id/keys/:pubkey/authorizations",
            post(teams::add_authorization),
        )
        .route(
            "/teams/:id/keys/:pubkey/authorizations/:auth_id",
            delete(teams::delete_authorization),
        )
        .route("/teams/:id/policies", post(teams::add_policy))
        .route("/teams/:id/invite", post(teams::invite_user))
        .route("/teams/:id/invitations", get(teams::list_invitations))
        .route(
            "/teams/:id/invitations/:invitation_id",
            delete(teams::revoke_invitation),
        )
        .with_state(pool.clone());

    // Member removal revokes the member's grants, so it tells the signer (needs auth_tx)
    let team_member_removal_route = Router::new()
        .route(
            "/teams/:id/users/:user_public_key",
            delete(teams::remove_user),
        )
        .with_state(auth_state.clone());

    // Invitation routes (mixed auth: preview is public, accept requires auth)
    let invitation_preview_route = Router::new()
        .route("/invitations/preview", get(teams::preview_invitation))
        .with_state(pool.clone());

    let invitation_accept_route = Router::new()
        .route("/invitations/accept", post(teams::accept_invitation))
        .route("/invitations/mine", get(teams::list_my_invitations))
        .with_state(pool);

    // Combine routes
    // First-party routes have restricted CORS (prevent phishing)
    // Authenticated routes have restricted CORS (need cookies)
    // Public routes have wildcard CORS (third-party safe, no credentials)
    Router::new()
        .merge(first_party_routes) // Has auth_cors (credentials, accepts passwords)
        .merge(user_routes) // Has auth_cors (authenticated, needs cookies)
        .merge(internal_service_routes) // Service-authenticated route, not browser-facing
        .merge(profile_update_routes) // Has auth_cors (needs key_manager for divine-names)
        .merge(bunker_routes) // Has auth_cors (bunker creation)
        .merge(key_export_routes) // Has auth_cors (authenticated, needs cookies)
        .merge(change_key_route) // Has auth_cors (authenticated, needs cookies)
        .merge(staff_challenge_route) // Has auth_cors (authenticated, needs cookies)
        .merge(display_name_route) // Has auth_cors (authenticated, needs cookies)
        .merge(logout_route) // Has auth_cors (credentialed cookie logout)
        .merge(account_delete_route.layer(auth_cors.clone())) // Auth CORS - session cookie from the Synvya web apps; Bearer still accepted
        .merge(verify_email_route.layer(public_cors.clone())) // Public CORS - same-origin sets cookie, cross-origin uses Bearer
        .merge(email_routes.layer(public_cors.clone()))
        .merge(magic_link_routes) // Has public_cors (called from each merchant's orders app)
        .merge(oauth_routes) // Has public_cors (third-party safe)
        .merge(atproto_oauth_routes)
        .merge(connect_routes.layer(public_cors.clone()))
        .merge(signing_routes.layer(public_cors.clone()))
        .merge(nostr_rpc_routes.layer(public_cors.clone())) // NIP-46 RPC for OAuth apps
        .merge(team_routes.layer(auth_cors.clone())) // Team routes need credentials
        .merge(team_member_removal_route.layer(auth_cors.clone()))
        .merge(invitation_preview_route.layer(auth_cors.clone())) // Auth CORS - token-gated but clients may send credentials
        .merge(invitation_accept_route.layer(auth_cors.clone())) // Auth - accept invite needs session
        .merge(discovery_route.layer(public_cors.clone()))
        .merge(policy_routes.layer(public_cors.clone())) // Public - available to third-party OAuth apps
        .merge(headless_routes.layer(public_cors.clone())) // Public CORS - embedded flow for web + mobile (PKCE protects token exchange)
        .merge(admin_routes) // Admin routes for preloaded accounts (has auth_cors)
        .merge(claim_routes.layer(public_cors.clone())) // Public - claim preloaded accounts
        .merge(metrics_route.layer(public_cors.clone())) // Public - Prometheus metrics
        .merge(docs_route.layer(public_cors))
        .fallback(api_not_found) // Return 404 for unmatched API routes
        .layer(axum::middleware::from_fn(
            crate::api::tenant::customer_tenant_guard,
        ))
}

/// Serve OpenAPI specification as JSON
async fn openapi_spec() -> AxumJson<JsonValue> {
    let yaml_content = include_str!("../../../openapi.yaml");
    let spec: JsonValue = serde_yaml::from_str(yaml_content).expect("Failed to parse OpenAPI spec");
    AxumJson(spec)
}

/// Fallback handler for unmatched API routes - returns 404
async fn api_not_found() -> impl IntoResponse {
    (StatusCode::NOT_FOUND, "Not found")
}

/// NIP-05 discovery endpoint for nostr-login integration
/// This should be mounted at root level in main.rs, not under /api
pub async fn nostr_discovery_public(
    tenant: crate::api::tenant::TenantExtractor,
    axum::extract::State(pool): axum::extract::State<PgPool>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> impl axum::response::IntoResponse {
    use axum::body::Body;
    use axum::http::{header, StatusCode};
    use axum::response::Response;
    use keycast_core::repositories::UserRepository;

    let tenant_id = tenant.0.id;

    // Check if "name" query parameter is provided
    if let Some(name) = params.get("name") {
        // Look up user by username in this tenant
        let user_repo = UserRepository::new(pool.clone());
        let result = user_repo
            .find_pubkey_by_username(name, tenant_id)
            .await
            .ok()
            .flatten();

        if let Some(pubkey) = result {
            // Return NIP-05 response with user's pubkey
            let response = serde_json::json!({
                "names": {
                    name: pubkey
                }
            });

            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                .body(Body::from(serde_json::to_string(&response).unwrap()))
                .unwrap();
        }
    }

    // Get relay URL from tenant settings or BUNKER_RELAYS env var
    let relay_url = tenant.0.relay_url();

    // Get API base URL from headers or APP_URL env var
    let api_base_url = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|v| v.to_str().ok())
        .map(|host| {
            let proto = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_else(|| {
                    if host.contains(":443") || !host.contains(":") {
                        "https"
                    } else {
                        "http"
                    }
                });
            format!("{}://{}", proto, host)
        })
        .or_else(|| std::env::var("APP_URL").ok())
        .or_else(|| std::env::var("VITE_DOMAIN").ok())
        .unwrap_or_else(|| "http://localhost:3000".to_string());

    // Return default nostr-login discovery info if no name or name not found
    let discovery = serde_json::json!({
        "nip46": {
            "relay": relay_url,
            "nostrconnect_url": format!("{}/api/connect/<nostrconnect>", api_base_url.trim_end_matches('/'))
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Body::from(serde_json::to_string(&discovery).unwrap()))
        .unwrap()
}

// ABOUTME: Multi-tenancy support for domain-based tenant isolation
// ABOUTME: Extracts tenant from Host header and provides tenant context to all handlers

use axum::{
    async_trait,
    extract::{FromRequestParts, Request},
    http::{request::Parts, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::sync::Arc;
use thiserror::Error;

/// Error type for tenant operations
#[derive(Error, Debug)]
pub enum TenantError {
    #[error("Invalid domain: {0}")]
    InvalidDomain(String),

    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),

    #[error("Domain validation failed: {0}")]
    ValidationFailed(String),
}

/// Represents a tenant in the system
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Tenant {
    pub id: i64,
    pub domain: String,
    pub name: String,
    pub settings: Option<String>, // JSON
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Tenant settings parsed from JSON
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantSettings {
    pub relay: Option<String>,
    pub email_from: Option<String>,
    // Add more settings as needed
}

impl Tenant {
    /// Get parsed settings
    pub fn get_settings(&self) -> Result<TenantSettings, serde_json::Error> {
        match &self.settings {
            Some(json) => serde_json::from_str(json),
            None => Ok(TenantSettings {
                relay: None,
                email_from: None,
            }),
        }
    }

    /// Get relay URL with fallback to first BUNKER_RELAYS entry
    pub fn relay_url(&self) -> String {
        self.get_settings()
            .ok()
            .and_then(|s| s.relay)
            .unwrap_or_else(get_default_relay)
    }

    /// Whether this is the tenant of passwordless customer accounts (CUSTOMER_TENANT_DOMAIN)
    pub fn is_customer_tenant(&self) -> bool {
        customer_tenant_domain().as_deref() == Some(self.domain.as_str())
    }

    /// Get email from address with fallback
    pub fn email_from(&self) -> String {
        self.get_settings()
            .ok()
            .and_then(|s| s.email_from)
            .unwrap_or_else(|| format!("noreply@{}", self.domain))
    }
}

/// The customer tenant's hostname. Customer accounts are off until CUSTOMER_TENANT_DOMAIN is set.
pub fn customer_tenant_domain() -> Option<String> {
    std::env::var("CUSTOMER_TENANT_DOMAIN")
        .ok()
        .map(|domain| domain.trim().to_string())
        .filter(|domain| !domain.is_empty())
}

/// The hostname a request is for, without its port.
fn request_domain(parts: &Parts) -> Option<String> {
    // Extract host from Host header (HTTP/1.1) or URI authority (HTTP/2)
    // In HTTP/2, the :authority pseudo-header replaces Host, and hyper puts it in the URI
    let host = parts
        .headers
        .get("host")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| parts.uri.host().map(|h| h.to_string()))?;

    // Remove port if present (e.g., "localhost:3000" -> "localhost")
    host.split(':').next().map(|domain| domain.to_string())
}

/// The API routes that exist on the customer tenant's hostname.
fn is_customer_route(path: &str) -> bool {
    // Synvya: a fresh confirmation's link token, one path segment, and its renewal and preview
    // under it (store API contract §14.5 and §14.6).
    if let Some(rest) = path.strip_prefix("/customer/confirmations/") {
        let token = rest
            .strip_suffix("/renew")
            .or_else(|| rest.strip_suffix("/preview"))
            .unwrap_or(rest);
        return !token.is_empty() && !token.contains('/');
    }
    matches!(
        path,
        "/nostr"
            | "/auth/magic-link"
            | "/auth/magic-link/verify"
            | "/customer/account"
            | "/customer/authorizations"
            | "/customer/authorizations/revoke"
            // Whose session this is: Synvya Server makes its buyer session from the answer.
            | "/customer/session"
            // Buyer teams: only what buyer-team-keys.md needs. Never the generic /teams routes,
            // which can make a full-access bunker on a team key.
            | "/customer/teams"
            | "/customer/teams/members"
            | "/customer/teams/invite"
            | "/customer/teams/accept"
            | "/customer/teams/role"
            | "/customer/teams/remove"
            | "/customer/teams/invitations"
            | "/customer/teams/invitations/withdraw"
            // Synvya: an invitation's preview from its link, no session (buyer_teams.rs).
            | "/customer/teams/invitations/preview"
            | "/customer/teams/grant"
            // Synvya: the buyer's own display name (display_name.rs).
            | "/customer/display-name"
    )
}

/// Keep the customer tenant to its own routes.
///
/// A customer's session is held by the orders app, whose permission is limited to placing
/// orders. Most other routes would undo that (creating a full-access bunker, signing directly)
/// or give the customer a password. Other tenants are not affected.
pub async fn customer_tenant_guard(request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();

    if let (Some(customer_domain), Some(domain)) =
        (customer_tenant_domain(), request_domain(&parts))
    {
        let path = parts.uri.path();
        let path = path.strip_prefix("/api").unwrap_or(path);
        if domain == customer_domain && !is_customer_route(path) {
            return (StatusCode::NOT_FOUND, "Not found").into_response();
        }
    }

    next.run(Request::from_parts(parts, body)).await
}

/// Extractor for tenant context
/// Usage in handlers: `async fn handler(tenant: TenantExtractor, ...)`
pub struct TenantExtractor(pub Arc<Tenant>);

#[async_trait]
impl<S> FromRequestParts<S> for TenantExtractor
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, String);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let domain = request_domain(parts)
            .ok_or((StatusCode::BAD_REQUEST, "Missing Host header".to_string()))?;
        let domain = domain.as_str();

        // Checked before the cache: the cache is preloaded from every tenant in the database,
        // including any provisioned before the allowlist was set
        if !domain_is_allowed(domain) {
            tracing::warn!(
                target: "tenant_validation",
                domain = %domain,
                "Domain not in allowed list"
            );
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Invalid domain: {}", domain),
            ));
        }

        // FAST PATH: Check tenant cache first (preloaded at startup)
        let tenant_cache = crate::state::get_tenant_cache().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Tenant cache not initialized".to_string(),
            )
        })?;

        if let Some(tenant) = tenant_cache.get(domain).await {
            return Ok(TenantExtractor(tenant));
        }

        // SLOW PATH: Cache miss - get or create tenant from database
        let pool = crate::state::get_db_pool().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database not initialized".to_string(),
            )
        })?;

        let tenant = get_or_create_tenant(pool, domain).await.map_err(|e| {
            tracing::error!("Failed to get/create tenant for domain {}: {}", domain, e);
            match e {
                TenantError::InvalidDomain(_) | TenantError::ValidationFailed(_) => {
                    tracing::warn!(
                        target: "tenant_validation",
                        domain = %domain,
                        error = %e,
                        "Domain validation failed"
                    );
                    (
                        StatusCode::BAD_REQUEST,
                        format!("Invalid domain: {}", domain),
                    )
                }
                TenantError::DatabaseError(_) => {
                    tracing::error!(
                        target: "tenant_auto_provision",
                        domain = %domain,
                        error = %e,
                        "Failed to provision tenant"
                    );
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to provision tenant".to_string(),
                    )
                }
            }
        })?;

        // Cache the tenant for future requests
        let tenant = Arc::new(tenant);
        tenant_cache
            .insert(domain.to_string(), tenant.clone())
            .await;
        tracing::info!(domain = %domain, "Tenant cached");

        Ok(TenantExtractor(tenant))
    }
}

/// Get tenant by domain from database
pub async fn get_tenant_by_domain(pool: &PgPool, domain: &str) -> Result<Tenant, sqlx::Error> {
    sqlx::query_as::<_, Tenant>(
        "SELECT id, domain, name, settings, created_at, updated_at
         FROM tenants
         WHERE domain = $1",
    )
    .bind(domain)
    .fetch_one(pool)
    .await
}

/// Get tenant by ID from database
pub async fn get_tenant_by_id(pool: &PgPool, tenant_id: i64) -> Result<Tenant, sqlx::Error> {
    sqlx::query_as::<_, Tenant>(
        "SELECT id, domain, name, settings, created_at, updated_at
         FROM tenants
         WHERE id = $1",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
}

/// Create a new tenant
pub async fn create_tenant(
    pool: &PgPool,
    domain: &str,
    name: &str,
    settings: Option<&str>,
) -> Result<Tenant, sqlx::Error> {
    sqlx::query_as::<_, Tenant>(
        "INSERT INTO tenants (domain, name, settings, created_at, updated_at)
         VALUES ($1, $2, $3, NOW(), NOW())
         RETURNING id, domain, name, settings, created_at, updated_at",
    )
    .bind(domain)
    .bind(name)
    .bind(settings)
    .fetch_one(pool)
    .await
}

/// List all tenants
pub async fn list_tenants(pool: &PgPool) -> Result<Vec<Tenant>, sqlx::Error> {
    sqlx::query_as::<_, Tenant>(
        "SELECT id, domain, name, settings, created_at, updated_at
         FROM tenants
         ORDER BY created_at DESC",
    )
    .fetch_all(pool)
    .await
}

/// Whether ALLOWED_TENANT_DOMAINS permits this domain. Everything is permitted when it is unset.
fn domain_is_allowed(domain: &str) -> bool {
    match std::env::var("ALLOWED_TENANT_DOMAINS") {
        Ok(allowed) => allowed.split(',').any(|d| d.trim() == domain),
        Err(_) => true,
    }
}

/// Validate domain format to prevent abuse
fn validate_domain(domain: &str) -> Result<(), TenantError> {
    // Basic validation rules
    if domain.is_empty() {
        return Err(TenantError::InvalidDomain(
            "Domain cannot be empty".to_string(),
        ));
    }

    // If ALLOWED_TENANT_DOMAINS is set, only allow those domains (prevents Host header spoofing)
    if std::env::var("ALLOWED_TENANT_DOMAINS").is_ok() {
        if !domain_is_allowed(domain) {
            return Err(TenantError::ValidationFailed(format!(
                "Domain '{}' not in allowed list",
                domain
            )));
        }
        // Domain is in allowlist, skip other validation
        return Ok(());
    }

    // No allowlist configured - fall back to format validation (auto-provisioning enabled)

    // Length check (max 253 chars per DNS spec)
    if domain.len() > 253 {
        return Err(TenantError::InvalidDomain("Domain too long".to_string()));
    }

    // Allow localhost for local development and testing
    if domain == "localhost" {
        return Ok(());
    }

    // Must contain at least one dot (prevent localhost, etc)
    if !domain.contains('.') {
        return Err(TenantError::ValidationFailed(
            "Domain must contain at least one dot".to_string(),
        ));
    }

    // Basic character validation (alphanumeric, dots, hyphens)
    if !domain
        .chars()
        .all(|c| c.is_alphanumeric() || c == '.' || c == '-')
    {
        return Err(TenantError::InvalidDomain(
            "Domain contains invalid characters".to_string(),
        ));
    }

    // Reject internal IPs and special domains (but not localhost). IPs are matched from the start
    // and special domains from the end, so tenant-a10.example.com is not mistaken for an IP.
    let blocked_prefixes = ["127.", "192.168.", "10.", "172."];
    let blocked_suffixes = [".local", ".internal", ".test"];
    let name = domain.trim_end_matches('.');

    let blocked = blocked_prefixes
        .iter()
        .find(|pattern| domain.starts_with(**pattern))
        .or_else(|| {
            blocked_suffixes
                .iter()
                .find(|pattern| name.ends_with(**pattern))
        });
    if let Some(pattern) = blocked {
        return Err(TenantError::ValidationFailed(format!(
            "Domain matches blocked pattern: {}",
            pattern
        )));
    }

    Ok(())
}

/// Create the customer tenant if CUSTOMER_TENANT_DOMAIN is set and it does not exist yet
pub async fn ensure_customer_tenant(pool: &PgPool) -> Result<Option<Tenant>, TenantError> {
    match customer_tenant_domain() {
        Some(domain) => get_or_create_tenant(pool, &domain).await.map(Some),
        None => Ok(None),
    }
}

/// Get default relay URL from BUNKER_RELAYS environment variable
///
/// Requires BUNKER_RELAYS environment variable to be set.
/// Panics if not configured - relay connections must be explicit.
fn get_default_relay() -> String {
    let relays_str =
        std::env::var("BUNKER_RELAYS").expect("BUNKER_RELAYS environment variable is required");

    relays_str
        .split(',')
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(|s| s.to_string())
        .expect("BUNKER_RELAYS must contain at least one relay URL")
}

/// Create default tenant settings JSON
fn get_default_settings(domain: &str) -> String {
    let default_relay = get_default_relay();
    let settings = TenantSettings {
        relay: Some(default_relay.clone()),
        email_from: Some(format!("noreply@{}", domain)),
    };

    serde_json::to_string(&settings).unwrap_or_else(|_| {
        format!(
            r#"{{"relay":"{}","email_from":"noreply@{}"}}"#,
            default_relay, domain
        )
    })
}

/// Generate friendly tenant name from domain
fn generate_tenant_name(domain: &str) -> String {
    // Extract primary domain (e.g., "example" from "example.com")
    let parts: Vec<&str> = domain.split('.').collect();

    if parts.len() >= 2 {
        let base = parts[parts.len() - 2];
        // Capitalize first letter
        let mut chars = base.chars();
        match chars.next() {
            None => domain.to_string(),
            Some(f) => f.to_uppercase().chain(chars).collect(),
        }
    } else {
        domain.to_string()
    }
}

/// Get tenant by domain, creating it if it doesn't exist
///
/// This enables auto-provisioning: when a new domain hits the server via CNAME,
/// we automatically create a tenant record with default settings.
///
/// # Arguments
/// * `pool` - Database connection pool
/// * `domain` - Domain from Host header (e.g., "example.com")
///
/// # Returns
/// * `Ok(Tenant)` - Existing or newly created tenant
/// * `Err(TenantError)` - Database error or validation failure
///
/// # Security Considerations
/// - Domain validation prevents obviously malicious inputs
/// - Auto-provisioned tenants use restrictive defaults
pub async fn get_or_create_tenant(pool: &PgPool, domain: &str) -> Result<Tenant, TenantError> {
    // 1. Validate domain format
    validate_domain(domain)?;

    let default_settings = get_default_settings(domain);
    let name = generate_tenant_name(domain);

    // 2. Use INSERT ... ON CONFLICT to handle race conditions atomically
    let tenant = sqlx::query_as::<_, Tenant>(
        "INSERT INTO tenants (domain, name, settings, created_at, updated_at)
         VALUES ($1, $2, $3, NOW(), NOW())
         ON CONFLICT (domain) DO UPDATE SET updated_at = tenants.updated_at
         RETURNING id, domain, name, settings, created_at, updated_at",
    )
    .bind(domain)
    .bind(&name)
    .bind(&default_settings)
    .fetch_one(pool)
    .await?;

    // 3. Log if this was a new tenant (created_at == updated_at approximately)
    let is_new = (tenant.updated_at - tenant.created_at).num_seconds().abs() < 2;
    if is_new {
        tracing::info!(
            target: "tenant_auto_provision",
            domain = %domain,
            tenant_id = tenant.id,
            tenant_name = %name,
            "Auto-provisioned new tenant"
        );
    } else {
        tracing::debug!("Found existing tenant for domain: {}", domain);
    }

    Ok(tenant)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    fn test_tenant_settings_parsing() {
        use chrono::Utc;
        let tenant = Tenant {
            id: 1,
            domain: "test.com".to_string(),
            name: "Test".to_string(),
            settings: Some(
                r#"{"relay":"wss://test.relay","email_from":"noreply@test.com"}"#.to_string(),
            ),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let settings = tenant.get_settings().unwrap();
        assert_eq!(settings.relay, Some("wss://test.relay".to_string()));
        assert_eq!(settings.email_from, Some("noreply@test.com".to_string()));
    }

    #[test]
    #[serial]
    fn test_tenant_relay_url_from_bunker_relays_env() {
        use chrono::Utc;

        // Set BUNKER_RELAYS - should use first relay
        std::env::set_var(
            "BUNKER_RELAYS",
            "wss://relay1.example.com,wss://relay2.example.com",
        );

        let tenant = Tenant {
            id: 1,
            domain: "test.com".to_string(),
            name: "Test".to_string(),
            settings: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        assert_eq!(tenant.relay_url(), "wss://relay1.example.com");

        // Clean up
        std::env::remove_var("BUNKER_RELAYS");
    }

    #[test]
    #[serial]
    fn test_tenant_relay_url_uses_single_relay() {
        use chrono::Utc;

        // Set BUNKER_RELAYS with single relay
        std::env::set_var("BUNKER_RELAYS", "wss://relay.test.com");

        let tenant = Tenant {
            id: 1,
            domain: "test.com".to_string(),
            name: "Test".to_string(),
            settings: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        assert_eq!(tenant.relay_url(), "wss://relay.test.com");

        // Clean up
        std::env::remove_var("BUNKER_RELAYS");
    }

    #[test]
    fn test_tenant_email_from_fallback() {
        use chrono::Utc;
        let tenant = Tenant {
            id: 1,
            domain: "test.com".to_string(),
            name: "Test".to_string(),
            settings: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        assert_eq!(tenant.email_from(), "noreply@test.com");
    }

    #[test]
    #[serial]
    fn test_validate_domain_allowlist() {
        // Set allowlist
        std::env::set_var("ALLOWED_TENANT_DOMAINS", "example.com,localhost,test.io");

        // Allowed domains pass
        assert!(validate_domain("example.com").is_ok());
        assert!(validate_domain("localhost").is_ok());
        assert!(validate_domain("test.io").is_ok());

        // Non-allowed domains fail
        assert!(validate_domain("evil.com").is_err());
        assert!(validate_domain("spoofed.example.com").is_err());

        // Clean up
        std::env::remove_var("ALLOWED_TENANT_DOMAINS");
    }

    #[tokio::test]
    #[serial]
    async fn test_unknown_host_gets_no_tenant() {
        std::env::set_var("ALLOWED_TENANT_DOMAINS", "example.com");

        // Refused before the cache and the database, so a tenant row for it would not help
        let (mut parts, _) = axum::http::Request::builder()
            .header("host", "spoofed.example.org")
            .body(())
            .unwrap()
            .into_parts();
        let result = TenantExtractor::from_request_parts(&mut parts, &()).await;

        std::env::remove_var("ALLOWED_TENANT_DOMAINS");

        assert_eq!(
            result.err().map(|(status, _)| status),
            Some(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    #[serial]
    fn test_customer_tenant_is_set_by_domain() {
        use chrono::Utc;
        let tenant = Tenant {
            id: 1,
            domain: "customers.example.com".to_string(),
            name: "Customers".to_string(),
            settings: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        std::env::remove_var("CUSTOMER_TENANT_DOMAIN");
        assert!(!tenant.is_customer_tenant());

        std::env::set_var("CUSTOMER_TENANT_DOMAIN", "");
        assert!(!tenant.is_customer_tenant());

        std::env::set_var("CUSTOMER_TENANT_DOMAIN", "customers.example.com");
        assert!(tenant.is_customer_tenant());

        std::env::set_var("CUSTOMER_TENANT_DOMAIN", "other.example.com");
        assert!(!tenant.is_customer_tenant());

        std::env::remove_var("CUSTOMER_TENANT_DOMAIN");
    }

    #[test]
    #[serial]
    fn test_validate_domain_allowlist_with_spaces() {
        // Allowlist with spaces around commas
        std::env::set_var("ALLOWED_TENANT_DOMAINS", "example.com, localhost , test.io");

        assert!(validate_domain("example.com").is_ok());
        assert!(validate_domain("localhost").is_ok());
        assert!(validate_domain("test.io").is_ok());

        std::env::remove_var("ALLOWED_TENANT_DOMAINS");
    }

    #[test]
    #[serial]
    fn test_validate_domain_no_allowlist_uses_format_validation() {
        // Ensure no allowlist is set
        std::env::remove_var("ALLOWED_TENANT_DOMAINS");

        // Valid domains pass format validation
        assert!(validate_domain("example.com").is_ok());
        assert!(validate_domain("localhost").is_ok());

        // Invalid domains fail format validation
        assert!(validate_domain("").is_err());
        assert!(validate_domain("no-dot").is_err());
        assert!(validate_domain("192.168.1.1").is_err());
    }

    #[test]
    #[serial]
    fn test_validate_domain_blocks_whole_patterns_only() {
        std::env::remove_var("ALLOWED_TENANT_DOMAINS");

        // Containing a pattern is not enough to be blocked
        assert!(validate_domain("tenant-a10.example.com").is_ok());
        assert!(validate_domain("tenant-a127.example.com").is_ok());
        assert!(validate_domain("tenant-a172.example.com").is_ok());
        assert!(validate_domain("shop.testing.example.com").is_ok());

        // Internal addresses and special domains stay blocked
        assert!(validate_domain("10.0.0.1").is_err());
        assert!(validate_domain("10.").is_err());
        assert!(validate_domain("127.0.0.1").is_err());
        assert!(validate_domain("172.16.0.1").is_err());
        assert!(validate_domain("192.168.1.1").is_err());
        assert!(validate_domain("printer.local").is_err());
        assert!(validate_domain("db.internal").is_err());
        assert!(validate_domain("app.test").is_err());
        assert!(validate_domain("printer.local.").is_err());
    }
}

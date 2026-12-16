// ABOUTME: Unified binary that runs both API server and Signer daemon in one process
// ABOUTME: API uses HttpRpcHandler cache, NIP-46 signer uses Nip46Handler cache

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use cluster_hashring::ClusterCoordinator;
use dotenv::dotenv;
use keycast_api::api::tenant::Tenant;
use keycast_api::handlers::http_rpc_handler::new_http_handler_cache;
use keycast_api::state::TenantCache;
use keycast_core::authorization_channel;
use keycast_core::database::Database;
#[cfg(feature = "aws")]
use keycast_core::encryption::aws_key_manager::AwsKeyManager;
use keycast_core::encryption::caching_key_manager::CachingKeyManager;
use keycast_core::encryption::file_key_manager::FileKeyManager;
use keycast_core::encryption::gcp_key_manager::GcpKeyManager;
use keycast_core::encryption::KeyManager;
use keycast_signer::{RelayQueue, UnifiedSigner};
use moka::future::Cache;
use nostr_sdk::Keys;
use serde_json::json;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal;
use tokio::sync::Notify;
use tokio_util::task::TaskTracker;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;
use tracing::Level;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
use uuid::Uuid;
use zeroize::Zeroizing;

async fn health_check() -> impl IntoResponse {
    StatusCode::OK
}

/// Run database migrations and exit
/// Used by Kubernetes Jobs to run migrations before app startup
fn run_migrations() -> Result<(), Box<dyn std::error::Error>> {
    println!("🔄 Running database migrations...");

    let database_url =
        env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set for migrations")?;

    // Build minimal runtime just for migrations
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await?;

        // Run migrations using SQLx's built-in migrator
        // Uses advisory locks to prevent concurrent migrations
        sqlx::migrate!("../database/migrations").run(&pool).await?;

        pool.close().await;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;

    println!("✅ Migrations complete!");
    Ok(())
}

/// `keycast --purge-test-customers <pattern> [--dry-run]`: remove the customer-tenant people
/// whose email matches, as `api/src/test_customers.rs` says, print a line for each, and exit.
fn run_purge_test_customers() -> Result<(), Box<dyn std::error::Error>> {
    use keycast_api::test_customers;

    let args: Vec<String> = env::args().collect();
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let pattern = args
        .iter()
        .skip_while(|a| *a != "--purge-test-customers")
        .nth(1)
        .filter(|a| !a.starts_with("--"))
        .ok_or("usage: keycast --purge-test-customers <pattern> [--dry-run]")?;
    if let Some(refusal) =
        test_customers::refusal_for_env(&env::var("NODE_ENV").unwrap_or_default())
    {
        return Err(refusal.into());
    }
    let like = test_customers::like_pattern(pattern)?;
    let domain = keycast_api::api::tenant::customer_tenant_domain()
        .ok_or("refused: CUSTOMER_TENANT_DOMAIN is not set")?;
    let database_url = env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set")?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let failed = rt.block_on(async {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await?;
        let tenant = keycast_api::api::tenant::get_tenant_by_domain(&pool, &domain)
            .await
            .map_err(|_| format!("refused: no customer tenant for {domain}"))?;
        let lines = test_customers::purge(&pool, tenant.id, &like, dry_run).await?;
        for line in &lines {
            println!("{line}");
        }
        let count = |f: fn(&test_customers::Outcome) -> bool| {
            lines.iter().filter(|l| f(&l.outcome)).count()
        };
        let removed = count(|o| matches!(o, test_customers::Outcome::Removed));
        let would = count(|o| matches!(o, test_customers::Outcome::WouldRemove));
        let kept = count(|o| matches!(o, test_customers::Outcome::Kept { .. }));
        let failed = count(|o| matches!(o, test_customers::Outcome::Failed(_)));
        println!(
            "{pattern}: {} matched, {removed} removed, {would} would be removed, {kept} kept, {failed} failed",
            lines.len()
        );
        pool.close().await;
        Ok::<_, Box<dyn std::error::Error>>(failed)
    })?;
    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// `keycast --purge-test-staff <pattern> [--dry-run]`: remove the owner-tenant people whose
/// email matches, as `api/src/test_staff.rs` says, print a line for each, and exit. The removals
/// are logged with the server key (`SERVER_NSEC`) as the actor.
fn run_purge_test_staff() -> Result<(), Box<dyn std::error::Error>> {
    use keycast_api::test_staff;

    let args: Vec<String> = env::args().collect();
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let pattern = args
        .iter()
        .skip_while(|a| *a != "--purge-test-staff")
        .nth(1)
        .filter(|a| !a.starts_with("--"))
        .ok_or("usage: keycast --purge-test-staff <pattern> [--dry-run]")?;
    if let Some(refusal) = test_staff::refusal_for_env(&env::var("NODE_ENV").unwrap_or_default()) {
        return Err(refusal.into());
    }
    let like = test_staff::like_pattern(pattern)?;
    let customer = keycast_api::api::tenant::customer_tenant_domain();
    let domain = test_staff::owner_tenant_domain(
        &env::var("ALLOWED_TENANT_DOMAINS").unwrap_or_default(),
        customer.as_deref(),
    )?;
    let actor = env::var("SERVER_NSEC")
        .ok()
        .and_then(|nsec| Keys::parse(&nsec).ok())
        .map(|keys| keys.public_key().to_hex());
    let database_url = env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set")?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let failed = rt.block_on(async {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await?;
        let tenant = keycast_api::api::tenant::get_tenant_by_domain(&pool, &domain)
            .await
            .map_err(|_| format!("refused: no owner tenant for {domain}"))?;
        let lines =
            test_staff::purge(&pool, tenant.id, &like, actor.as_deref(), dry_run).await?;
        for line in &lines {
            println!("{line}");
        }
        let count = |f: fn(&test_staff::Outcome) -> bool| {
            lines.iter().filter(|l| f(&l.outcome)).count()
        };
        let removed = count(|o| matches!(o, test_staff::Outcome::Removed { .. }));
        let would = count(|o| matches!(o, test_staff::Outcome::WouldRemove));
        let kept = count(|o| matches!(o, test_staff::Outcome::Kept { .. }));
        let failed = count(|o| matches!(o, test_staff::Outcome::Failed(_)));
        println!(
            "{pattern}: {} matched, {removed} removed, {would} would be removed, {kept} kept, {failed} failed",
            lines.len()
        );
        pool.close().await;
        Ok::<_, Box<dyn std::error::Error>>(failed)
    })?;
    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// Inject runtime environment variables into HTML via window.__ENV__
/// Injects a <script> tag before </head> with runtime config
fn inject_runtime_env(html: &str) -> String {
    // Build runtime environment object
    let mut env_obj = json!({});

    // VITE_DOMAIN - API domain for frontend (from APP_URL)
    if let Ok(domain) = env::var("APP_URL") {
        env_obj["VITE_DOMAIN"] = json!(domain);
    }

    // ALLOWED_PUBKEYS - comma-separated admin pubkeys
    if let Ok(pubkeys) = env::var("ALLOWED_PUBKEYS") {
        env_obj["ALLOWED_PUBKEYS"] = json!(pubkeys);
    }

    // SHOW_TEAMS_FUNCTIONALITY - enable teams UI (optional, default: hidden)
    if let Ok(val) = env::var("SHOW_TEAMS_FUNCTIONALITY") {
        env_obj["SHOW_TEAMS_FUNCTIONALITY"] = json!(val);
    }

    // If no env vars to inject, return original HTML
    if env_obj.as_object().is_none_or(|o| o.is_empty()) {
        return html.to_string();
    }

    // Serialize to JSON (serde_json properly escapes)
    let env_json = serde_json::to_string(&env_obj).unwrap_or_else(|_| "{}".to_string());

    // Create injection script
    let injection_script = format!(r#"<script>window.__ENV__={};</script>"#, env_json);

    // Inject before </head> tag, or at the beginning if no </head> found
    if let Some(head_end_pos) = html.rfind("</head>") {
        let mut injected = html[..head_end_pos].to_string();
        injected.push_str(&injection_script);
        injected.push('\n');
        injected.push_str(&html[head_end_pos..]);
        injected
    } else if let Some(body_start_pos) = html.find("<body>") {
        // Fallback: inject before <body> if no </head>
        let mut injected = html[..body_start_pos].to_string();
        injected.push_str(&injection_script);
        injected.push('\n');
        injected.push_str(&html[body_start_pos..]);
        injected
    } else {
        // Last resort: prepend to HTML
        format!("{}\n{}", injection_script, html)
    }
}

/// The request headers a cross-origin caller may send. Safari adds
/// `Cache-Control: no-cache` and `Pragma: no-cache` to a fetch after a reload
/// or while Web Inspector disables caches; without them in the list its
/// preflight fails and the request is never sent. `X-Synvya-Confirmation`
/// carries a confirmed change on its retry (`api/src/api/http/confirmations.rs`);
/// without it the browser refuses every confirmed team change.
fn cors_allowed_headers() -> [axum::http::HeaderName; 5] {
    [
        axum::http::header::CONTENT_TYPE,
        axum::http::header::AUTHORIZATION,
        axum::http::header::CACHE_CONTROL,
        axum::http::header::PRAGMA,
        axum::http::HeaderName::from_static(
            keycast_api::api::http::confirmations::CONFIRMATION_HEADER,
        ),
    ]
}

fn origin_is_allowed(origin: &str, allowed_origins: &str, allow_localhost: bool) -> bool {
    if allow_localhost && (origin.starts_with("http://localhost:") || origin == "http://localhost")
    {
        return true;
    }

    allowed_origins
        .split(',')
        .map(|value| value.trim())
        .any(|allowed| origin_matches_allowed_pattern(origin, allowed))
}

fn origin_matches_allowed_pattern(origin: &str, allowed: &str) -> bool {
    if !allowed.contains('*') {
        return origin == allowed;
    }

    let Some((origin_scheme, origin_host)) = parse_origin(origin) else {
        return false;
    };
    let Some((allowed_scheme, allowed_host)) = parse_origin(allowed) else {
        return false;
    };

    if origin_scheme != allowed_scheme {
        return false;
    }

    let Some(host_suffix) = allowed_host.strip_prefix("*.") else {
        return false;
    };

    origin_host.len() > host_suffix.len()
        && origin_host.ends_with(host_suffix)
        && origin_host
            .strip_suffix(host_suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn parse_origin(origin: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = origin.split_once("://")?;
    let host = rest.split('/').next()?;
    Some((scheme, host))
}

/// Serve Apple App Site Association file with correct content type
async fn apple_app_site_association(
    axum::extract::State(web_build_dir): axum::extract::State<String>,
) -> impl IntoResponse {
    let path = PathBuf::from(&web_build_dir).join(".well-known/apple-app-site-association");
    match tokio::fs::read_to_string(&path).await {
        Ok(content) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            content,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

/// Serve Android Asset Links file with correct content type
async fn assetlinks_json(
    axum::extract::State(web_build_dir): axum::extract::State<String>,
) -> impl IntoResponse {
    let path = PathBuf::from(&web_build_dir).join(".well-known/assetlinks.json");
    match tokio::fs::read_to_string(&path).await {
        Ok(content) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            content,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

/// Middleware to set Cache-Control headers for static assets
/// Browser caching reduces load and improves performance
async fn cache_control_middleware(request: Request<Body>, next: Next) -> Response {
    let path = request.uri().path().to_string();
    let mut response = next.run(request).await;

    // Don't overwrite if route already set Cache-Control
    if response.headers().contains_key(header::CACHE_CONTROL) {
        return response;
    }

    let cache_value = if path.starts_with("/_app/") {
        // SvelteKit hash-versioned assets - cache forever (1 year)
        "public, max-age=31536000, immutable"
    } else if path.starts_with("/api/") || path.starts_with("/health") {
        // Dynamic content - no caching
        "no-store"
    } else if path == "/index.html" || path == "/" {
        // SPA entry - must revalidate to get latest app
        "public, max-age=0, must-revalidate"
    } else if path.starts_with("/.well-known/") || path == "/site.webmanifest" {
        // Config files - cache 24 hours
        "public, max-age=86400"
    } else if path.starts_with("/dist/") || path.starts_with("/examples/") {
        // Dev bundles - cache 1 hour
        "public, max-age=3600"
    } else if path.ends_with(".png") || path.ends_with(".ico") || path.ends_with(".svg") {
        // Static images - cache 30 days
        "public, max-age=2592000"
    } else {
        // Default for other static files (HTML fallback via SPA)
        "public, max-age=0, must-revalidate"
    };

    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, cache_value.parse().unwrap());

    response
}

/// Validate required environment variables at startup
fn validate_environment() -> Result<(), String> {
    let mut errors = Vec::new();

    // Required variables
    if env::var("DATABASE_URL").is_err() {
        errors.push("DATABASE_URL must be set (PostgreSQL connection string)");
    }

    if env::var("ALLOWED_ORIGINS").is_err() {
        errors.push("ALLOWED_ORIGINS must be set (comma-separated CORS origins)");
    }

    if env::var("SERVER_NSEC").is_err() {
        errors.push("SERVER_NSEC must be set (server's Nostr secret key for signing UCANs)");
    }

    if env::var("REDIS_URL").is_err() {
        errors.push("REDIS_URL must be set (Redis/Memorystore URL for cluster coordination)");
    }

    // Master key validation (file, GCP KMS, or AWS KMS)
    let kms_provider = env::var("KMS_PROVIDER").unwrap_or_else(|_| {
        // Backward compatibility: USE_GCP_KMS=true → "gcp"
        if env::var("USE_GCP_KMS").unwrap_or_default() == "true" {
            "gcp".to_string()
        } else {
            "file".to_string()
        }
    });

    match kms_provider.as_str() {
        "file" => {
            if env::var("MASTER_KEY_PATH").is_err() {
                errors.push("MASTER_KEY_PATH must be set when KMS_PROVIDER=file");
            }
        }
        "gcp" => {
            if env::var("GCP_PROJECT_ID").is_err() {
                errors.push("GCP_PROJECT_ID must be set when KMS_PROVIDER=gcp");
            }
        }
        "aws" => {
            if env::var("AWS_KMS_KEY_ID").is_err() {
                errors.push("AWS_KMS_KEY_ID must be set when KMS_PROVIDER=aws");
            }
        }
        _ => errors.push("KMS_PROVIDER must be 'file', 'gcp', or 'aws'"),
    }

    // The per-email sign-in link limits: relaxed on a local stack only
    let email_limits_error = keycast_api::api::http::magic_link::EmailLimits::from_env().err();
    if let Some(e) = &email_limits_error {
        errors.push(e.as_str());
    }

    // Synvya: the origins that may have the staff challenge signed; https on a deployment
    let staff_origins_error =
        keycast_api::api::http::staff_challenge::StaffChallengeOrigins::from_env().err();
    if let Some(e) = &staff_origins_error {
        errors.push(e.as_str());
    }

    // Docker deployment requires additional vars
    if env::var("POSTGRES_PASSWORD").is_err() {
        // Only required for docker-compose, so just warn
        tracing::warn!("POSTGRES_PASSWORD not set (required for docker-compose deployments)");
    }

    if !errors.is_empty() {
        return Err(format!(
            "Missing required environment variables:\n  - {}\n\nSee .env.example for configuration guide.",
            errors.join("\n  - ")
        ));
    }

    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("Received Ctrl+C, initiating graceful shutdown"),
        _ = terminate => tracing::info!("Received SIGTERM, initiating graceful shutdown"),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Ensure panics in any thread (including spawned tasks) kill the process
    // This prevents the server from running in a broken state
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::exit(1);
    }));

    dotenv().ok();

    // Synvya: remove walk people from a local customer tenant, then exit
    if std::env::args().any(|arg| arg == "--purge-test-customers") {
        return run_purge_test_customers();
    }

    // Synvya: remove walk staff from a local owner tenant, then exit
    if std::env::args().any(|arg| arg == "--purge-test-staff") {
        return run_purge_test_staff();
    }

    // Check for --migrate flag (run migrations and exit)
    if std::env::args().any(|arg| arg == "--migrate") {
        return run_migrations();
    }

    // Use tokio default: 1 worker thread per CPU core
    // Override with TOKIO_WORKER_THREADS env var if needed
    let worker_threads = std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(num_cpus::get);

    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()?
        .block_on(async_main(worker_threads))
}

async fn async_main(worker_threads: usize) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n================================================");
    println!("🔑 Keycast Unified Service Starting...");
    println!("   Running API + Signer in single process");
    println!("   Tokio worker threads: {}", worker_threads);
    println!("================================================\n");

    // Validate environment variables before proceeding
    if let Err(e) = validate_environment() {
        eprintln!("\n❌ Configuration Error:\n{}\n", e);
        std::process::exit(1);
    }

    // Initialize tracing with JSON format in production/staging for GCP Cloud Logging
    let node_env = std::env::var("NODE_ENV").unwrap_or_default();
    let is_production = node_env == "production";
    let is_staging = node_env == "staging";
    let is_deployed = is_production || is_staging;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    if is_deployed {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().json())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
    }

    // Log instance capacity info for distributed tracing
    // Initialize global instance ID (combines revision + unique UUID)
    let instance_id = keycast_core::instance::instance_id();
    let cpu_count = num_cpus::get();
    let pool_size = env::var("SQLX_POOL_SIZE")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(10);

    tracing::info!(
        event = "instance_startup",
        instance_id = %instance_id,
        cpu_count = cpu_count,
        worker_threads = worker_threads,
        pool_size = pool_size,
        "Instance starting: id={} cpus={} workers={} pool={}",
        instance_id, cpu_count, worker_threads, pool_size
    );

    // Setup database
    let database = Database::new().await?;
    tracing::info!("✔︎ Database initialized");

    // Initialize cluster coordination with Redis/Valkey (Pub/Sub mode)
    // This handles instance registration, membership detection, and heartbeats
    // Uses Redis Pub/Sub for instant membership updates
    // Supports GCP Memorystore Valkey with IAM authentication
    let redis_url = env::var("REDIS_URL")?; // Validated above
    let redis_prefix = env::var("REDIS_KEY_PREFIX").ok();
    let use_valkey_iam =
        env::var("USE_VALKEY_IAM").unwrap_or_else(|_| "false".to_string()) == "true";

    let coordinator = Arc::new(
        ClusterCoordinator::start_with_config(&redis_url, redis_prefix.as_deref(), use_valkey_iam)
            .await?,
    );
    let instance_id = coordinator.instance_id();
    tracing::info!(
        "✔︎ Cluster coordinator started: {} ({}{})",
        instance_id,
        if use_valkey_iam {
            "Valkey IAM"
        } else {
            "Redis Pub/Sub"
        },
        redis_prefix
            .as_ref()
            .map(|p| format!(", prefix: {}", p))
            .unwrap_or_default()
    );

    // Create Redis connection for API using coordinator's factory (shares IAM auth)
    let factory = coordinator.factory();
    let redis_conn = factory.get_multiplexed_connection().await?;
    let prefixed_redis =
        keycast_api::PrefixedRedis::new_with_factory(redis_conn, factory, redis_prefix);
    tracing::info!(
        "✔︎ Redis connection for API initialized{}",
        if use_valkey_iam {
            " (IAM auth enabled)"
        } else {
            ""
        }
    );

    // Setup key managers (one for signer, one for API - they're cheap to create)
    let kms_provider = env::var("KMS_PROVIDER").unwrap_or_else(|_| {
        // Backward compatibility: USE_GCP_KMS=true → "gcp"
        if env::var("USE_GCP_KMS").unwrap_or_default() == "true" {
            "gcp".to_string()
        } else {
            "file".to_string()
        }
    });

    let signer_key_manager: Box<dyn KeyManager> = match kms_provider.as_str() {
        "gcp" => {
            tracing::info!("Using Google Cloud KMS for encryption");
            Box::new(GcpKeyManager::new().await?)
        }
        #[cfg(feature = "aws")]
        "aws" => {
            tracing::info!("Using AWS KMS for encryption");
            Box::new(AwsKeyManager::new().await?)
        }
        _ => {
            tracing::info!("Using file-based encryption");
            Box::new(FileKeyManager::new()?)
        }
    };

    let api_key_manager: Box<dyn KeyManager> = match kms_provider.as_str() {
        "gcp" => Box::new(GcpKeyManager::new().await?),
        #[cfg(feature = "aws")]
        "aws" => Box::new(AwsKeyManager::new().await?),
        _ => Box::new(FileKeyManager::new()?),
    };

    // Repeat decrypts of a key are served from memory for a bounded time, to reduce KMS calls
    let signer_key_manager: Box<dyn KeyManager> =
        Box::new(CachingKeyManager::new(signer_key_manager));
    let api_key_manager: Box<dyn KeyManager> = Box::new(CachingKeyManager::new(api_key_manager));

    // Load server keys for signing UCANs (wrap in Zeroizing for auto-zeroization)
    let server_nsec = Zeroizing::new(env::var("SERVER_NSEC")?); // Validated above
    let server_keys = Keys::parse(&server_nsec).map_err(|e| {
        format!(
            "Invalid SERVER_NSEC: {}. Must be valid hex (64 chars) or nsec bech32.",
            e
        )
    })?;
    // server_nsec is zeroized here when dropped
    tracing::info!(
        "✔︎ Server keys loaded (pubkey: {})",
        server_keys.public_key().to_hex()
    );

    // Create authorization channel for instant communication between API and Signer
    let (auth_tx, auth_rx) = authorization_channel::create_channel();
    tracing::info!(
        "✔︎ Authorization channel created (buffer size: {})",
        authorization_channel::CHANNEL_BUFFER_SIZE
    );

    // Create signer (relay connections deferred to background task for faster startup)
    let mut signer = UnifiedSigner::new(
        database.pool.clone(),
        signer_key_manager,
        auth_rx,
        coordinator.clone(),
    )
    .await?;
    signer.load_authorizations().await?;
    // Note: connect_to_relays() moved to signer daemon task to allow HTTP server to bind faster

    // Create relay queue for bounded concurrency on NIP-46 relay requests
    // Queue (4096) buffers relay events; workers control processing rate
    let relay_queue = RelayQueue::new();
    let relay_sender = relay_queue.sender();
    signer.set_relay_sender(relay_sender);

    // Spawn relay workers for NIP-46 request processing
    // Worker count balances throughput vs CPU contention with HTTP RPC
    // Can override with RELAY_WORKER_COUNT env var
    let num_workers = std::env::var("RELAY_WORKER_COUNT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| num_cpus::get().max(4) * 2);
    let _relay_worker_handles = relay_queue.spawn_workers(
        num_workers,
        signer.handlers(),
        signer.client(),
        signer.pool(),
        signer.key_manager(),
        signer.coordinator(),
    );
    tracing::info!(
        "✔︎ Signer daemon initialized (Tokio workers: {}, relay workers: {}, queue: 4096)",
        worker_threads,
        num_workers
    );

    // Create tenant cache (preload deferred to background task for faster startup)
    let tenant_cache: TenantCache = Cache::builder()
        .max_capacity(100)
        .time_to_live(Duration::from_secs(3600))
        .build();
    tracing::info!("✔︎ Tenant cache initialized (preload deferred)");

    // Customer accounts live in their own tenant, created here rather than by a request
    let customer_tenant_id =
        match keycast_api::api::tenant::ensure_customer_tenant(&database.pool).await {
            Ok(Some(tenant)) => {
                tracing::info!("✔︎ Customer tenant ready (id {})", tenant.id);
                Some(tenant.id)
            }
            Ok(None) => {
                tracing::info!("CUSTOMER_TENANT_DOMAIN not set; customer accounts are off");
                None
            }
            Err(e) => {
                tracing::error!("Failed to create the customer tenant: {}", e);
                None
            }
        };

    // Create bcrypt queue for async password hashing during registration
    // Uses email verification latency as natural buffer for CPU-intensive work
    let bcrypt_queue = keycast_api::bcrypt_queue::BcryptQueue::new();
    let bcrypt_sender = bcrypt_queue.sender();
    let _bcrypt_worker_handles = bcrypt_queue.spawn_workers(database.pool.clone());
    let _deletion_notice_handle = keycast_api::customer_deletion::spawn_delivery_task(
        database.pool.clone(),
        server_keys.clone(),
    );
    let _bcrypt_cleanup_handle =
        keycast_api::bcrypt_queue::spawn_cleanup_task(database.pool.clone());
    tracing::info!(
        "✔︎ Bcrypt queue initialized ({} workers, cleanup every 5min)",
        num_cpus::get()
    );

    // Create secret pool for instant authorization creation
    // Background producer pre-computes (secret, bcrypt_hash) pairs
    let secret_pool = keycast_core::secret_pool::SecretPool::default();
    let secret_pool_receiver = secret_pool.receiver();
    let _secret_pool_producer = secret_pool.spawn_producer();
    tracing::info!("✔︎ Secret pool initialized (capacity: 100, bcrypt cost: 10)");

    // Create API state with http_handler_cache for on-demand loading
    // Note: api no longer depends on signer's handler cache (decoupled)
    let api_state = Arc::new(keycast_api::state::KeycastState {
        db: database.pool.clone(),
        key_manager: Arc::new(api_key_manager),
        signer_handlers: None, // Deprecated: api uses http_handler_cache with on-demand loading
        http_handler_cache: new_http_handler_cache(),
        server_keys,
        tenant_cache,
        bcrypt_sender,
        redis: Some(prefixed_redis),
        secret_pool: secret_pool_receiver,
        secure_cookies: is_deployed,
    });

    // Set global state for routes that use it
    keycast_api::state::KEYCAST_STATE
        .set(api_state.clone())
        .ok();

    // Each buyer team's kind:10050, for teams whose published list is not the configured one
    if let Some(tenant_id) = customer_tenant_id {
        let _team_inbox_handle = keycast_api::team_inbox::spawn_sweep(
            database.pool.clone(),
            api_state.key_manager.clone(),
            tenant_id,
        );
    }

    // Get API port (default 3000)
    let api_port = env::var("PORT")
        .unwrap_or_else(|_| "3000".to_string())
        .parse::<u16>()
        .unwrap_or(3000);

    // Set up static file directories
    let root_dir = env!("CARGO_MANIFEST_DIR");

    // Use WEB_BUILD_DIR if set, otherwise use web/build for dev
    let web_build_dir = env::var("WEB_BUILD_DIR").unwrap_or_else(|_| {
        PathBuf::from(root_dir)
            .parent()
            .unwrap()
            .join("web/build")
            .to_string_lossy()
            .to_string()
    });

    tracing::info!("✔︎ Serving web frontend from: {}", web_build_dir);

    // CORS configuration
    use tower_http::cors::AllowOrigin;

    let allowed_origins_str = env::var("ALLOWED_ORIGINS")?; // Validated above
    let allowed_origins_for_closure = allowed_origins_str.clone();
    // Only for development: production never trusts a localhost origin
    let allow_localhost = env::var("ALLOW_LOCALHOST_ORIGINS").is_ok_and(|value| value == "true");

    let auth_cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _| {
            let origin_str = origin.to_str().unwrap_or("");
            origin_is_allowed(origin_str, &allowed_origins_for_closure, allow_localhost)
        }))
        .allow_methods([
            axum::http::Method::POST,
            axum::http::Method::GET,
            axum::http::Method::OPTIONS,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
        ])
        .allow_headers(cors_allowed_headers())
        .allow_credentials(true)
        .max_age(std::time::Duration::from_secs(86400));

    let public_cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(cors_allowed_headers())
        .allow_credentials(false)
        .max_age(std::time::Duration::from_secs(86400));

    // Get pure API routes (JSON endpoints only) - pass authorization sender
    let api_routes = keycast_api::api::http::routes::api_routes(
        database.pool.clone(),
        api_state.clone(),
        auth_cors,
        public_cors,
        Some(auth_tx),
    );

    // Serve examples directory (only in development)
    let enable_examples = env::var("ENABLE_EXAMPLES")
        .unwrap_or_else(|_| "false".to_string())
        .parse::<bool>()
        .unwrap_or(false);

    // Routes for Apple/Android app association files (with correct content type)
    let well_known_routes = Router::new()
        .route(
            "/apple-app-site-association",
            get(apple_app_site_association),
        )
        .route("/assetlinks.json", get(assetlinks_json))
        .route(
            "/oauth-authorization-server",
            get(keycast_api::api::http::atproto_oauth_metadata::authorization_server_metadata),
        )
        .with_state(web_build_dir.clone());

    let mut app = Router::new()
        // Health checks at root level (for k8s/Cloud Run)
        .route("/health", get(health_check))
        .route("/healthz/startup", get(health_check))
        .route("/healthz/ready", get(health_check))
        // NIP-05 discovery at root level
        .route(
            "/.well-known/nostr.json",
            get(keycast_api::api::http::nostr_discovery_public),
        )
        .with_state(database.pool.clone())
        // Apple/Android app association files
        .nest("/.well-known", well_known_routes)
        // All API endpoints under /api prefix
        .nest("/api", api_routes);

    // Only serve examples when enabled
    if enable_examples {
        // In Docker, examples are at /app/examples; in dev, relative to workspace root
        let examples_path = if PathBuf::from("/app/examples").exists() {
            PathBuf::from("/app/examples")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("examples")
        };
        tracing::info!(
            "✔︎ Examples directory enabled at /examples (serving from {:?})",
            examples_path
        );
        app = app.nest_service("/examples", ServeDir::new(&examples_path));

        // Serve keycast-client dist for examples (IIFE bundle)
        let client_dist_path = if PathBuf::from("/app/packages/keycast-client/dist").exists() {
            PathBuf::from("/app/packages/keycast-client/dist")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("packages/keycast-client/dist")
        };
        if client_dist_path.exists() {
            tracing::info!(
                "✔︎ Keycast client served at /dist (from {:?})",
                client_dist_path
            );
            app = app.nest_service("/dist", ServeDir::new(&client_dist_path));
        }
    }

    // SvelteKit frontend serving is optional.
    //
    // In deployments where end users should never see a keycast personal UI
    // (e.g. Synvya, where identity is managed by the parent product and keycast
    // only needs to expose its OAuth/API surface), set DISABLE_WEB_UI=true.
    // Non-API requests then redirect to WEB_UI_REDIRECT_URL (if set) or 404.
    //
    // /api/*, /.well-known/*, /health*, and the server-rendered
    // /api/oauth/authorize approval page are unaffected.
    let disable_web_ui = env::var("DISABLE_WEB_UI")
        .unwrap_or_else(|_| "false".to_string())
        .parse::<bool>()
        .unwrap_or(false);

    let app = if disable_web_ui {
        let redirect_url = env::var("WEB_UI_REDIRECT_URL").ok();
        tracing::info!(
            "✔︎ Web UI disabled (DISABLE_WEB_UI=true). Non-API requests will {}",
            match &redirect_url {
                Some(url) => format!("redirect to {}", url),
                None => "return 404".to_string(),
            }
        );

        // Email verification links land on /verify-email, a SvelteKit SPA route.
        // Even in DISABLE_WEB_UI deployments we must serve this page (plus its JS/CSS
        // assets) so the client can POST the token to /api/auth/verify-email.
        let index_path = PathBuf::from(&web_build_dir).join("index.html");
        let verify_index_path = index_path.clone();
        let verify_email_handler = move || {
            let index_path = verify_index_path.clone();
            async move {
                match tokio::fs::read_to_string(&index_path).await {
                    Ok(content) => Html(inject_runtime_env(&content)).into_response(),
                    Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
                }
            }
        };

        // SvelteKit entry points must redirect, not serve the SPA. Without
        // explicit routes, the ServeDir fallback below would expose the login
        // page anyway: `/` resolves to `index.html` via
        // `append_index_html_on_directories`, and `/index.html` is a real file
        // in the build output.
        let redirect_url_for_routes = redirect_url.clone();
        let redirect_handler = axum::routing::get(move || {
            let redirect_url = redirect_url_for_routes.clone();
            async move {
                match redirect_url {
                    Some(url) => axum::response::Redirect::temporary(&url).into_response(),
                    None => (StatusCode::NOT_FOUND, "Not found").into_response(),
                }
            }
        });

        let app = app
            .route("/", redirect_handler.clone())
            .route("/index.html", redirect_handler)
            .route("/verify-email", axum::routing::get(verify_email_handler));

        // Serve SvelteKit static assets (/_app/*, favicon, logos) needed by the
        // verify-email page. Unmatched routes redirect to WEB_UI_REDIRECT_URL.
        // `append_index_html_on_directories(false)` prevents ServeDir from
        // silently serving build/index.html for any directory-style request
        // beyond `/` (which is already routed explicitly above).
        let redirect_url_for_fallback = redirect_url.clone();
        app.fallback_service(
            ServeDir::new(&web_build_dir)
                .append_index_html_on_directories(false)
                .fallback(axum::routing::any(move || {
                    let redirect_url = redirect_url_for_fallback.clone();
                    async move {
                        match redirect_url {
                            Some(url) => axum::response::Redirect::temporary(&url).into_response(),
                            None => (StatusCode::NOT_FOUND, "Not found").into_response(),
                        }
                    }
                })),
        )
    } else {
        // SvelteKit frontend - explicitly handle root and index.html with injection
        // This ensures index.html always goes through injection, not served as static file
        let index_path = PathBuf::from(&web_build_dir).join("index.html");
        let index_path_for_root = index_path.clone();
        let index_path_for_index = index_path.clone();

        // Handler that injects runtime env vars into index.html
        let inject_handler = move || {
            let index_path = index_path_for_root.clone();
            async move {
                match tokio::fs::read_to_string(&index_path).await {
                    Ok(content) => {
                        let injected_content = inject_runtime_env(&content);
                        Html(injected_content).into_response()
                    }
                    Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
                }
            }
        };

        let inject_handler_index = move || {
            let index_path = index_path_for_index.clone();
            async move {
                match tokio::fs::read_to_string(&index_path).await {
                    Ok(content) => {
                        let injected_content = inject_runtime_env(&content);
                        Html(injected_content).into_response()
                    }
                    Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
                }
            }
        };

        let app = app
            .route("/", axum::routing::get(inject_handler))
            .route("/index.html", axum::routing::get(inject_handler_index));

        // Serve other static files, with fallback for SPA routes (non-file routes)
        let web_build_dir_for_fallback = web_build_dir.clone();
        let index_path_for_fallback = PathBuf::from(&web_build_dir).join("index.html");
        app.fallback_service(ServeDir::new(&web_build_dir).fallback(axum::routing::get(
            move || {
                let index_path = index_path_for_fallback.clone();
                let _web_build_dir = web_build_dir_for_fallback.clone();
                async move {
                    match tokio::fs::read_to_string(&index_path).await {
                        Ok(content) => {
                            let injected_content = inject_runtime_env(&content);
                            Html(injected_content).into_response()
                        }
                        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
                    }
                }
            },
        )))
    };

    // Add request tracing with trace_id for debugging
    // TraceLayer creates a span for each request with method, uri, and trace_id
    // All logs within the request will automatically include these fields
    let app = app.layer(
        TraceLayer::new_for_http().make_span_with(|request: &Request<Body>| {
            // Use incoming x-trace-id header or generate new 8-char UUID
            let trace_id = request
                .headers()
                .get("x-trace-id")
                .and_then(|v| v.to_str().ok())
                .map(String::from)
                .unwrap_or_else(|| Uuid::new_v4().to_string()[..8].to_string());

            tracing::span!(
                Level::INFO,
                "request",
                method = %request.method(),
                uri = %request.uri(),
                trace_id = %trace_id,
            )
        }),
    );

    // Add Cache-Control headers for browser caching
    let app = app.layer(middleware::from_fn(cache_control_middleware));

    // Try dual-stack [::] first (accepts both IPv4 and IPv6), fall back to 0.0.0.0
    let dual_stack_addr = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, api_port));
    let ipv4_addr = std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, api_port));
    tracing::info!("✔︎ API server ready on port {}", api_port);

    // Setup graceful shutdown with TaskTracker for background tasks
    let shutdown_signal = Arc::new(Notify::new());
    let shutdown_for_api = shutdown_signal.clone();
    let client_for_shutdown = signer.client();
    let pool_for_shutdown = database.pool.clone();
    let task_tracker = TaskTracker::new();

    // Spawn API server with graceful shutdown
    let api_handle = tokio::spawn(async move {
        let listener = match tokio::net::TcpListener::bind(dual_stack_addr).await {
            Ok(l) => {
                tracing::info!(
                    "🌐 API server listening on {} (dual-stack)",
                    dual_stack_addr
                );
                l
            }
            Err(_) => {
                tracing::info!(
                    "🌐 API server listening on {} (IPv4-only, IPv6 unavailable)",
                    ipv4_addr
                );
                tokio::net::TcpListener::bind(ipv4_addr)
                    .await
                    .expect("Failed to bind API server")
            }
        };
        axum::serve(listener, app)
            .tcp_nodelay(true)
            .with_graceful_shutdown(async move {
                shutdown_for_api.notified().await;
            })
            .await
            .unwrap();
    });

    // Spawn Signer daemon task (connects to relays in background for faster startup)
    let signer_handle = task_tracker.spawn(async move {
        let mut signer = signer;
        // Connect to relays in background (deferred from startup for faster health checks)
        if let Err(e) = signer.connect_to_relays().await {
            tracing::error!("Failed to connect to relays: {}", e);
        }
        tracing::info!("🤙 Signer daemon ready, listening for NIP-46 requests");
        signer.run().await.unwrap();
    });

    // Spawn tenant cache preload task (deferred from startup for faster health checks)
    let tenant_pool = database.pool.clone();
    let tenant_cache_for_preload = api_state.tenant_cache.clone();
    task_tracker.spawn(async move {
        let tenants: Vec<Tenant> = sqlx::query_as(
            "SELECT id, domain, name, settings, created_at, updated_at FROM tenants",
        )
        .fetch_all(&tenant_pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("Failed to preload tenants: {}", e);
            vec![]
        });

        for tenant in tenants {
            let domain = tenant.domain.clone();
            tenant_cache_for_preload
                .insert(domain.clone(), Arc::new(tenant))
                .await;
        }
        tracing::info!(
            "✔︎ Tenant cache preloaded ({} tenants)",
            tenant_cache_for_preload.entry_count()
        );
    });

    // Note: Heartbeat and hashring coordination is now handled internally by ClusterCoordinator
    // via Redis Pub/Sub for instant updates and 30s heartbeat for crash detection

    println!("✨ Unified service running!");
    println!("   API: http://0.0.0.0:{}", api_port);
    println!("   Signer: NIP-46 relay listener active");
    println!(
        "   Tokio workers: {}, relay workers: {} (queue: 4096)",
        worker_threads, num_workers
    );
    println!(
        "   Instance: {} (cluster-hashring Redis Pub/Sub enabled)",
        instance_id
    );
    println!("   HTTP handler cache: on-demand loading enabled\n");

    // Wait for shutdown signal
    wait_for_shutdown_signal().await;
    shutdown_signal.notify_waiters();

    tracing::info!("Shutting down gracefully...");

    // Close task tracker to prevent new tasks from being spawned
    task_tracker.close();

    // Leave the cluster first. Nothing deregisters the instance on drop, so a
    // restarted instance found this one still in the hashring and skipped every
    // bunker hashed to it until the 30-second stale cleanup.
    if let Err(e) = coordinator.force_deregister().await {
        tracing::warn!(
            "Cluster deregister failed; the stale cleanup removes this instance: {}",
            e
        );
    }

    // Shutdown signer client (disconnect from relays)
    client_for_shutdown.shutdown().await;

    // Wait for API server to drain (max 15s to leave buffer before Cloud Run's 30s timeout)
    match tokio::time::timeout(Duration::from_secs(15), api_handle).await {
        Ok(result) => {
            if let Err(e) = result {
                tracing::warn!("API server task error: {:?}", e);
            }
        }
        Err(_) => {
            tracing::warn!("API server shutdown timed out after 15s");
        }
    }

    // Wait for signer and other tracked tasks to complete (max 10s)
    match tokio::time::timeout(Duration::from_secs(10), task_tracker.wait()).await {
        Ok(()) => {
            tracing::info!("All tracked tasks completed");
        }
        Err(_) => {
            tracing::warn!("Task tracker wait timed out after 10s, aborting signer");
            signer_handle.abort();
        }
    }

    // Close database pool
    pool_for_shutdown.close().await;

    tracing::info!("Graceful shutdown complete");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    fn cors_allows_safari_no_cache_headers() {
        let names: Vec<String> = cors_allowed_headers()
            .iter()
            .map(|h| h.to_string())
            .collect();
        for want in [
            "content-type",
            "authorization",
            "cache-control",
            "pragma",
            "x-synvya-confirmation",
        ] {
            assert!(names.iter().any(|n| n == want), "missing {want}");
        }
    }

    #[test]
    #[serial]
    fn test_inject_runtime_env_with_head_tag() {
        let html = r#"<!DOCTYPE html>
<html>
<head>
    <title>Test</title>
</head>
<body>
    <h1>Hello</h1>
</body>
</html>"#;

        // Set environment variables
        std::env::set_var("APP_URL", "https://example.com");
        std::env::set_var("ALLOWED_PUBKEYS", "pubkey1,pubkey2");

        let result = inject_runtime_env(html);

        // Should inject script before </head>
        assert!(result.contains("window.__ENV__"));
        assert!(result.contains("VITE_DOMAIN"));
        assert!(result.contains("https://example.com"));
        assert!(result.contains("ALLOWED_PUBKEYS"));
        assert!(result.contains("pubkey1,pubkey2"));
        assert!(result.contains("</head>"));

        // Clean up
        std::env::remove_var("APP_URL");
        std::env::remove_var("ALLOWED_PUBKEYS");
    }

    #[test]
    #[serial]
    fn test_inject_runtime_env_without_head_tag() {
        let html = r#"<!DOCTYPE html>
<html>
<body>
    <h1>Hello</h1>
</body>
</html>"#;

        std::env::set_var("APP_URL", "https://example.com");

        let result = inject_runtime_env(html);

        // Should inject before <body>
        assert!(result.contains("window.__ENV__"));
        assert!(result.contains("<body>"));

        std::env::remove_var("APP_URL");
    }

    #[test]
    #[serial]
    fn test_inject_runtime_env_no_env_vars() {
        let html = r#"<!DOCTYPE html>
<html>
<head>
    <title>Test</title>
</head>
<body>
    <h1>Hello</h1>
</body>
</html>"#;

        // Clear all env vars that might be set from other tests
        std::env::remove_var("APP_URL");
        std::env::remove_var("ALLOWED_PUBKEYS");
        std::env::remove_var("SHOW_TEAMS_FUNCTIONALITY");

        let result = inject_runtime_env(html);

        // Should return original HTML unchanged
        assert_eq!(result, html);
        assert!(!result.contains("window.__ENV__"));
    }

    #[test]
    #[serial]
    fn test_inject_runtime_env_all_vars() {
        let html = r#"<!DOCTYPE html>
<html>
<head>
    <title>Test</title>
</head>
<body>
    <h1>Hello</h1>
</body>
</html>"#;

        std::env::set_var("APP_URL", "https://example.com");
        std::env::set_var("ALLOWED_PUBKEYS", "key1,key2");
        std::env::set_var("SHOW_TEAMS_FUNCTIONALITY", "true");

        let result = inject_runtime_env(html);

        assert!(result.contains("VITE_DOMAIN"));
        assert!(result.contains("ALLOWED_PUBKEYS"));
        assert!(result.contains("SHOW_TEAMS_FUNCTIONALITY"));

        std::env::remove_var("APP_URL");
        std::env::remove_var("ALLOWED_PUBKEYS");
        std::env::remove_var("SHOW_TEAMS_FUNCTIONALITY");
    }

    #[test]
    fn test_localhost_is_refused_unless_explicitly_allowed() {
        let allowed = "https://login.divine.video";

        for origin in ["http://localhost", "http://localhost:5173"] {
            assert!(!origin_is_allowed(origin, allowed, false), "{origin}");
            assert!(origin_is_allowed(origin, allowed, true), "{origin}");
        }

        // The flag covers localhost and nothing else
        assert!(!origin_is_allowed(
            "http://localhost.evil.example.org",
            allowed,
            true
        ));
        assert!(!origin_is_allowed(
            "https://evil.example.org",
            allowed,
            true
        ));
    }

    #[test]
    fn test_origin_is_allowed_for_exact_match() {
        assert!(origin_is_allowed(
            "https://login.divine.video",
            "https://login.divine.video,https://divine.video",
            false
        ));
    }

    #[test]
    fn test_origin_is_allowed_for_pages_preview_wildcard() {
        assert!(origin_is_allowed(
            "https://f582401d.openvine-app.pages.dev",
            "https://login.divine.video,https://*.openvine-app.pages.dev",
            false
        ));
    }

    #[test]
    fn test_origin_is_not_allowed_for_non_matching_wildcard_host() {
        assert!(!origin_is_allowed(
            "https://openvine-app.pages.dev",
            "https://login.divine.video,https://*.openvine-app.pages.dev",
            false
        ));
        assert!(!origin_is_allowed(
            "https://evil.pages.dev",
            "https://login.divine.video,https://*.openvine-app.pages.dev",
            false
        ));
    }
}

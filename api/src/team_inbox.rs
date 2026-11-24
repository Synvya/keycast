// ABOUTME: Publishes each buyer team's kind:10050 inbox relays, signed by the team key, when the
// ABOUTME: team is made and in a sweep at start. Design: docs/synvya/customer-accounts.md §16

use keycast_core::encryption::KeyManager;
use nostr_sdk::prelude::*;
use sqlx::{FromRow, PgPool};
use std::sync::Arc;
use std::time::Duration;

/// NIP-17's inbox relays list.
const INBOX_RELAYS_KIND: u16 = 10050;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

fn env_list(name: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The relays the event names: `CUSTOMER_TEAM_INBOX_RELAYS`. Empty turns publishing off.
pub fn inbox_relays() -> Vec<String> {
    env_list("CUSTOMER_TEAM_INBOX_RELAYS")
}

/// The relays the event is sent to: the ones Keycast itself reaches, `BUNKER_RELAYS`.
fn publish_relays() -> Vec<String> {
    env_list("BUNKER_RELAYS")
}

/// The team's kind:10050: empty content, one `relay` tag per inbox relay.
pub fn inbox_event(team_keys: &Keys, relays: &[String]) -> Result<Event, String> {
    let tags = relays
        .iter()
        .map(|relay| {
            Tag::parse(vec!["relay".to_string(), relay.clone()]).map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    EventBuilder::new(Kind::Custom(INBOX_RELAYS_KIND), "")
        .tags(tags)
        .sign_with_keys(team_keys)
        .map_err(|e| e.to_string())
}

/// Send the event to every target relay. Ok when at least one accepted it.
async fn send(event: &Event, targets: &[String]) -> Result<(), String> {
    let client = Client::default();
    for relay in targets {
        if let Err(e) = client.add_relay(relay.as_str()).await {
            tracing::debug!("team inbox: add_relay {} failed: {}", relay, e);
        }
    }
    client.connect().await;
    client.wait_for_connection(CONNECT_TIMEOUT).await;
    let result = tokio::time::timeout(PUBLISH_TIMEOUT, client.send_event(event)).await;
    client.disconnect().await;
    match result {
        Ok(Ok(output)) if !output.success.is_empty() => Ok(()),
        Ok(Ok(output)) => Err(format!("no relay accepted it: {:?}", output.failed)),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timed out".to_string()),
    }
}

/// Publish the team's inbox relays and record them. Best effort: a failure logs a warning and
/// writes no row, so the next sweep tries again.
pub async fn publish_for_team(pool: &PgPool, stored_key_id: i32, team_keys: &Keys) {
    let relays = inbox_relays();
    let targets = publish_relays();
    if relays.is_empty() || targets.is_empty() {
        return;
    }
    let team_pubkey = team_keys.public_key().to_hex();
    let event = match inbox_event(team_keys, &relays) {
        Ok(event) => event,
        Err(e) => {
            tracing::warn!(team_pubkey = %team_pubkey, "team inbox: event not built: {}", e);
            return;
        }
    };
    if let Err(e) = send(&event, &targets).await {
        tracing::warn!(team_pubkey = %team_pubkey, "team inbox: kind:10050 not published: {}", e);
        return;
    }
    let recorded = sqlx::query(
        "INSERT INTO customer_team_inbox (stored_key_id, relays, event_id, published_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (stored_key_id) DO UPDATE
         SET relays = EXCLUDED.relays, event_id = EXCLUDED.event_id, published_at = NOW()",
    )
    .bind(stored_key_id)
    .bind(relays.join(","))
    .bind(event.id.to_hex())
    .execute(pool)
    .await;
    match recorded {
        Ok(_) => tracing::info!(
            event = "team_inbox_published",
            team_pubkey = %team_pubkey,
            event_id = %event.id,
            "Buyer team kind:10050 published"
        ),
        Err(e) => {
            tracing::warn!(team_pubkey = %team_pubkey, "team inbox: published, not recorded: {}", e)
        }
    }
}

#[derive(FromRow)]
struct DueTeam {
    id: i32,
    pubkey: String,
    secret_key: Vec<u8>,
}

/// Publish for every team key of the customer tenant whose recorded list is not the configured
/// one. Returns how many were attempted.
pub async fn sweep(pool: &PgPool, key_manager: &dyn KeyManager, customer_tenant_id: i64) -> usize {
    let relays = inbox_relays();
    if relays.is_empty() || publish_relays().is_empty() {
        return 0;
    }
    let due: Vec<DueTeam> = match sqlx::query_as(
        "SELECT sk.id, sk.pubkey, sk.secret_key
         FROM stored_keys sk
         JOIN teams t ON t.id = sk.team_id
         LEFT JOIN customer_team_inbox i ON i.stored_key_id = sk.id
         WHERE sk.tenant_id = $1 AND (i.relays IS NULL OR i.relays <> $2)
         ORDER BY sk.id",
    )
    .bind(customer_tenant_id)
    .bind(relays.join(","))
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!("team inbox: sweep query failed: {}", e);
            return 0;
        }
    };
    for team in &due {
        let keys = match key_manager.decrypt(&team.secret_key).await {
            Ok(secret) => match SecretKey::from_slice(&secret) {
                Ok(secret) => Keys::new(secret),
                Err(e) => {
                    tracing::warn!(team_pubkey = %team.pubkey, "team inbox: bad team key: {}", e);
                    continue;
                }
            },
            Err(e) => {
                tracing::warn!(team_pubkey = %team.pubkey, "team inbox: team key not decrypted: {}", e);
                continue;
            }
        };
        publish_for_team(pool, team.id, &keys).await;
    }
    due.len()
}

/// Run the sweep once, in the background, after start.
pub fn spawn_sweep(
    pool: PgPool,
    key_manager: Arc<Box<dyn KeyManager>>,
    customer_tenant_id: i64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let attempted = sweep(&pool, key_manager.as_ref().as_ref(), customer_tenant_id).await;
        if attempted > 0 {
            tracing::info!("team inbox: sweep published for {} buyer teams", attempted);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_event_names_each_inbox_relay_and_is_signed_by_the_team_key() {
        let keys = Keys::generate();
        let relays = vec![
            "wss://relay.example.com".to_string(),
            "wss://other.example.com".to_string(),
        ];
        let event = inbox_event(&keys, &relays).unwrap();
        assert_eq!(event.kind, Kind::Custom(10050));
        assert_eq!(event.pubkey, keys.public_key());
        assert!(event.content.is_empty());
        let named: Vec<String> = event
            .tags
            .iter()
            .filter(|t| t.kind() == TagKind::Relay)
            .filter_map(|t| t.content().map(str::to_string))
            .collect();
        assert_eq!(named, relays);
        assert!(event.verify().is_ok());
    }
}

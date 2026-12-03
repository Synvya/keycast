#![cfg(feature = "integration-tests")]

// ABOUTME: Removing an owner-tenant team member revokes the grants that name them as holder
// ABOUTME: (remove_member_logged), and leaves every other grant: another member's, a delegate's, another team's

use keycast_core::custom_permissions::allowed_kinds::AllowedKindsConfig;
use keycast_core::repositories::{
    remove_member_logged, AuthorizationRepository, OwnerTeamEvent, TeamRepository,
};
use nostr_sdk::Keys;
use sqlx::PgPool;
use uuid::Uuid;

mod common;

const TENANT: i64 = 1;

async fn setup_pool() -> PgPool {
    common::assert_test_database_url();
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:password@localhost/keycast_test".to_string());
    let pool = PgPool::connect(&database_url)
        .await
        .expect("Failed to connect to database");
    sqlx::migrate!("../database/migrations")
        .run(&pool)
        .await
        .expect("Failed to run migrations");
    pool
}

async fn ensure_user(pool: &PgPool, pubkey: &str) {
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         ON CONFLICT DO NOTHING",
    )
    .bind(pubkey)
    .bind(TENANT)
    .execute(pool)
    .await
    .expect("user insert");
}

struct Team {
    team_id: i32,
    stored_key_id: i32,
    policy_id: i32,
}

/// A team with `admin` as its admin, `members` as members, and one stored key.
async fn team(pool: &PgPool, admin: &str, members: &[&str]) -> Team {
    ensure_user(pool, admin).await;
    let repo = TeamRepository::new(pool.clone());
    let created = repo
        .create_with_admin(
            TENANT,
            &format!("Removal Team {}", Uuid::new_v4()),
            admin,
            serde_json::to_value(AllowedKindsConfig::default()).unwrap(),
        )
        .await
        .expect("team");
    let team_id = created.team.id;
    for member in members {
        ensure_user(pool, member).await;
        sqlx::query(
            "INSERT INTO team_users (team_id, user_pubkey, role, created_at, updated_at)
             VALUES ($1, $2, 'member', NOW(), NOW())",
        )
        .bind(team_id)
        .bind(member)
        .execute(pool)
        .await
        .expect("member");
    }
    let stored_key_id: i32 = sqlx::query_scalar(
        "INSERT INTO stored_keys (tenant_id, team_id, name, pubkey, secret_key, created_at, updated_at)
         VALUES ($1, $2, 'test-key', $3, $4::bytea, NOW(), NOW())
         RETURNING id",
    )
    .bind(TENANT)
    .bind(team_id)
    .bind(Keys::generate().public_key().to_hex())
    .bind(b"placeholder-encrypted-key".as_ref())
    .fetch_one(pool)
    .await
    .expect("stored key");
    Team {
        team_id,
        stored_key_id,
        policy_id: created.policies[0].policy.id,
    }
}

/// A grant on the team's key, held by `holder` (`None`: a delegate's). Answers its bunker key.
async fn grant(pool: &PgPool, team: &Team, label: Option<&str>, holder: Option<&str>) -> String {
    let bunker = Keys::generate().public_key().to_hex();
    AuthorizationRepository::new(pool.clone())
        .create_for_member(
            TENANT,
            team.stored_key_id,
            team.policy_id,
            "hash",
            &bunker,
            &serde_json::json!(["wss://relay.example.com"]),
            None,
            None,
            label,
            holder,
        )
        .await
        .expect("grant");
    bunker
}

async fn is_revoked(pool: &PgPool, bunker: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT revoked_at IS NOT NULL FROM authorizations WHERE bunker_public_key = $1",
    )
    .bind(bunker)
    .fetch_one(pool)
    .await
    .expect("grant row")
}

async fn remove(pool: &PgPool, team: &Team, member: &str, actor: &str) -> Option<Vec<String>> {
    remove_member_logged(
        pool,
        &OwnerTeamEvent {
            tenant_id: TENANT,
            team_id: team.team_id,
            action: "removed",
            member_pubkey: member,
            role: None,
            actor_pubkey: Some(actor),
            by_support: false,
        },
    )
    .await
    .expect("remove")
}

fn key() -> String {
    Keys::generate().public_key().to_hex()
}

#[tokio::test]
async fn test_removing_a_member_revokes_the_grants_they_hold_and_nothing_else() {
    let pool = setup_pool().await;
    let (owner, bob, carol) = (key(), key(), key());
    let t = team(&pool, &owner, &[&bob, &carol]).await;

    let bobs = grant(&pool, &t, None, Some(&bob)).await;
    let bobs_second = grant(&pool, &t, None, Some(&bob)).await;
    let carols = grant(&pool, &t, None, Some(&carol)).await;
    let server = grant(&pool, &t, Some("Synvya Server (staging)"), None).await;
    let unnamed = grant(&pool, &t, None, None).await;

    let mut revoked = remove(&pool, &t, &bob, &owner)
        .await
        .expect("bob was a member");
    revoked.sort();
    let mut expected = vec![bobs.clone(), bobs_second.clone()];
    expected.sort();
    assert_eq!(revoked, expected);

    assert!(is_revoked(&pool, &bobs).await);
    assert!(is_revoked(&pool, &bobs_second).await);
    assert!(
        !is_revoked(&pool, &carols).await,
        "another member's grant stays"
    );
    assert!(
        !is_revoked(&pool, &server).await,
        "a delegate's grant outlives who minted it"
    );
    assert!(
        !is_revoked(&pool, &unnamed).await,
        "a grant with no holder is left alone"
    );
}

#[tokio::test]
async fn test_removal_from_one_team_leaves_the_members_grants_on_another_team() {
    let pool = setup_pool().await;
    let (owner, bob) = (key(), key());
    let first = team(&pool, &owner, &[&bob]).await;
    let second = team(&pool, &owner, &[&bob]).await;

    let on_first = grant(&pool, &first, None, Some(&bob)).await;
    let on_second = grant(&pool, &second, None, Some(&bob)).await;

    remove(&pool, &first, &bob, &owner)
        .await
        .expect("bob was a member");

    assert!(is_revoked(&pool, &on_first).await);
    assert!(!is_revoked(&pool, &on_second).await);
}

#[tokio::test]
async fn test_removing_someone_who_is_not_a_member_changes_nothing() {
    let pool = setup_pool().await;
    let (owner, stranger) = (key(), key());
    let t = team(&pool, &owner, &[]).await;
    // A grant naming a person who is not on the team (it cannot happen through the API).
    let theirs = grant(&pool, &t, None, Some(&stranger)).await;

    assert_eq!(remove(&pool, &t, &stranger, &owner).await, None);
    assert!(!is_revoked(&pool, &theirs).await);
}

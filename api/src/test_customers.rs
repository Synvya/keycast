// ABOUTME: Removes test people from a local customer tenant (`keycast --purge-test-customers`)
// ABOUTME: Refused on staging and production; only `@example.test` emails; keeps team members

//! Synvya. A local run of the buyer walks signs in new people and closes their accounts; their
//! users, keys and sign-in tokens stay in the customer tenant. [`purge`] removes the ones whose
//! email matches a pattern, each with `UserRepository::delete_customer_account`. The rules are
//! in `docs/synvya/customer-accounts.md` (removing test people).

use keycast_core::repositories::UserRepository;
use sqlx::PgPool;

/// The only domain a pattern may name: reserved for tests, so no real person has it.
const TEST_DOMAIN: &str = "@example.test";

/// What happened to one matching person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Removed,
    WouldRemove,
    /// Still a member of this many teams, so kept.
    Kept {
        teams: i64,
    },
    Failed(String),
}

/// One matching person and what happened to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub email: String,
    pub outcome: Outcome,
}

impl std::fmt::Display for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.outcome {
            Outcome::Removed => write!(f, "removed {}", self.email),
            Outcome::WouldRemove => write!(f, "would remove {}", self.email),
            Outcome::Kept { teams } => write!(f, "kept {}: on {} teams", self.email, teams),
            Outcome::Failed(why) => write!(f, "failed {}: {}", self.email, why),
        }
    }
}

/// The `LIKE` pattern for an email pattern such as `walk-*@example.test`, or why it is refused.
/// `*` matches any run of characters; `_` is escaped, so it matches only itself.
pub fn like_pattern(pattern: &str) -> Result<String, String> {
    let local = pattern
        .strip_suffix(TEST_DOMAIN)
        .ok_or_else(|| format!("the pattern must end in {TEST_DOMAIN}"))?;
    if local.is_empty() || local.chars().all(|c| c == '*') {
        return Err("the pattern needs some fixed text before the @".to_string());
    }
    if let Some(bad) = local
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || ".-+*".contains(*c)))
    {
        return Err(format!(
            "the pattern holds {bad:?}; use lowercase letters, digits, '.', '-', '+' and '*'"
        ));
    }
    Ok(format!("{}{}", local.replace('*', "%"), TEST_DOMAIN))
}

/// Refused on a deployed stack: only a local or test database holds walk people.
pub fn refusal_for_env(node_env: &str) -> Option<String> {
    matches!(node_env, "staging" | "production")
        .then(|| format!("refused: NODE_ENV is {node_env}; this command is for a local stack only"))
}

/// Remove (or, with `dry_run`, list) the customer-tenant people whose email matches `like`, in
/// email order. A person still on any team is kept.
pub async fn purge(
    pool: &PgPool,
    tenant_id: i64,
    like: &str,
    dry_run: bool,
) -> Result<Vec<Line>, sqlx::Error> {
    let people: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT u.pubkey, u.email,
                (SELECT COUNT(*) FROM team_users tu WHERE tu.user_pubkey = u.pubkey)
           FROM users u
          WHERE u.tenant_id = $1 AND u.email LIKE $2 ESCAPE '\\'
          ORDER BY u.email",
    )
    .bind(tenant_id)
    .bind(like.replace('_', "\\_"))
    .fetch_all(pool)
    .await?;

    let repo = UserRepository::new(pool.clone());
    let mut lines = Vec::with_capacity(people.len());
    for (pubkey, email, teams) in people {
        let outcome = if teams > 0 {
            Outcome::Kept { teams }
        } else if dry_run {
            Outcome::WouldRemove
        } else {
            match repo.delete_customer_account(&pubkey, tenant_id).await {
                Ok(_) => Outcome::Removed,
                Err(e) => Outcome::Failed(e.to_string()),
            }
        };
        lines.push(Line { email, outcome });
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_walk_pattern_becomes_a_like() {
        assert_eq!(
            like_pattern("walk-*@example.test").unwrap(),
            "walk-%@example.test"
        );
        assert_eq!(
            like_pattern("walk-*-20261211@example.test").unwrap(),
            "walk-%-20261211@example.test"
        );
    }

    #[test]
    fn a_pattern_outside_the_test_domain_or_with_odd_characters_is_refused() {
        for bad in [
            "walk-*@example.com",
            "*@example.test",
            "@example.test",
            "Walk-*@example.test",
            "walk-%@example.test",
            "walk_*@example.test",
            "walk-*@example.test.evil",
        ] {
            assert!(like_pattern(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn staging_and_production_are_refused() {
        assert!(refusal_for_env("staging").is_some());
        assert!(refusal_for_env("production").is_some());
        assert!(refusal_for_env("development").is_none());
        assert!(refusal_for_env("").is_none());
    }
}

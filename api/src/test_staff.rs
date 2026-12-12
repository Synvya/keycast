// ABOUTME: Removes test staff from a local owner tenant (`keycast --purge-test-staff`)
// ABOUTME: Same refusals and pattern rule as the customer purge; keeps a team's last admin

//! Synvya. The store walks invite staff in the owner tenant, and they stay on the store's team
//! after a round. [`purge`] removes the ones whose email matches a pattern: each is taken off
//! every team with the owner team removal (grants revoked, `removed` on `owner_team_events`),
//! then deleted with `UserRepository::delete_account`. A team's last admin is kept. The pattern
//! and the refusals are `test_customers`'. The rules are in `docs/synvya/customer-accounts.md`
//! (the owner tenant's walk people).

use keycast_core::repositories::UserRepository;
use keycast_core::repositories::{remove_member_logged, OwnerTeamEvent};
use sqlx::PgPool;

pub use crate::test_customers::{like_pattern, refusal_for_env};

/// What happened to one matching person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Taken off this many teams, then deleted.
    Removed {
        teams: usize,
    },
    WouldRemove,
    /// The last admin of this team, so kept.
    Kept {
        team: String,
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
            Outcome::Removed { teams } => {
                write!(f, "removed {}: from {} teams", self.email, teams)
            }
            Outcome::WouldRemove => write!(f, "would remove {}", self.email),
            Outcome::Kept { team } => write!(f, "kept {}: last admin of {}", self.email, team),
            Outcome::Failed(why) => write!(f, "failed {}: {}", self.email, why),
        }
    }
}

/// Hostnames a local stack allows so that containers and tools reach Keycast directly. They are
/// not where people sign in, so they never name the owner tenant.
const LOCAL_ACCESS_HOSTS: &[&str] = &["localhost", "127.0.0.1", "host.docker.internal"];

/// The owner tenant's hostname: the one entry of `ALLOWED_TENANT_DOMAINS` that is not the
/// customer tenant's or a local access host. Refused unless there is exactly one.
pub fn owner_tenant_domain(allowed: &str, customer: Option<&str>) -> Result<String, String> {
    let owners: Vec<&str> = allowed
        .split(',')
        .map(str::trim)
        .filter(|d| !d.is_empty() && Some(*d) != customer && !LOCAL_ACCESS_HOSTS.contains(d))
        .collect();
    match owners.as_slice() {
        [one] => Ok(one.to_string()),
        [] => Err("refused: ALLOWED_TENANT_DOMAINS names no owner tenant".to_string()),
        _ => Err(format!(
            "refused: ALLOWED_TENANT_DOMAINS names {} owner tenants; expected one",
            owners.len()
        )),
    }
}

/// Remove (or, with `dry_run`, list) the people of the owner tenant `tenant_id` whose email
/// matches `like`, in email order. `actor` is logged as the remover on each team.
pub async fn purge(
    pool: &PgPool,
    tenant_id: i64,
    like: &str,
    actor: Option<&str>,
    dry_run: bool,
) -> Result<Vec<Line>, sqlx::Error> {
    let people: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT u.pubkey, u.email,
                (SELECT t.name FROM team_users tu JOIN teams t ON t.id = tu.team_id
                  WHERE tu.user_pubkey = u.pubkey AND tu.role = 'admin'
                    AND NOT EXISTS (SELECT 1 FROM team_users o
                                     WHERE o.team_id = tu.team_id AND o.role = 'admin'
                                       AND o.user_pubkey <> u.pubkey)
                  ORDER BY t.name LIMIT 1)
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
    for (pubkey, email, last_admin_of) in people {
        let outcome = if let Some(team) = last_admin_of {
            Outcome::Kept { team }
        } else if dry_run {
            Outcome::WouldRemove
        } else {
            match remove(pool, &repo, tenant_id, &pubkey, actor).await {
                Ok(teams) => Outcome::Removed { teams },
                Err(e) => Outcome::Failed(e),
            }
        };
        lines.push(Line { email, outcome });
    }
    Ok(lines)
}

/// Take the person off each team, then delete them. A grant revoked here leaves the running
/// signer when it next reloads the authorizations.
async fn remove(
    pool: &PgPool,
    repo: &UserRepository,
    tenant_id: i64,
    pubkey: &str,
    actor: Option<&str>,
) -> Result<usize, String> {
    let teams: Vec<i32> = sqlx::query_scalar(
        "SELECT team_id FROM team_users WHERE user_pubkey = $1 ORDER BY team_id",
    )
    .bind(pubkey)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    for team_id in &teams {
        remove_member_logged(
            pool,
            &OwnerTeamEvent {
                tenant_id,
                team_id: *team_id,
                action: "removed",
                member_pubkey: pubkey,
                role: None,
                actor_pubkey: actor,
                by_support: true,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    repo.delete_account(pubkey, tenant_id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(teams.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_owner_tenant_is_the_allowed_domain_that_is_not_the_customers() {
        assert_eq!(
            owner_tenant_domain("auth.example.com, b2b.example.com", Some("b2b.example.com")),
            Ok("auth.example.com".to_string())
        );
        assert!(owner_tenant_domain("b2b.example.com", Some("b2b.example.com")).is_err());
        assert!(owner_tenant_domain("a.example.com,b.example.com", Some("c.example.com")).is_err());
        assert!(owner_tenant_domain("", None).is_err());
    }

    #[test]
    fn local_access_hosts_do_not_count_as_owner_tenants() {
        assert_eq!(
            owner_tenant_domain(
                "keycast.local.synvya.com,b2b-auth.local.synvya.com,host.docker.internal,localhost",
                Some("b2b-auth.local.synvya.com")
            ),
            Ok("keycast.local.synvya.com".to_string())
        );
        assert!(owner_tenant_domain("localhost,host.docker.internal", None).is_err());
    }

    #[test]
    fn a_line_says_what_happened() {
        let line = |outcome| Line {
            email: "walk-manager@example.test".to_string(),
            outcome,
        };
        assert_eq!(
            line(Outcome::Removed { teams: 1 }).to_string(),
            "removed walk-manager@example.test: from 1 teams"
        );
        assert_eq!(
            line(Outcome::Kept {
                team: "Store".to_string()
            })
            .to_string(),
            "kept walk-manager@example.test: last admin of Store"
        );
        assert_eq!(
            line(Outcome::WouldRemove).to_string(),
            "would remove walk-manager@example.test"
        );
    }
}

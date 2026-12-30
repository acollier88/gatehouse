use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use gatehouse_proto::{ApprovalEnvelope, GateRequest, Tier};
use tokio::sync::oneshot;

/// A submit waiting on a human. The submit task holds the receiver; whoever
/// decides sends `Some(envelope)` to approve or `None` to deny.
pub struct Pending {
    pub request: GateRequest,
    pub tier: Tier,
    pub nonce: String,
    pub submitted: Instant,
    pub tx: oneshot::Sender<Option<ApprovalEnvelope>>,
}

pub struct Grant {
    pub argv_glob: String,
    pub expires: Instant,
}

#[derive(Default)]
pub struct Shared {
    pub pending: Mutex<HashMap<String, Pending>>,
    pub grants: Mutex<Vec<Grant>>,
}

impl Shared {
    /// True if a live session grant covers `argv`.
    ///
    /// Matching is on the arguments joined with spaces, same as policy
    /// `args_glob`. If any argument contains whitespace the joined form is
    /// ambiguous (`["git", "status --porcelain"]` vs `git status *`), so
    /// the grant does not match.
    pub fn grant_matches_argv(&self, argv: &[String]) -> bool {
        if argv.is_empty() || argv.iter().any(|a| a.chars().any(char::is_whitespace)) {
            return false;
        }
        let joined = argv.join(" ");
        let mut grants = self.grants.lock().unwrap();
        let now = Instant::now();
        grants.retain(|g| g.expires > now);
        grants.iter().any(|g| {
            glob::Pattern::new(&g.argv_glob)
                .map(|p| p.matches(&joined))
                .unwrap_or(false)
        })
    }

    /// Add a session grant after [`validate_grant_glob`] accepts it.
    pub fn add_grant(&self, argv_glob: String, ttl: Duration) -> Result<(), String> {
        validate_grant_glob(&argv_glob)?;
        self.grants.lock().unwrap().push(Grant {
            argv_glob,
            expires: Instant::now() + ttl,
        });
        Ok(())
    }

    pub fn grant_snapshot(&self) -> Vec<gatehouse_proto::GrantInfo> {
        let mut grants = self.grants.lock().unwrap();
        let now = Instant::now();
        grants.retain(|g| g.expires > now);
        grants
            .iter()
            .map(|g| gatehouse_proto::GrantInfo {
                argv_glob: g.argv_glob.clone(),
                expires_in_secs: (g.expires - now).as_secs(),
            })
            .collect()
    }

    /// Nonce of a pending request, without consuming it. Approval paths need
    /// it to re-derive the ceremony challenge before releasing.
    pub fn pending_nonce(&self, digest: &str) -> Option<String> {
        self.pending
            .lock()
            .unwrap()
            .get(digest)
            .map(|p| p.nonce.clone())
    }

    /// Remove and return the pending entry uniquely identified by a digest
    /// prefix. Errors on no match or ambiguity.
    pub fn take_pending(&self, digest_prefix: &str) -> Result<(String, Pending), String> {
        let mut pending = self.pending.lock().unwrap();
        let matches: Vec<String> = pending
            .keys()
            .filter(|d| d.starts_with(digest_prefix))
            .cloned()
            .collect();
        match matches.as_slice() {
            [] => Err(format!("no pending request matches '{digest_prefix}'")),
            [digest] => {
                let digest = digest.clone();
                let entry = pending.remove(&digest).unwrap();
                Ok((digest, entry))
            }
            _ => Err(format!(
                "'{digest_prefix}' is ambiguous ({} matches); use more characters",
                matches.len()
            )),
        }
    }

    pub fn pending_snapshot(&self) -> Vec<gatehouse_proto::PendingEntry> {
        let pending = self.pending.lock().unwrap();
        let mut entries: Vec<_> = pending
            .iter()
            .map(|(digest, p)| gatehouse_proto::PendingEntry {
                digest: digest.clone(),
                summary: p.request.summary(),
                tier: p.tier,
                harness: p.request.harness.clone(),
                age_secs: p.submitted.elapsed().as_secs(),
            })
            .collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.age_secs));
        entries
    }
}

/// A session grant must name a literal program: its first whitespace-separated
/// token may not contain glob metacharacters. That rejects `*`, `* *`, `?*`,
/// `[a-z]* *`, `n*` and every other glob that would cover programs the
/// operator did not name, while `npm install*` or `cargo *` stay expressible.
///
/// Grants only ever lift the `ask` tier (see `server::grant_lifts`), so even
/// an accepted grant cannot stand in for an ask-strong approval.
pub fn validate_grant_glob(argv_glob: &str) -> Result<(), String> {
    let Some(program) = argv_glob.split_whitespace().next() else {
        return Err("grant glob is empty".into());
    };
    if program.contains(['*', '?', '[', ']', '{', '}']) {
        return Err(format!(
            "grant glob `{argv_glob}` is too broad: it must start with a literal \
             program name, e.g. `npm install*` or `cargo *`"
        ));
    }
    glob::Pattern::new(argv_glob)
        .map(|_| ())
        .map_err(|e| format!("grant glob `{argv_glob}` is not a valid glob: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overly_broad_grants_are_rejected() {
        for g in [
            "",
            "   ",
            "*",
            "* *",
            "**",
            "?*",
            "*  *",
            "[a-z]*",
            "n*",
            "*sh -c*",
            "\t*\t",
            "{git,sudo}",
            "{git,sudo} *",
            "git{status,push}",
        ] {
            assert!(validate_grant_glob(g).is_err(), "{g:?} must be rejected");
        }
    }

    #[test]
    fn literal_program_grants_are_accepted() {
        for g in [
            "true",
            "npm install*",
            "cargo *",
            "git status",
            "/usr/bin/make *",
        ] {
            assert!(validate_grant_glob(g).is_ok(), "{g:?} should be accepted");
        }
    }

    #[test]
    fn rejected_grant_is_not_stored() {
        let s = Shared::default();
        assert!(s.add_grant("*".into(), Duration::from_secs(60)).is_err());
        assert!(s.grant_snapshot().is_empty());
        assert!(!s.grant_matches_argv(&["git".into(), "push".into()]));
    }

    #[test]
    fn grant_does_not_match_an_argument_containing_spaces() {
        let s = Shared::default();
        s.add_grant("git status*".into(), Duration::from_secs(60))
            .unwrap();
        assert!(s.grant_matches_argv(&["git".into(), "status".into()]));
        assert!(s.grant_matches_argv(&["git".into(), "status".into(), "--porcelain".into()]));
        // One argument that looks like two after joining must not match.
        assert!(!s.grant_matches_argv(&["git".into(), "status --porcelain".into()]));
    }
}

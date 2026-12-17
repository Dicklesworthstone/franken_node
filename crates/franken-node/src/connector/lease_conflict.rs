//! bd-8uvb: Overlapping-lease conflict policy and deterministic fork handling logs.
//!
//! Detects overlapping leases on the same resource, resolves via deterministic
//! rules (earliest grant, purpose priority), and halts on dangerous-tier conflicts.
//! Every conflict produces a reproducible fork log entry.

use sha2::Digest;
use std::collections::BTreeSet;

/// Safety tier context for a lease conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictTier {
    Standard,
    Risky,
    Dangerous,
}

impl ConflictTier {
    pub fn parse(s: &str) -> Self {
        match s {
            "Standard" => Self::Standard,
            "Risky" => Self::Risky,
            _ => Self::Dangerous,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Risky => "Risky",
            Self::Dangerous => "Dangerous",
        }
    }
}

/// Purpose priority for conflict resolution (higher = wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeasePurposePriority {
    Operation = 0,
    StateWrite = 1,
    MigrationHandoff = 2,
}

impl LeasePurposePriority {
    pub fn parse(s: &str) -> Self {
        match s {
            "MigrationHandoff" => Self::MigrationHandoff,
            "StateWrite" => Self::StateWrite,
            _ => Self::Operation,
        }
    }
}

/// Configuration for conflict resolution policy.
#[derive(Debug, Clone)]
pub struct ConflictPolicy {
    /// If true, earliest-granted lease wins ties; otherwise, purpose priority breaks ties.
    pub prefer_earliest: bool,
    /// If true, dangerous-tier conflicts always halt.
    pub halt_on_dangerous: bool,
}

impl ConflictPolicy {
    pub fn default_policy() -> Self {
        Self {
            prefer_earliest: true,
            halt_on_dangerous: true,
        }
    }
}

/// An active lease descriptor used for overlap detection.
#[derive(Debug, Clone)]
pub struct ActiveLease {
    pub lease_id: String,
    pub holder: String,
    pub resource: String,
    pub purpose: String,
    pub granted_at: u64,
    pub expires_at: u64,
    pub tier: String,
}

/// A detected conflict between two overlapping leases.
#[derive(Debug, Clone)]
pub struct LeaseConflict {
    pub lease_a: String,
    pub lease_b: String,
    pub resource: String,
    pub overlap_start: u64,
    pub overlap_end: u64,
    pub tier: ConflictTier,
}

/// Result of resolving a conflict.
#[derive(Debug, Clone)]
pub struct ConflictResolution {
    pub winner: String,
    pub loser: String,
    pub rule_applied: String,
    pub halted: bool,
    pub resource: String,
}

/// Error codes for conflict operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictError {
    DangerousHalt { resource: String },
    BothActive { lease_a: String, lease_b: String },
    NoWinner { lease_a: String, lease_b: String },
    ForkLogIncomplete { field: String },
}

impl ConflictError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::DangerousHalt { .. } => "OLC_DANGEROUS_HALT",
            Self::BothActive { .. } => "OLC_BOTH_ACTIVE",
            Self::NoWinner { .. } => "OLC_NO_WINNER",
            Self::ForkLogIncomplete { .. } => "OLC_FORK_LOG_INCOMPLETE",
        }
    }
}

impl std::fmt::Display for ConflictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DangerousHalt { resource } => write!(f, "OLC_DANGEROUS_HALT: {resource}"),
            Self::BothActive { lease_a, lease_b } => {
                write!(f, "OLC_BOTH_ACTIVE: {lease_a} vs {lease_b}")
            }
            Self::NoWinner { lease_a, lease_b } => {
                write!(f, "OLC_NO_WINNER: {lease_a} vs {lease_b}")
            }
            Self::ForkLogIncomplete { field } => {
                write!(f, "OLC_FORK_LOG_INCOMPLETE: missing {field}")
            }
        }
    }
}

/// A deterministic fork handling log entry.
#[derive(Debug, Clone)]
pub struct ForkLogEntry {
    pub entry_id: String,
    pub conflict_lease_a: String,
    pub conflict_lease_b: String,
    pub resource: String,
    pub overlap_start: u64,
    pub overlap_end: u64,
    pub resolution_winner: String,
    pub resolution_rule: String,
    /// Cause of a halt recorded by process_conflicts, when known.
    pub resolution_error_code: Option<&'static str>,
    pub halted: bool,
    pub trace_id: String,
    pub action_id: String,
    pub timestamp: String,
}

/// Detect pairwise overlapping leases on the same resource at time `now`.
///
/// INV-OLC-CLASSIFIED: each detected pair is a conflict.
pub fn detect_conflicts(leases: &[ActiveLease], resource: &str, now: u64) -> Vec<LeaseConflict> {
    active_pairs(&active_leases(leases, resource, now))
        .map(|(conflict, _, _)| conflict)
        .collect()
}

fn active_leases<'a>(leases: &'a [ActiveLease], resource: &str, now: u64) -> Vec<&'a ActiveLease> {
    leases
        .iter()
        .filter(|l| l.resource == resource && l.granted_at <= now && l.expires_at > now)
        .collect()
}

fn pair_tier(a: &ActiveLease, b: &ActiveLease) -> ConflictTier {
    use ConflictTier::{Dangerous, Risky, Standard};
    match (ConflictTier::parse(&a.tier), ConflictTier::parse(&b.tier)) {
        (Dangerous, _) | (_, Dangerous) => Dangerous,
        (Risky, _) | (_, Risky) => Risky,
        _ => Standard,
    }
}

// Each selected interval contains now, so every pair has a nonempty overlap.
// Keep input order and the actual records that established that overlap.
fn active_pairs<'a>(
    leases: &'a [&'a ActiveLease],
) -> impl Iterator<Item = (LeaseConflict, &'a ActiveLease, &'a ActiveLease)> {
    leases.iter().enumerate().flat_map(move |(i, &a)| {
        leases[i + 1..].iter().map(move |&b| {
            let conflict = LeaseConflict {
                lease_a: a.lease_id.clone(),
                lease_b: b.lease_id.clone(),
                resource: a.resource.clone(),
                overlap_start: a.granted_at.max(b.granted_at),
                overlap_end: a.expires_at.min(b.expires_at),
                tier: pair_tier(a, b),
            };
            (conflict, a, b)
        })
    })
}

/// Resolve a conflict using the given policy.
///
/// INV-OLC-DETERMINISTIC: same inputs → same resolution.
/// INV-OLC-DANGEROUS-HALT: dangerous-tier conflicts halt.
pub fn resolve_conflict(
    conflict: &LeaseConflict,
    policy: &ConflictPolicy,
    leases: &[ActiveLease],
) -> Result<ConflictResolution, ConflictError> {
    resolve_pair(conflict, policy, || {
        if conflict.overlap_start >= conflict.overlap_end {
            return None;
        }
        let unique = |id: &str| {
            let mut candidates = leases.iter().filter(|l| {
                l.lease_id == id
                    && l.resource == conflict.resource
                    && l.granted_at <= conflict.overlap_start
                    && l.expires_at >= conflict.overlap_end
            });
            let candidate = candidates.next()?;
            candidates.next().is_none().then_some(candidate)
        };
        Some((unique(&conflict.lease_a)?, unique(&conflict.lease_b)?))
    })
}

fn resolve_pair<'a>(
    conflict: &LeaseConflict,
    policy: &ConflictPolicy,
    lookup: impl FnOnce() -> Option<(&'a ActiveLease, &'a ActiveLease)>,
) -> Result<ConflictResolution, ConflictError> {
    if conflict.lease_a == conflict.lease_b {
        return Err(ConflictError::BothActive {
            lease_a: conflict.lease_a.clone(),
            lease_b: conflict.lease_b.clone(),
        });
    }

    // INV-OLC-DANGEROUS-HALT
    if conflict.tier == ConflictTier::Dangerous && policy.halt_on_dangerous {
        return Err(ConflictError::DangerousHalt {
            resource: conflict.resource.clone(),
        });
    }

    let (a, b) = lookup().ok_or_else(|| ConflictError::NoWinner {
        lease_a: conflict.lease_a.clone(),
        lease_b: conflict.lease_b.clone(),
    })?;
    // A caller may present a previously detected conflict after a tier change.
    if policy.halt_on_dangerous && pair_tier(a, b) == ConflictTier::Dangerous {
        return Err(ConflictError::DangerousHalt {
            resource: conflict.resource.clone(),
        });
    }

    // Deterministic resolution: purpose priority first, then earliest grant
    let priority_a = LeasePurposePriority::parse(&a.purpose) as u8;
    let priority_b = LeasePurposePriority::parse(&b.purpose) as u8;

    let (winner, loser, rule) = if priority_a != priority_b {
        if priority_a > priority_b {
            (&a.lease_id, &b.lease_id, "purpose_priority")
        } else {
            (&b.lease_id, &a.lease_id, "purpose_priority")
        }
    } else if policy.prefer_earliest && a.granted_at != b.granted_at {
        if a.granted_at < b.granted_at {
            (&a.lease_id, &b.lease_id, "earliest_grant")
        } else {
            (&b.lease_id, &a.lease_id, "earliest_grant")
        }
    } else {
        // Fallback: deterministic hash-based
        let mut ha = sha2::Sha256::new();
        sha2::Digest::update(&mut ha, b"lease_conflict_v1:");
        sha2::Digest::update(&mut ha, a.lease_id.as_bytes());
        let score_a = ha.finalize();

        let mut hb = sha2::Sha256::new();
        sha2::Digest::update(&mut hb, b"lease_conflict_v1:");
        sha2::Digest::update(&mut hb, b.lease_id.as_bytes());
        let score_b = hb.finalize();

        if score_a >= score_b {
            (&a.lease_id, &b.lease_id, "hash_tiebreak")
        } else {
            (&b.lease_id, &a.lease_id, "hash_tiebreak")
        }
    };

    Ok(ConflictResolution {
        winner: winner.clone(),
        loser: loser.clone(),
        rule_applied: rule.to_string(),
        halted: false,
        resource: conflict.resource.clone(),
    })
}

/// Create a fork log entry for a resolved (or halted) conflict.
///
/// INV-OLC-FORK-LOG: every conflict produces a reproducible log entry.
pub fn fork_log_entry(
    conflict: &LeaseConflict,
    resolution: Option<&ConflictResolution>,
    trace_id: &str,
    action_id: &str,
    timestamp: &str,
) -> Result<ForkLogEntry, ConflictError> {
    if trace_id.trim().is_empty() {
        return Err(ConflictError::ForkLogIncomplete {
            field: "trace_id".into(),
        });
    }
    if action_id.trim().is_empty() {
        return Err(ConflictError::ForkLogIncomplete {
            field: "action_id".into(),
        });
    }
    if timestamp.trim().is_empty() {
        return Err(ConflictError::ForkLogIncomplete {
            field: "timestamp".into(),
        });
    }

    // Deterministic entry_id from canonicalized conflict identity + action context.
    // Canonicalizing lease IDs prevents ordering artifacts from changing IDs.
    let (lease_lo, lease_hi) = if conflict.lease_a <= conflict.lease_b {
        (conflict.lease_a.as_str(), conflict.lease_b.as_str())
    } else {
        (conflict.lease_b.as_str(), conflict.lease_a.as_str())
    };

    let mut hasher = sha2::Sha256::new();
    sha2::Digest::update(&mut hasher, b"lease_conflict_resolution_v1:");
    sha2::Digest::update(
        &mut hasher,
        (u64::try_from(lease_lo.len()).unwrap_or(u64::MAX)).to_le_bytes(),
    );
    sha2::Digest::update(&mut hasher, lease_lo.as_bytes());
    sha2::Digest::update(
        &mut hasher,
        (u64::try_from(lease_hi.len()).unwrap_or(u64::MAX)).to_le_bytes(),
    );
    sha2::Digest::update(&mut hasher, lease_hi.as_bytes());
    sha2::Digest::update(
        &mut hasher,
        (u64::try_from(conflict.resource.len()).unwrap_or(u64::MAX)).to_le_bytes(),
    );
    sha2::Digest::update(&mut hasher, conflict.resource.as_bytes());
    sha2::Digest::update(&mut hasher, conflict.overlap_start.to_le_bytes());
    sha2::Digest::update(&mut hasher, conflict.overlap_end.to_le_bytes());
    sha2::Digest::update(
        &mut hasher,
        (u64::try_from(trace_id.len()).unwrap_or(u64::MAX)).to_le_bytes(),
    );
    sha2::Digest::update(&mut hasher, trace_id.as_bytes());
    sha2::Digest::update(
        &mut hasher,
        (u64::try_from(action_id.len()).unwrap_or(u64::MAX)).to_le_bytes(),
    );
    sha2::Digest::update(&mut hasher, action_id.as_bytes());
    let mut entry_id = String::with_capacity(21);
    entry_id.push_str("fork-");
    for byte in &hasher.finalize()[..8] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        entry_id.push(HEX[usize::from(byte >> 4)] as char);
        entry_id.push(HEX[usize::from(byte & 15)] as char);
    }

    let (winner, rule, halted) = match resolution {
        Some(r) => (r.winner.clone(), r.rule_applied.clone(), r.halted),
        None => ("none".to_string(), "dangerous_halt".to_string(), true),
    };

    Ok(ForkLogEntry {
        entry_id,
        conflict_lease_a: conflict.lease_a.clone(),
        conflict_lease_b: conflict.lease_b.clone(),
        resource: conflict.resource.clone(),
        overlap_start: conflict.overlap_start,
        overlap_end: conflict.overlap_end,
        resolution_winner: winner,
        resolution_rule: rule,
        resolution_error_code: None,
        halted,
        trace_id: trace_id.to_string(),
        action_id: action_id.to_string(),
        timestamp: timestamp.to_string(),
    })
}

/// Convenience: detect + resolve all conflicts for a resource, producing fork logs.
pub fn process_conflicts(
    leases: &[ActiveLease],
    resource: &str,
    now: u64,
    policy: &ConflictPolicy,
    trace_id: &str,
    action_id: &str,
    timestamp: &str,
) -> (
    Vec<ConflictResolution>,
    Vec<ForkLogEntry>,
    Vec<ConflictError>,
) {
    let active = active_leases(leases, resource, now);
    let mut ambiguous = BTreeSet::new();
    if active.len() > 2 {
        // A duplicate also makes any pair with a third lease ambiguous.
        // For two identical IDs resolve_pair already reports BothActive.
        let mut seen = BTreeSet::new();
        for lease in &active {
            if !seen.insert(lease.lease_id.as_str()) {
                ambiguous.insert(lease.lease_id.as_str());
            }
        }
    }
    let mut resolutions = Vec::new();
    let mut logs = Vec::new();
    let mut errors = Vec::new();

    for (conflict, a, b) in active_pairs(&active) {
        let decision = resolve_pair(&conflict, policy, || {
            (!ambiguous.contains(a.lease_id.as_str()) && !ambiguous.contains(b.lease_id.as_str()))
                .then_some((a, b))
        });
        match decision {
            Ok(res) => {
                match fork_log_entry(&conflict, Some(&res), trace_id, action_id, timestamp) {
                    Ok(entry) => logs.push(entry),
                    Err(e) => errors.push(e),
                }
                resolutions.push(res);
            }
            Err(e) => {
                match fork_log_entry(&conflict, None, trace_id, action_id, timestamp) {
                    Ok(mut entry) => {
                        entry.resolution_error_code = Some(e.code());
                        logs.push(entry);
                    }
                    Err(log_err) => errors.push(log_err),
                }
                errors.push(e);
            }
        }
    }

    (resolutions, logs, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(
        id: &str,
        resource: &str,
        purpose: &str,
        granted: u64,
        ttl: u64,
        tier: &str,
    ) -> ActiveLease {
        ActiveLease {
            lease_id: id.into(),
            holder: format!("holder-{id}"),
            resource: resource.into(),
            purpose: purpose.into(),
            granted_at: granted,
            expires_at: granted + ttl,
            tier: tier.into(),
        }
    }

    fn policy() -> ConflictPolicy {
        ConflictPolicy::default_policy()
    }

    #[test]
    fn detect_no_overlap() {
        let leases = vec![
            lease("l1", "res-a", "Operation", 100, 50, "Standard"),
            lease("l2", "res-a", "Operation", 160, 50, "Standard"),
        ];
        let conflicts = detect_conflicts(&leases, "res-a", 170);
        assert_eq!(conflicts.len(), 0); // l1 expired at 150
    }

    #[test]
    fn detect_overlap() {
        let leases = vec![
            lease("l1", "res-a", "Operation", 100, 60, "Standard"),
            lease("l2", "res-a", "Operation", 130, 60, "Standard"),
        ];
        let conflicts = detect_conflicts(&leases, "res-a", 140);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].overlap_start, 130);
        assert_eq!(conflicts[0].overlap_end, 160);
    }

    #[test]
    fn detect_different_resource_no_conflict() {
        let leases = vec![
            lease("l1", "res-a", "Operation", 100, 60, "Standard"),
            lease("l2", "res-b", "Operation", 100, 60, "Standard"),
        ];
        let conflicts = detect_conflicts(&leases, "res-a", 110);
        assert_eq!(conflicts.len(), 0);
    }

    #[test]
    fn resolve_earliest_grant_wins() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];
        let res = resolve_conflict(conflict, &policy(), &leases).unwrap();
        assert_eq!(res.winner, "l1"); // granted earlier
        assert_eq!(res.rule_applied, "earliest_grant");
    }

    #[test]
    fn resolve_purpose_priority_wins() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "MigrationHandoff", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];
        let res = resolve_conflict(conflict, &policy(), &leases).unwrap();
        assert_eq!(res.winner, "l2"); // MigrationHandoff > Operation
        assert_eq!(res.rule_applied, "purpose_priority");
    }

    #[test]
    fn resolve_state_write_beats_operation() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "StateWrite", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];
        let res = resolve_conflict(conflict, &policy(), &leases).unwrap();
        assert_eq!(res.winner, "l2");
    }

    #[test]
    fn dangerous_halts() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Dangerous"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];
        let err = resolve_conflict(conflict, &policy(), &leases).unwrap_err();
        assert_eq!(err.code(), "OLC_DANGEROUS_HALT");
    }

    #[test]
    fn dangerous_halt_disabled_in_policy() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Dangerous"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let mut p = policy();
        p.halt_on_dangerous = false;
        let conflict = &detect_conflicts(&leases, "r", 120)[0];
        let res = resolve_conflict(conflict, &p, &leases).unwrap();
        assert_eq!(res.winner, "l1"); // earliest grant
    }

    #[test]
    fn fork_log_produced() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];
        let res = resolve_conflict(conflict, &policy(), &leases).unwrap();
        let entry = fork_log_entry(conflict, Some(&res), "tr-1", "act-1", "2026-01-01").unwrap();
        assert_eq!(entry.conflict_lease_a, "l1");
        assert_eq!(entry.conflict_lease_b, "l2");
        assert_eq!(entry.resource, "r");
        assert!(!entry.halted);
        assert_eq!(entry.trace_id, "tr-1");
    }

    #[test]
    fn fork_log_for_halt() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Dangerous"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];
        let entry = fork_log_entry(conflict, None, "tr-1", "act-1", "2026-01-01").unwrap();
        assert!(entry.halted);
        assert_eq!(entry.resolution_winner, "none");
        assert_eq!(entry.resolution_rule, "dangerous_halt");
    }

    #[test]
    fn fork_log_missing_trace_id() {
        let conflict = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let err = fork_log_entry(&conflict, None, "", "act-1", "2026-01-01").unwrap_err();
        assert_eq!(err.code(), "OLC_FORK_LOG_INCOMPLETE");
    }

    #[test]
    fn fork_log_missing_action_id() {
        let conflict = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let err = fork_log_entry(&conflict, None, "tr", "", "2026-01-01").unwrap_err();
        assert_eq!(err.code(), "OLC_FORK_LOG_INCOMPLETE");
    }

    #[test]
    fn fork_log_missing_timestamp() {
        let conflict = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let err = fork_log_entry(&conflict, None, "tr", "act", "").unwrap_err();
        assert_eq!(err.code(), "OLC_FORK_LOG_INCOMPLETE");
    }

    #[test]
    fn fork_log_rejects_whitespace_trace_id() {
        let conflict = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };

        let err = fork_log_entry(&conflict, None, "   ", "act", "ts").unwrap_err();

        assert_eq!(
            err,
            ConflictError::ForkLogIncomplete {
                field: "trace_id".into()
            }
        );
    }

    #[test]
    fn fork_log_rejects_whitespace_action_id() {
        let conflict = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };

        let err = fork_log_entry(&conflict, None, "tr", "\t", "ts").unwrap_err();

        assert_eq!(
            err,
            ConflictError::ForkLogIncomplete {
                field: "action_id".into()
            }
        );
    }

    #[test]
    fn fork_log_rejects_whitespace_timestamp() {
        let conflict = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };

        let err = fork_log_entry(&conflict, None, "tr", "act", "\n").unwrap_err();

        assert_eq!(
            err,
            ConflictError::ForkLogIncomplete {
                field: "timestamp".into()
            }
        );
    }

    #[test]
    fn deterministic_resolution() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];
        let r1 = resolve_conflict(conflict, &policy(), &leases).unwrap();
        let r2 = resolve_conflict(conflict, &policy(), &leases).unwrap();
        assert_eq!(r1.winner, r2.winner);
        assert_eq!(r1.rule_applied, r2.rule_applied);
    }

    #[test]
    fn resolution_ignores_stale_and_unrelated_lease_ids() {
        let mut leases = [
            lease("A", "other", "MigrationHandoff", 10, 300, "Dangerous"),
            lease("B", "r", "Operation", 10, 90, "Standard"),
            lease("A", "r", "MigrationHandoff", 180, 90, "Standard"),
            lease("A", "r", "Operation", 100, 100, "Standard"),
            lease("B", "r", "StateWrite", 110, 50, "Standard"),
        ];
        let conflicts = detect_conflicts(&leases, "r", 120);
        assert_eq!(conflicts.len(), 1);
        let conflict = &conflicts[0];
        let no_winner = resolve_conflict(conflict, &policy(), &leases[..4]).unwrap_err();
        assert_eq!(no_winner.code(), "OLC_NO_WINNER");
        for _ in 0..2 {
            let result = resolve_conflict(conflict, &policy(), &leases).unwrap();
            assert_eq!(result.winner, "B");
            let (resolved, logs, errors) =
                process_conflicts(&leases, "r", 120, &policy(), "tr", "act", "ts");
            assert!(errors.is_empty());
            assert_eq!(resolved.len(), 1);
            assert_eq!(resolved[0].winner, "B");
            assert_eq!(resolved[0].loser, "A");
            assert_eq!(logs.len(), 1);
            assert_eq!(logs[0].resolution_winner, "B");
            assert_eq!(logs[0].resolution_error_code, None);
            assert_eq!((logs[0].overlap_start, logs[0].overlap_end), (110, 160));
            leases.reverse();
        }
        leases[4].tier = "Dangerous".into();
        assert_eq!(
            resolve_conflict(conflict, &policy(), &leases).unwrap_err(),
            ConflictError::DangerousHalt {
                resource: "r".into()
            }
        );
    }

    #[test]
    fn ambiguous_active_identity_cannot_win_against_a_third_lease() {
        let leases = [
            lease("a", "r", "Operation", 100, 60, "Standard"),
            lease("a", "r", "MigrationHandoff", 100, 60, "Standard"),
            lease("b", "r", "StateWrite", 110, 40, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[1];
        assert_eq!(
            resolve_conflict(conflict, &policy(), &leases)
                .unwrap_err()
                .code(),
            "OLC_NO_WINNER"
        );
        let (resolved, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", "act", "ts");
        assert!(resolved.is_empty());
        let expected = ["OLC_BOTH_ACTIVE", "OLC_NO_WINNER", "OLC_NO_WINNER"];
        assert_eq!(errors.len(), expected.len());
        assert_eq!(logs.len(), expected.len());
        for ((log, error), code) in logs.iter().zip(&errors).zip(expected) {
            assert_eq!(error.code(), code);
            assert_eq!(log.resolution_error_code, Some(code));
            assert!(log.halted);
            assert_eq!(log.resolution_winner, "none");
        }
    }

    #[test]
    fn batch_order_and_hash_ties_match_independent_scores() {
        // SHA-256("lease_conflict_v1:" || id) starts 7d63, 6d91, 2129 for A,B,C.
        let leases = [
            lease("C", "r", "Operation", 100, 60, "Standard"),
            lease("expired", "r", "Operation", 10, 110, "Dangerous"),
            lease("A", "r", "Operation", 100, 60, "Standard"),
            lease("D", "r", "Operation", 100, 60, "Dangerous"),
            lease("B", "r", "Operation", 100, 60, "Standard"),
        ];
        let (resolved, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", "act", "ts");
        let pairs = logs
            .iter()
            .map(|l| (l.conflict_lease_a.as_str(), l.conflict_lease_b.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            pairs,
            [
                ("C", "A"),
                ("C", "D"),
                ("C", "B"),
                ("A", "D"),
                ("A", "B"),
                ("D", "B")
            ]
        );
        assert_eq!(errors.len(), 3);
        for index in [1, 3, 5] {
            assert_eq!(
                logs[index].resolution_error_code,
                Some("OLC_DANGEROUS_HALT")
            );
        }
        let winners = resolved
            .iter()
            .map(|r| (r.winner.as_str(), r.loser.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(winners, [("A", "C"), ("B", "C"), ("A", "B")]);
        assert!(resolved.iter().all(|r| r.rule_applied == "hash_tiebreak"));
    }

    #[test]
    fn process_conflicts_standard() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", "act", "ts");
        assert_eq!(resolutions.len(), 1);
        assert_eq!(logs.len(), 1);
        assert_eq!(errors.len(), 0);
    }

    #[test]
    fn process_conflicts_dangerous() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Dangerous"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", "act", "ts");
        assert_eq!(resolutions.len(), 0);
        assert_eq!(logs.len(), 1); // halt log
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code(), "OLC_DANGEROUS_HALT");
    }

    #[test]
    fn process_conflicts_propagates_fork_log_context_errors() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "", "act", "ts");
        assert_eq!(resolutions.len(), 1);
        assert_eq!(logs.len(), 0);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code(), "OLC_FORK_LOG_INCOMPLETE");
    }

    #[test]
    fn process_conflicts_missing_action_keeps_resolution_but_suppresses_log() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];

        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", " ", "ts");

        assert_eq!(resolutions.len(), 1);
        assert!(logs.is_empty());
        assert_eq!(
            errors,
            vec![ConflictError::ForkLogIncomplete {
                field: "action_id".into()
            }]
        );
    }

    #[test]
    fn process_conflicts_missing_timestamp_keeps_resolution_but_suppresses_log() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];

        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", "act", "\n");

        assert_eq!(resolutions.len(), 1);
        assert!(logs.is_empty());
        assert_eq!(
            errors,
            vec![ConflictError::ForkLogIncomplete {
                field: "timestamp".into()
            }]
        );
    }

    #[test]
    fn resolve_conflict_dangerous_halt_preempts_missing_lease_lookup() {
        let conflict = LeaseConflict {
            lease_a: "missing-a".into(),
            lease_b: "missing-b".into(),
            resource: "danger-zone".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Dangerous,
        };
        let leases = vec![lease(
            "present",
            "danger-zone",
            "Operation",
            100,
            60,
            "Standard",
        )];

        let err = resolve_conflict(&conflict, &policy(), &leases).unwrap_err();

        assert_eq!(
            err,
            ConflictError::DangerousHalt {
                resource: "danger-zone".into()
            }
        );
    }

    #[test]
    fn three_way_overlap() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "StateWrite", 110, 60, "Standard"),
            lease("l3", "r", "MigrationHandoff", 120, 60, "Standard"),
        ];
        let conflicts = detect_conflicts(&leases, "r", 130);
        assert_eq!(conflicts.len(), 3); // l1-l2, l1-l3, l2-l3
    }

    #[test]
    fn tier_escalation() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Risky"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let conflicts = detect_conflicts(&leases, "r", 120);
        assert_eq!(conflicts[0].tier, ConflictTier::Risky);
    }

    #[test]
    fn entry_id_deterministic() {
        let conflict = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let e1 = fork_log_entry(&conflict, None, "tr", "act", "ts").unwrap();
        let e2 = fork_log_entry(&conflict, None, "tr", "act", "ts").unwrap();
        assert_eq!(e1.entry_id, e2.entry_id);
    }

    #[test]
    fn entry_id_varies_across_action_context() {
        let conflict = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let e1 = fork_log_entry(&conflict, None, "tr", "act-a", "ts").unwrap();
        let e2 = fork_log_entry(&conflict, None, "tr", "act-b", "ts").unwrap();
        assert_ne!(e1.entry_id, e2.entry_id);
    }

    #[test]
    fn entry_id_stable_when_lease_ids_swapped() {
        let conflict_ab = LeaseConflict {
            lease_a: "l1".into(),
            lease_b: "l2".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let conflict_ba = LeaseConflict {
            lease_a: "l2".into(),
            lease_b: "l1".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let e1 = fork_log_entry(&conflict_ab, None, "tr", "act", "ts").unwrap();
        let e2 = fork_log_entry(&conflict_ba, None, "tr", "act", "ts").unwrap();
        assert_eq!(e1.entry_id, e2.entry_id);
    }

    #[test]
    fn error_codes_all_present() {
        assert_eq!(
            ConflictError::DangerousHalt {
                resource: "r".into()
            }
            .code(),
            "OLC_DANGEROUS_HALT"
        );
        assert_eq!(
            ConflictError::BothActive {
                lease_a: "a".into(),
                lease_b: "b".into()
            }
            .code(),
            "OLC_BOTH_ACTIVE"
        );
        assert_eq!(
            ConflictError::NoWinner {
                lease_a: "a".into(),
                lease_b: "b".into()
            }
            .code(),
            "OLC_NO_WINNER"
        );
        assert_eq!(
            ConflictError::ForkLogIncomplete { field: "f".into() }.code(),
            "OLC_FORK_LOG_INCOMPLETE"
        );
    }

    #[test]
    fn error_display() {
        let e = ConflictError::DangerousHalt {
            resource: "r".into(),
        };
        assert!(e.to_string().contains("OLC_DANGEROUS_HALT"));
    }

    #[test]
    fn conflict_policy_default() {
        let p = ConflictPolicy::default_policy();
        assert!(p.prefer_earliest);
        assert!(p.halt_on_dangerous);
    }

    #[test]
    fn conflict_tier_from_str() {
        assert_eq!(ConflictTier::parse("Standard"), ConflictTier::Standard);
        assert_eq!(ConflictTier::parse("Risky"), ConflictTier::Risky);
        assert_eq!(ConflictTier::parse("Dangerous"), ConflictTier::Dangerous);
        assert_eq!(ConflictTier::parse("Unknown"), ConflictTier::Dangerous);
    }

    #[test]
    fn detect_conflicts_excludes_lease_expiring_at_now() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 20, "Standard"),
            lease("l2", "r", "Operation", 110, 40, "Standard"),
        ];

        let conflicts = detect_conflicts(&leases, "r", 120);

        assert!(conflicts.is_empty());
    }

    #[test]
    fn detect_conflicts_excludes_future_grants() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 130, 60, "Standard"),
        ];

        let conflicts = detect_conflicts(&leases, "r", 120);

        assert!(conflicts.is_empty());
    }

    #[test]
    fn detect_conflicts_excludes_zero_ttl_leases() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 0, "Standard"),
            lease("l2", "r", "Operation", 100, 60, "Standard"),
        ];

        let conflicts = detect_conflicts(&leases, "r", 100);

        assert!(conflicts.is_empty());
    }

    #[test]
    fn resolve_conflict_missing_referenced_lease_returns_no_winner() {
        let conflict = LeaseConflict {
            lease_a: "missing-a".into(),
            lease_b: "missing-b".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let leases = vec![lease("present", "r", "Operation", 100, 60, "Standard")];

        let err = resolve_conflict(&conflict, &policy(), &leases).unwrap_err();

        assert_eq!(err.code(), "OLC_NO_WINNER");
        assert!(err.to_string().contains("missing-a"));
        assert!(err.to_string().contains("missing-b"));
    }

    #[test]
    fn unknown_tier_is_treated_as_dangerous_and_halts() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "TypoTier"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];

        let err = resolve_conflict(conflict, &policy(), &leases).unwrap_err();

        assert_eq!(conflict.tier, ConflictTier::Dangerous);
        assert_eq!(err.code(), "OLC_DANGEROUS_HALT");
    }

    #[test]
    fn malformed_purpose_does_not_gain_priority() {
        let leases = vec![
            lease("l1", "r", "MigrationHandoffTypo", 100, 60, "Standard"),
            lease("l2", "r", "StateWrite", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];

        let res = resolve_conflict(conflict, &policy(), &leases).unwrap();

        assert_eq!(
            LeasePurposePriority::parse("MigrationHandoffTypo"),
            LeasePurposePriority::Operation
        );
        assert_eq!(res.winner, "l2");
        assert_eq!(res.rule_applied, "purpose_priority");
    }

    #[test]
    fn process_conflicts_dangerous_with_missing_trace_reports_both_errors() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Dangerous"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];

        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "", "act", "ts");

        assert!(resolutions.is_empty());
        assert!(logs.is_empty());
        assert_eq!(errors.len(), 2);
        assert!(
            errors
                .iter()
                .any(|err| err.code() == "OLC_FORK_LOG_INCOMPLETE")
        );
        assert!(errors.iter().any(|err| err.code() == "OLC_DANGEROUS_HALT"));
    }

    #[test]
    fn resolve_conflict_missing_second_lease_returns_no_winner() {
        let conflict = LeaseConflict {
            lease_a: "present".into(),
            lease_b: "missing-b".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let leases = vec![lease("present", "r", "Operation", 100, 60, "Standard")];

        let err = resolve_conflict(&conflict, &policy(), &leases).unwrap_err();

        assert_eq!(
            err,
            ConflictError::NoWinner {
                lease_a: "present".into(),
                lease_b: "missing-b".into(),
            }
        );
    }

    #[test]
    fn dangerous_halt_disabled_allows_missing_lease_lookup_to_fail() {
        let conflict = LeaseConflict {
            lease_a: "missing-a".into(),
            lease_b: "missing-b".into(),
            resource: "danger-zone".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Dangerous,
        };
        let mut p = policy();
        p.halt_on_dangerous = false;

        let err = resolve_conflict(&conflict, &p, &[]).unwrap_err();

        assert_eq!(err.code(), "OLC_NO_WINNER");
    }

    #[test]
    fn lowercase_tier_is_treated_as_dangerous() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "risky"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];

        let conflict = &detect_conflicts(&leases, "r", 120)[0];

        assert_eq!(conflict.tier, ConflictTier::Dangerous);
        assert_eq!(
            resolve_conflict(conflict, &policy(), &leases)
                .unwrap_err()
                .code(),
            "OLC_DANGEROUS_HALT"
        );
    }

    #[test]
    fn lowercase_migration_handoff_does_not_gain_priority() {
        let leases = vec![
            lease("l1", "r", "migrationhandoff", 100, 60, "Standard"),
            lease("l2", "r", "StateWrite", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];

        let res = resolve_conflict(conflict, &policy(), &leases).unwrap();

        assert_eq!(
            LeasePurposePriority::parse("migrationhandoff"),
            LeasePurposePriority::Operation
        );
        assert_eq!(res.winner, "l2");
        assert_eq!(res.rule_applied, "purpose_priority");
    }

    #[test]
    fn prefer_earliest_disabled_uses_hash_tiebreak_for_same_priority() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Standard"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];
        let mut p = policy();
        p.prefer_earliest = false;
        let conflict = &detect_conflicts(&leases, "r", 120)[0];

        let res = resolve_conflict(conflict, &p, &leases).unwrap();

        assert_eq!(res.rule_applied, "hash_tiebreak");
        assert!([res.winner.as_str(), res.loser.as_str()].contains(&"l1"));
        assert!([res.winner.as_str(), res.loser.as_str()].contains(&"l2"));
    }

    #[test]
    fn process_conflicts_dangerous_with_missing_action_reports_log_and_halt_errors() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Dangerous"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];

        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", " ", "ts");

        assert!(resolutions.is_empty());
        assert!(logs.is_empty());
        assert_eq!(errors.len(), 2);
        assert!(errors.iter().any(|err| {
            matches!(
                err,
                ConflictError::ForkLogIncomplete { field } if field == "action_id"
            )
        }));
        assert!(errors.iter().any(|err| err.code() == "OLC_DANGEROUS_HALT"));
    }

    #[test]
    fn process_conflicts_dangerous_with_missing_timestamp_reports_log_and_halt_errors() {
        let leases = vec![
            lease("l1", "r", "Operation", 100, 60, "Dangerous"),
            lease("l2", "r", "Operation", 110, 60, "Standard"),
        ];

        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", "act", "\n");

        assert!(resolutions.is_empty());
        assert!(logs.is_empty());
        assert_eq!(errors.len(), 2);
        assert!(errors.iter().any(|err| {
            matches!(
                err,
                ConflictError::ForkLogIncomplete { field } if field == "timestamp"
            )
        }));
        assert!(errors.iter().any(|err| err.code() == "OLC_DANGEROUS_HALT"));
    }

    #[test]
    fn non_monotonic_manual_lease_interval_does_not_create_conflict() {
        let mut bad = lease("l1", "r", "Operation", 200, 60, "Standard");
        bad.expires_at = 150;
        let leases = vec![bad, lease("l2", "r", "Operation", 100, 200, "Standard")];

        let conflicts = detect_conflicts(&leases, "r", 160);

        assert!(conflicts.is_empty());
    }

    #[test]
    fn negative_duplicate_active_lease_ids_are_not_resolved_as_winner_and_loser() {
        let leases = vec![
            lease("dup", "r", "Operation", 100, 60, "Standard"),
            lease("dup", "r", "StateWrite", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];

        let err = resolve_conflict(conflict, &policy(), &leases).unwrap_err();

        assert_eq!(
            err,
            ConflictError::BothActive {
                lease_a: "dup".into(),
                lease_b: "dup".into()
            }
        );
    }

    #[test]
    fn negative_duplicate_active_lease_ids_surface_process_error_and_halt_log() {
        let leases = vec![
            lease("dup-process", "r", "Operation", 100, 60, "Standard"),
            lease("dup-process", "r", "Operation", 110, 60, "Standard"),
        ];

        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), "tr", "act", "ts");

        assert!(resolutions.is_empty());
        assert_eq!(logs.len(), 1);
        assert!(logs[0].halted);
        assert_eq!(logs[0].resolution_rule, "dangerous_halt");
        assert_eq!(
            errors,
            vec![ConflictError::BothActive {
                lease_a: "dup-process".into(),
                lease_b: "dup-process".into(),
            }]
        );
    }

    #[test]
    fn negative_duplicate_lease_id_dangerous_tier_still_fails_as_ambiguous_duplicate() {
        let leases = vec![
            lease("dup-danger", "r", "Operation", 100, 60, "Dangerous"),
            lease("dup-danger", "r", "Operation", 110, 60, "Standard"),
        ];
        let conflict = &detect_conflicts(&leases, "r", 120)[0];

        let err = resolve_conflict(conflict, &policy(), &leases).unwrap_err();

        assert_eq!(
            err,
            ConflictError::BothActive {
                lease_a: "dup-danger".into(),
                lease_b: "dup-danger".into()
            }
        );
    }

    #[test]
    fn negative_duplicate_lease_id_with_log_context_error_reports_both_failures() {
        let leases = vec![
            lease("dup-log", "r", "Operation", 100, 60, "Standard"),
            lease("dup-log", "r", "Operation", 110, 60, "Standard"),
        ];

        let (resolutions, logs, errors) =
            process_conflicts(&leases, "r", 120, &policy(), " ", "act", "ts");

        assert!(resolutions.is_empty());
        assert!(logs.is_empty());
        assert_eq!(errors.len(), 2);
        assert!(errors.iter().any(|err| {
            matches!(
                err,
                ConflictError::ForkLogIncomplete { field } if field == "trace_id"
            )
        }));
        assert!(errors.iter().any(|err| {
            matches!(
                err,
                ConflictError::BothActive { lease_a, lease_b }
                    if lease_a == "dup-log" && lease_b == "dup-log"
            )
        }));
    }

    #[test]
    fn negative_duplicate_lease_id_entry_id_is_stable_but_resolution_fails() {
        let conflict = LeaseConflict {
            lease_a: "dup-stable".into(),
            lease_b: "dup-stable".into(),
            resource: "r".into(),
            overlap_start: 100,
            overlap_end: 160,
            tier: ConflictTier::Standard,
        };
        let leases = vec![
            lease("dup-stable", "r", "Operation", 100, 60, "Standard"),
            lease("dup-stable", "r", "Operation", 110, 60, "Standard"),
        ];

        let entry = fork_log_entry(&conflict, None, "tr", "act", "ts").unwrap();
        let err = resolve_conflict(&conflict, &policy(), &leases).unwrap_err();

        assert!(entry.halted);
        assert!(entry.entry_id.starts_with("fork-"));
        assert_eq!(err.code(), "OLC_BOTH_ACTIVE");
    }

    #[test]
    fn negative_duplicate_lease_id_error_display_contains_both_ids() {
        let err = ConflictError::BothActive {
            lease_a: "dup-a".into(),
            lease_b: "dup-a".into(),
        };
        let rendered = err.to_string();

        assert!(rendered.contains("OLC_BOTH_ACTIVE"));
        assert!(rendered.contains("dup-a vs dup-a"));
        assert_eq!(err.code(), "OLC_BOTH_ACTIVE");
    }

    #[test]
    fn negative_duplicate_lease_id_hash_tiebreak_policy_still_fails_closed() {
        let leases = vec![
            lease("dup-hash", "r", "Operation", 100, 60, "Standard"),
            lease("dup-hash", "r", "Operation", 110, 60, "Standard"),
        ];
        let mut p = policy();
        p.prefer_earliest = false;
        let conflict = &detect_conflicts(&leases, "r", 120)[0];

        let err = resolve_conflict(conflict, &p, &leases).unwrap_err();

        assert_eq!(
            err,
            ConflictError::BothActive {
                lease_a: "dup-hash".into(),
                lease_b: "dup-hash".into(),
            }
        );
    }

    // The vectors below come from Python hashlib.sha256 and struct.pack("<Q", n)
    // over UTF-8 byte lengths and little-endian timestamps. Each vector must hold
    // for both input orders, while the log retains the order it received.
    fn assert_fork_id(mut conflict: LeaseConflict, trace: &str, action: &str, expected: &str) {
        for timestamp in ["first", "second"] {
            let entry = fork_log_entry(&conflict, None, trace, action, timestamp).unwrap();
            assert_eq!(entry.entry_id, expected);
            assert_eq!(entry.conflict_lease_a, conflict.lease_a);
            assert_eq!(entry.conflict_lease_b, conflict.lease_b);
            assert_eq!(entry.trace_id, trace);
            assert_eq!(entry.action_id, action);
            assert_eq!(entry.timestamp, timestamp);
            std::mem::swap(&mut conflict.lease_a, &mut conflict.lease_b);
        }
    }

    fn fork_case(a: &str, b: &str, resource: &str, start: u64, end: u64) -> LeaseConflict {
        LeaseConflict {
            lease_a: a.into(),
            lease_b: b.into(),
            resource: resource.into(),
            overlap_start: start,
            overlap_end: end,
            tier: ConflictTier::Standard,
        }
    }

    #[test]
    fn conflict_hash_normal_inputs() {
        let conflict = fork_case(
            "lease-a",
            "lease-b",
            "test-resource",
            1640995200,
            1640998800,
        );
        assert_fork_id(conflict, "trace-123", "action-456", "fork-c4466ea4729ba3f6");
    }

    #[test]
    fn conflict_hash_large_input_saturation() {
        // An allocated string cannot exceed u64::MAX on supported targets.
        // Cross a real byte-length boundary in all fields, including UTF-8.
        for (n, expected) in [
            (32_767, "fork-89b6762fe8a73ef8"),
            (32_768, "fork-2047efc231ee47dd"),
            (32_769, "fork-182021e2ef3a8b16"),
        ] {
            let conflict = fork_case(
                &"a".repeat(65_536),
                &"ß".repeat(n),
                &"語".repeat(23_000),
                1640995200,
                1640998800,
            );
            assert_fork_id(
                conflict,
                &"t".repeat(65_537),
                &"💡".repeat(20_000),
                expected,
            );
        }
    }

    #[test]
    fn conflict_hash_saturation_vs_normal() {
        let normal = fork_case("normal-lease-a", "normal-lease-b", "resource-1", 1000, 2000);
        assert_fork_id(
            normal,
            "trace-normal",
            "action-normal",
            "fork-4c44d7f3e2319e5f",
        );
        let large = fork_case(
            &"lease-a-".repeat(100_000),
            &"lease-b-".repeat(100_000),
            &"x".repeat(1_000_000),
            1000,
            2000,
        );
        assert_fork_id(
            large,
            &"trace-".repeat(50_000),
            &"action-".repeat(50_000),
            "fork-db6a25c94cd030cc",
        );
    }

    #[test]
    fn conflict_hash_length_prefixing_collision_resistance() {
        // Every row would have the same unframed bytes on each side of the window.
        for (a, b, resource, first, shifted) in [
            (
                "ab",
                "cd",
                "shared-resource",
                "fork-16c881a19614af86",
                "fork-4cb3d59fdc21c467",
            ),
            (
                "a",
                "bcd",
                "shared-resource",
                "fork-168cdaa00fe61265",
                "fork-3901c7546670c36d",
            ),
            (
                "ab",
                "c",
                "dshared-resource",
                "fork-af5cf4da7eb6065c",
                "fork-b78c072edc80b0df",
            ),
        ] {
            let conflict = fork_case(a, b, resource, 5000, 6000);
            assert_fork_id(conflict.clone(), "ef", "gh", first);
            assert_fork_id(conflict, "e", "fgh", shifted);
        }
    }

    #[test]
    fn conflict_hash_all_five_saturation_sites() {
        for (a, b, resource, trace, action, expected) in [
            (
                "short",
                "short",
                "short",
                "short",
                "short",
                "fork-96bdefec23af8134",
            ),
            (
                "medium_length_lease",
                "another_medium",
                "medium_resource",
                "medium_trace",
                "medium_action",
                "fork-f5d16a9a59ed5131",
            ),
            (
                &"long".repeat(1000),
                &"very".repeat(1000),
                &"extremely".repeat(1000),
                &"incredibly".repeat(1000),
                &"massively".repeat(1000),
                "fork-f011e09e013f6fd6",
            ),
            ("a", "bb", "ccc", "dddd", "eeeee", "fork-f8ddfa181ad27cf3"),
            ("", "", "", "t", "a", "fork-8f16ab0937ac5f62"),
        ] {
            assert_fork_id(
                fork_case(a, b, resource, 1234, 5678),
                trace,
                action,
                expected,
            );
        }

        let empty = fork_case("", "", "", 1234, 5678);
        for (trace, action, timestamp, missing) in [
            ("", "", "", "trace_id"),
            ("t", "", "", "action_id"),
            ("t", "a", "", "timestamp"),
        ] {
            assert_eq!(
                fork_log_entry(&empty, None, trace, action, timestamp).unwrap_err(),
                ConflictError::ForkLogIncomplete {
                    field: missing.into()
                }
            );
        }
    }
}

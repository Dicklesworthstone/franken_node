//! Per-scan memoization of authenticated source-graph analysis.
//!
//! Callers still read and bound each current retained object. A cache hit only
//! avoids graph reconstruction after authenticating those bytes and checking
//! the individual admission's source binding; it never supplies source bytes.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};

use crate::supply_chain::module_resolution_graph::file_resolution::source_graph::capsule;

struct VerifiedSourceCapsule {
    graph_input_hash: String,
    entrypoint: String,
    capsule_bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SourceCapsuleVerificationPath {
    Replayed,
    Cached,
}

pub(super) struct SourceCapsuleVerificationCache {
    verified: BTreeMap<String, VerifiedSourceCapsule>,
    max_entries: usize,
}

impl SourceCapsuleVerificationCache {
    pub(super) fn new(max_entries: usize) -> Self {
        Self {
            verified: BTreeMap::new(),
            max_entries,
        }
    }

    pub(super) fn verify(
        &mut self,
        bytes: &[u8],
        expected_digest: &str,
        expected_graph_hash: &str,
        expected_bytes: usize,
        entrypoint: &str,
    ) -> Result<SourceCapsuleVerificationPath> {
        if bytes.len() != expected_bytes || bytes.len() > capsule::MAX_CAPSULE_BYTES {
            bail!("retained native-session source capsule length disagrees with admission");
        }
        if let Some(verified) = self.verified.get(expected_digest) {
            // File identity/mtime is insufficient: the same retained path may
            // have changed since another admission was inspected in this scan.
            if capsule::digest(bytes) != expected_digest {
                bail!("retained native-session source capsule digest disagrees with admission");
            }
            if verified.graph_input_hash != expected_graph_hash
                || verified.entrypoint != entrypoint
                || verified.capsule_bytes != expected_bytes
            {
                bail!(
                    "retained native-session sources disagree with the admitted graph or entrypoint"
                );
            }
            return Ok(SourceCapsuleVerificationPath::Cached);
        }

        let graph = capsule::replay(bytes, expected_digest)
            .context("authenticate retained native-session source capsule")?;
        if graph.report().input_hash != expected_graph_hash
            || graph.admitted_entrypoint() != entrypoint
        {
            bail!("retained native-session sources disagree with the admitted graph or entrypoint");
        }
        // Retain only facts derived from successful full verification. A full
        // cache falls back to ordinary replay without granting new authority
        // or imposing a new evidence-population limit.
        if self.verified.len() < self.max_entries {
            self.verified.insert(
                expected_digest.to_owned(),
                VerifiedSourceCapsule {
                    graph_input_hash: graph.report().input_hash.clone(),
                    entrypoint: graph.admitted_entrypoint().to_owned(),
                    capsule_bytes: bytes.len(),
                },
            );
        }
        Ok(SourceCapsuleVerificationPath::Replayed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supply_chain::module_resolution_graph::file_resolution::source_graph::{
        GraphOptions, capture,
    };

    fn captured_source(value: u8) -> (Vec<u8>, String, String) {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), r#"{"type":"module"}"#).unwrap();
        std::fs::write(project.path().join("index.js"), "import './dep.js';\n").unwrap();
        std::fs::write(
            project.path().join("dep.js"),
            format!("export const value = {value};\n"),
        )
        .unwrap();
        let graph = capture(project.path(), "index.js", GraphOptions::default()).unwrap();
        let encoded = capsule::encode(&graph).unwrap();
        (
            encoded.bytes().to_vec(),
            encoded.digest().to_owned(),
            graph.report().input_hash.clone(),
        )
    }

    #[test]
    fn shared_capsule_reuses_only_successful_graph_verification() {
        let (bytes, digest, graph_hash) = captured_source(42);
        let mut cache = SourceCapsuleVerificationCache::new(2);
        let truncated = &bytes[..12];
        assert!(
            cache
                .verify(
                    truncated,
                    &capsule::digest(truncated),
                    &graph_hash,
                    truncated.len(),
                    "index.js",
                )
                .is_err()
        );
        assert!(cache.verified.is_empty());
        assert!(
            cache
                .verify(&bytes, &digest, &graph_hash, bytes.len(), "other.js")
                .is_err()
        );
        assert!(cache.verified.is_empty());
        assert_eq!(
            cache
                .verify(&bytes, &digest, &graph_hash, bytes.len(), "index.js")
                .unwrap(),
            SourceCapsuleVerificationPath::Replayed
        );
        assert_eq!(
            cache
                .verify(&bytes, &digest, &graph_hash, bytes.len(), "index.js")
                .unwrap(),
            SourceCapsuleVerificationPath::Cached
        );
        assert_eq!(cache.verified.len(), 1);
    }

    #[test]
    fn shared_digest_does_not_override_individual_admission_bindings() {
        let (bytes, digest, graph_hash) = captured_source(43);
        let mut cache = SourceCapsuleVerificationCache::new(2);
        cache
            .verify(&bytes, &digest, &graph_hash, bytes.len(), "index.js")
            .unwrap();
        assert!(
            cache
                .verify(&bytes, &digest, &graph_hash, bytes.len(), "dep.js")
                .is_err()
        );
        assert!(
            cache
                .verify(
                    &bytes,
                    &digest,
                    &format!("sha256:{}", "ab".repeat(32)),
                    bytes.len(),
                    "index.js",
                )
                .is_err()
        );
        assert!(
            cache
                .verify(&bytes, &digest, &graph_hash, bytes.len() + 1, "index.js")
                .is_err()
        );
        assert_eq!(cache.verified.len(), 1);
    }

    #[test]
    fn cached_verification_reauthenticates_current_bytes() {
        let (bytes, digest, graph_hash) = captured_source(44);
        let mut cache = SourceCapsuleVerificationCache::new(2);
        cache
            .verify(&bytes, &digest, &graph_hash, bytes.len(), "index.js")
            .unwrap();
        let mut changed = bytes.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(
            cache
                .verify(&changed, &digest, &graph_hash, bytes.len(), "index.js")
                .is_err()
        );
        assert!(
            cache
                .verify(&bytes[..12], &digest, &graph_hash, bytes.len(), "index.js")
                .is_err()
        );
        assert_eq!(
            cache
                .verify(&bytes, &digest, &graph_hash, bytes.len(), "index.js")
                .unwrap(),
            SourceCapsuleVerificationPath::Cached
        );
    }

    #[test]
    fn full_or_disabled_cache_keeps_verifying_without_growing() {
        let (first, first_digest, first_hash) = captured_source(45);
        let (second, second_digest, second_hash) = captured_source(46);
        for max_entries in [0, 1] {
            let mut cache = SourceCapsuleVerificationCache::new(max_entries);
            cache
                .verify(&first, &first_digest, &first_hash, first.len(), "index.js")
                .unwrap();
            for _ in 0..2 {
                assert_eq!(
                    cache
                        .verify(
                            &second,
                            &second_digest,
                            &second_hash,
                            second.len(),
                            "index.js"
                        )
                        .unwrap(),
                    SourceCapsuleVerificationPath::Replayed
                );
                assert_eq!(cache.verified.len(), max_entries);
            }
        }
    }
}

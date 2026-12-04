//! Resolve native/install review findings only for proven absent optional pins.
//!
//! npm records optional packages that a platform-specific installation may omit.
//! The lock's optional bit is a candidate, never proof of physical absence or of
//! an optional incoming edge. The existing complete installed-tree inspection
//! still checks every required project, workspace and installed-package route.
//! No package manager or lifecycle code runs, and no present package is exempt.

use super::{
    Capture, DependencyAdmission, DependencyFinding, LockedPackage, OmittedOptionalDependency,
    flag, graph, identity, relative, time_remaining,
};
use anyhow::{Context, Result, ensure};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;

#[derive(Debug, PartialEq, Eq)]
struct Absence {
    missing_path: String,
    parent_identity: (u64, u64, u64, u32, i64, i64, i64, i64),
}

/// Probe the installation itself, not its manifest. A directory without a
/// package.json, a dangling link, a file and a special node are all PRESENT.
/// Parent components must be ordinary directories opened without following
/// links. Only ENOENT supplies absence; permission and I/O errors do not.
fn probe(capture: &Capture, path: &str) -> Result<Option<Absence>> {
    relative(path)?;
    let mut directory = capture.root.try_clone()?;
    let mut prefix = String::new();
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        time_remaining(capture.deadline)?;
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        let before = identity(&directory.metadata()?);
        let kind = match statat(&directory, part, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => FileType::from_raw_mode(stat.st_mode),
            Err(rustix::io::Errno::NOENT) => {
                ensure!(
                    identity(&directory.metadata()?) == before,
                    "optional installation parent changed during absence capture"
                );
                return Ok(Some(Absence {
                    missing_path: prefix,
                    parent_identity: before,
                }));
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot assess optional installation {path}"));
            }
        };
        if parts.peek().is_none() || kind != FileType::Directory {
            return Ok(None);
        }
        let child = File::from(openat(
            &directory,
            part,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            identity(&directory.metadata()?) == before,
            "optional installation parent changed during absence capture"
        );
        directory = child;
    }
    anyhow::bail!("empty optional installation path")
}

/// Private pending evidence cannot authorize execution. It becomes reportable
/// only after the complete installed inspector succeeds and every absence is
/// rechecked. Original metadata findings remain intact until that point.
pub(super) struct Pending {
    absent: BTreeMap<String, Absence>,
    findings: Vec<DependencyFinding>,
}

impl Pending {
    pub(super) fn capture(
        capture: &Capture,
        packages: &BTreeMap<String, LockedPackage>,
        lock: Option<&Value>,
        source: &str,
        report: &DependencyAdmission,
    ) -> Result<Option<Self>> {
        if !matches!(source, "package-lock.json" | "npm-shrinkwrap.json")
            || report.findings.is_empty()
        {
            return Ok(None);
        }
        let Some(lock) = lock.filter(|lock| {
            matches!(
                lock.get("lockfileVersion").and_then(Value::as_u64),
                Some(2 | 3)
            )
        }) else {
            return Ok(None);
        };
        let records = lock
            .get("packages")
            .and_then(Value::as_object)
            .context("optional omission assessment requires modern npm package records")?;
        let mut paths = std::collections::BTreeSet::new();
        for finding in &report.findings {
            time_remaining(capture.deadline)?;
            if !matches!(finding.code.as_str(), "native_addon" | "install_script") {
                return Ok(None);
            }
            let Some(path) = finding.package_path.as_deref() else {
                return Ok(None);
            };
            let Some(package) = packages.get(path) else {
                return Ok(None);
            };
            let Some(record) = records.get(path).and_then(Value::as_object) else {
                return Ok(None);
            };
            if package.linked
                || package.unresolved
                || !flag(record, "optional")?
                || graph::version_review(package.version.as_deref(), package.version.as_deref())
                    .is_some()
            {
                return Ok(None);
            }
            paths.insert(path);
        }
        let mut absent = BTreeMap::new();
        for path in paths {
            let Some(witness) = probe(capture, path)? else {
                return Ok(None);
            };
            absent.insert(path.to_owned(), witness);
        }
        Ok(Some(Self {
            absent,
            findings: report.findings.clone(),
        }))
    }

    pub(super) fn complete(
        self,
        capture: &Capture,
        report: &mut DependencyAdmission,
    ) -> Result<()> {
        ensure!(
            report.installation_checked
                && report.omitted_optional_dependencies.is_empty()
                && report.findings.starts_with(&self.findings),
            "optional omission evidence requires unchanged metadata and completed installed inspection"
        );
        for (path, before) in &self.absent {
            ensure!(
                probe(capture, path)?.as_ref() == Some(before),
                "optional installation changed during installed inspection: {path}"
            );
        }
        // Keep newly discovered installed findings as review barriers. Move,
        // rather than discard, the exact original metadata findings into their
        // independently witnessed omission entries.
        let installed_findings = report.findings.split_off(self.findings.len());
        let metadata_findings = std::mem::replace(&mut report.findings, installed_findings);
        let mut omitted = BTreeMap::new();
        for finding in metadata_findings {
            let path = finding
                .package_path
                .as_deref()
                .context("pending optional finding lost its locked path")?;
            let witness = self
                .absent
                .get(path)
                .context("pending optional finding has no absence witness")?;
            omitted
                .entry(path.to_owned())
                .or_insert_with(|| OmittedOptionalDependency {
                    package_path: path.to_owned(),
                    absent_path: witness.missing_path.clone(),
                    findings: Vec::new(),
                })
                .findings
                .push(finding);
        }
        report.omitted_optional_dependencies = omitted.into_values().collect();
        report.scope.push_str(
            "; optional npm v2/v3 native/install-script lock findings retained as omission evidence after complete installed inspection and repeated no-follow absence checks; no present package or required route is exempt",
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{inspect, inspect_for_execution};
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::time::{Duration, Instant};

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(15)
    }

    fn put(root: &Path, path: &str, value: &Value) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    }

    fn fixture(manifest: Value, mut records: Value) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        records
            .as_object_mut()
            .unwrap()
            .insert(String::new(), manifest.clone());
        put(root.path(), "package.json", &manifest);
        put(
            root.path(),
            "package-lock.json",
            &json!({"lockfileVersion":3,"packages":records}),
        );
        root
    }

    fn optional_native() -> tempfile::TempDir {
        fixture(
            json!({"optionalDependencies":{"bcrypt":"1"}}),
            json!({"node_modules/bcrypt":{
                "version":"1.0.0","optional":true,"hasInstallScript":true
            }}),
        )
    }

    fn encoded_findings(findings: &[DependencyFinding]) -> Vec<String> {
        let mut result: Vec<_> = findings
            .iter()
            .map(|finding| serde_json::to_string(finding).unwrap())
            .collect();
        result.sort();
        result
    }

    #[test]
    fn modern_npm_omission_retains_exact_metadata_findings_and_alias_location() {
        for (version, source) in [
            (2, "package-lock.json"),
            (3, "package-lock.json"),
            (3, "npm-shrinkwrap.json"),
        ] {
            let root = fixture(
                json!({"optionalDependencies":{"friendly":"npm:sharp@^1"}}),
                json!({"node_modules/friendly":{
                    "name":"sharp","version":"1.0.0","optional":true,"hasInstallScript":true
                }}),
            );
            let mut lock: Value =
                serde_json::from_slice(&fs::read(root.path().join("package-lock.json")).unwrap())
                    .unwrap();
            lock["lockfileVersion"] = json!(version);
            put(root.path(), source, &lock);

            let metadata = inspect(root.path(), deadline()).unwrap();
            assert!(metadata.requires_review());
            assert!(!metadata.installation_checked);
            assert!(metadata.omitted_optional_dependencies.is_empty());
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            assert!(
                report.installation_checked && !report.requires_review(),
                "{report:#?}"
            );
            assert_eq!(report.packages_scanned, 1);
            assert_eq!(report.installed_packages_scanned, 0);
            assert_eq!(report.inputs, metadata.inputs);
            assert!(report.inputs.iter().any(|input| input.path == source));
            assert_eq!(report.omitted_optional_dependencies.len(), 1);
            let omitted = &report.omitted_optional_dependencies[0];
            assert_eq!(omitted.package_path, "node_modules/friendly");
            assert_eq!(omitted.absent_path, "node_modules");
            assert_eq!(
                encoded_findings(&omitted.findings),
                encoded_findings(&metadata.findings),
            );
            assert!(omitted.findings.iter().all(|finding| {
                finding.package == "sharp"
                    && finding.package_path.as_deref() == Some("node_modules/friendly")
            }));
            assert!(report.scope.contains("repeated no-follow absence"));
            let encoded = serde_json::to_value(&report).unwrap();
            let decoded: DependencyAdmission = serde_json::from_value(encoded.clone()).unwrap();
            assert_eq!(decoded, report);
            let mut old_wire = encoded;
            old_wire
                .as_object_mut()
                .unwrap()
                .remove("omitted_optional_dependencies");
            let old_report: DependencyAdmission = serde_json::from_value(old_wire).unwrap();
            assert!(old_report.omitted_optional_dependencies.is_empty());
        }
    }

    #[test]
    fn any_present_installation_or_symlinked_parent_keeps_original_review_barriers() {
        for kind in [
            "directory",
            "file",
            "dangling-link",
            "clean-manifest",
            "parent-link",
        ] {
            let root = optional_native();
            if kind == "parent-link" {
                symlink("missing-store", root.path().join("node_modules")).unwrap();
            } else {
                fs::create_dir_all(root.path().join("node_modules")).unwrap();
                let package = root.path().join("node_modules/bcrypt");
                match kind {
                    "directory" => fs::create_dir(&package).unwrap(),
                    "file" => fs::write(&package, b"not a package").unwrap(),
                    "dangling-link" => symlink("missing-target", &package).unwrap(),
                    "clean-manifest" => put(
                        root.path(),
                        "node_modules/bcrypt/package.json",
                        &json!({"name":"bcrypt","version":"1.0.0"}),
                    ),
                    _ => unreachable!(),
                }
            }
            let metadata = inspect(root.path(), deadline()).unwrap();
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            assert!(report.requires_review(), "{kind}: {report:#?}");
            assert!(!report.installation_checked, "{kind}: {report:#?}");
            assert!(report.omitted_optional_dependencies.is_empty());
            assert_eq!(report.findings, metadata.findings);
        }
    }

    #[test]
    fn lock_optional_flag_never_excuses_required_root_dev_or_peer_edges() {
        for section in ["dependencies", "devDependencies", "peerDependencies"] {
            let mut manifest = json!({"optionalDependencies":{"bcrypt":"1"}});
            if section == "dependencies" || section == "peerDependencies" {
                manifest = json!({});
            }
            manifest[section] = json!({"bcrypt":"1"});
            let root = fixture(
                manifest,
                json!({"node_modules/bcrypt":{
                    "version":"1.0.0","optional":true,"hasInstallScript":true
                }}),
            );
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            assert!(
                report.installation_checked && report.requires_review(),
                "{section}: {report:#?}"
            );
            assert!(report.findings.iter().any(|finding| {
                finding.code == "missing_installed_dependency"
                    && finding.source.ends_with(&format!("#{section}"))
            }));
            assert_eq!(report.omitted_optional_dependencies.len(), 1);
        }
    }

    #[test]
    fn installed_required_consumers_keep_missing_native_dependencies_blocked() {
        let root = fixture(
            json!({"dependencies":{"consumer":"1"},"optionalDependencies":{"bcrypt":"1"}}),
            json!({
                "node_modules/consumer":{
                    "version":"1.0.0","dependencies":{"bcrypt":"1"}
                },
                "node_modules/bcrypt":{
                    "version":"1.0.0","optional":true,"hasInstallScript":true
                }
            }),
        );
        put(
            root.path(),
            "node_modules/consumer/package.json",
            &json!({"name":"consumer","version":"1.0.0","dependencies":{"bcrypt":"1"}}),
        );
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(
            report.installation_checked && report.requires_review(),
            "{report:#?}"
        );
        assert_eq!(report.installed_packages_scanned, 1);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "missing_installed_dependency"
                && finding.source == "node_modules/consumer/package.json#dependencies"
        }));
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "native_addon")
        );
        assert_eq!(report.omitted_optional_dependencies.len(), 1);
    }

    #[test]
    fn absent_optional_subtrees_require_independent_optional_and_absence_evidence() {
        for child_optional in [true, false] {
            let root = fixture(
                json!({"optionalDependencies":{"sharp":"1"}}),
                json!({
                    "node_modules/sharp":{
                        "version":"1.0.0","optional":true,"hasInstallScript":true,
                        "dependencies":{"node-addon-api":"1"}
                    },
                    "node_modules/node-addon-api":{
                        "version":"1.0.0","optional":child_optional
                    }
                }),
            );
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            if child_optional {
                assert!(
                    report.installation_checked && !report.requires_review(),
                    "{report:#?}"
                );
                let paths: Vec<_> = report
                    .omitted_optional_dependencies
                    .iter()
                    .map(|item| item.package_path.as_str())
                    .collect();
                assert_eq!(paths, ["node_modules/node-addon-api", "node_modules/sharp"]);
            } else {
                assert!(
                    report.requires_review() && !report.installation_checked,
                    "{report:#?}"
                );
                assert!(report.omitted_optional_dependencies.is_empty());
            }
        }
    }

    #[test]
    fn installed_lifecycle_native_payload_and_hidden_edges_survive_omission_resolution() {
        for issue in ["install-script", "native-payload", "hidden-edge"] {
            let root = fixture(
                json!({"dependencies":{"ordinary":"1"},"optionalDependencies":{"fsevents":"2"}}),
                json!({
                    "node_modules/ordinary":{"version":"1.0.0"},
                    "node_modules/fsevents":{
                        "version":"2.3.3","optional":true,"hasInstallScript":true,"os":["darwin"]
                    }
                }),
            );
            let mut manifest = json!({"name":"ordinary","version":"1.0.0"});
            if issue == "install-script" {
                manifest["scripts"] = json!({"install":"echo requires-review"});
            }
            if issue == "hidden-edge" {
                manifest["dependencies"] = json!({"hidden":"1"});
            }
            put(root.path(), "node_modules/ordinary/package.json", &manifest);
            if issue == "native-payload" {
                fs::write(
                    root.path().join("node_modules/ordinary/native.node"),
                    b"native",
                )
                .unwrap();
            }
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            assert!(
                report.installation_checked && report.requires_review(),
                "{issue}: {report:#?}"
            );
            assert_eq!(report.omitted_optional_dependencies.len(), 1);
            assert_eq!(
                report.omitted_optional_dependencies[0].package_path,
                "node_modules/fsevents"
            );
            let expected = match issue {
                "install-script" => "install_script",
                "native-payload" => "native_payload",
                "hidden-edge" => "installed_dependency_metadata_mismatch",
                _ => unreachable!(),
            };
            assert!(
                report.findings.iter().any(|finding| {
                    finding.code == expected
                        && finding.package_path.as_deref() == Some("node_modules/ordinary")
                }),
                "{issue}: {report:#?}"
            );
        }
    }

    #[test]
    fn native_markers_never_hide_independent_root_or_transitive_metadata_failures() {
        for context in ["root", "installed-consumer", "omitted-parent"] {
            for (installed_as, request, actual, root_code) in [
                ("bcrypt", "^2", "bcrypt", "dependency_version_mismatch"),
                (
                    "friendly",
                    "npm:sharp@^2",
                    "sharp",
                    "dependency_version_mismatch",
                ),
                (
                    "bcrypt",
                    "https://example.invalid/pkg.tgz",
                    "bcrypt",
                    "unverifiable_dependency_version",
                ),
                (
                    "bcrypt",
                    "npm:ordinary@1",
                    "bcrypt",
                    "unresolved_declaration",
                ),
            ] {
                let declarations = json!({(installed_as):request});
                let target = format!("node_modules/{installed_as}");
                let pin = json!({
                    "name":actual,"version":"1.0.0","optional":true,"hasInstallScript":true
                });
                let root = if context == "root" {
                    fixture(
                        json!({"optionalDependencies":declarations}),
                        json!({(target):pin}),
                    )
                } else {
                    let (consumer, section) = if context == "omitted-parent" {
                        ("sharp", "dependencies")
                    } else {
                        ("consumer", "optionalDependencies")
                    };
                    let mut record = json!({"version":"1.0.0"});
                    record[section] = declarations.clone();
                    let project = if context == "omitted-parent" {
                        record["optional"] = json!(true);
                        record["hasInstallScript"] = json!(true);
                        json!({"optionalDependencies":{(consumer):"1"}})
                    } else {
                        json!({"dependencies":{(consumer):"1"}})
                    };
                    let root = fixture(
                        project,
                        json!({(format!("node_modules/{consumer}")):record,(target):pin}),
                    );
                    if context == "installed-consumer" {
                        let mut manifest = json!({"name":consumer,"version":"1.0.0"});
                        manifest[section] = declarations;
                        put(root.path(), "node_modules/consumer/package.json", &manifest);
                    }
                    root
                };
                let code = if root_code == "unresolved_declaration" && context != "root" {
                    "unresolved_transitive_dependency"
                } else {
                    root_code
                };
                let report = inspect_for_execution(root.path(), deadline()).unwrap();
                assert!(
                    report.requires_review() && !report.installation_checked,
                    "{context} {request}: {report:#?}"
                );
                assert!(report.omitted_optional_dependencies.is_empty());
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.code == "native_addon")
                );
                assert!(
                    report.findings.iter().any(|finding| finding.code == code),
                    "{context} {request}: {report:#?}"
                );
            }
        }
    }

    #[test]
    fn optional_omission_preserves_effective_override_ranges_and_private_peer_placement() {
        for version in ["2.0.0", "1.0.0"] {
            let root = fixture(
                json!({"dependencies":{"consumer":"1"},"overrides":{"bcrypt":"2"}}),
                json!({
                    "node_modules/consumer":{
                        "version":"1.0.0","optionalDependencies":{"bcrypt":"1"}
                    },
                    "node_modules/bcrypt":{
                        "version":version,"optional":true,"hasInstallScript":true
                    }
                }),
            );
            put(
                root.path(),
                "node_modules/consumer/package.json",
                &json!({"name":"consumer","version":"1.0.0","optionalDependencies":{"bcrypt":"1"}}),
            );
            let report = inspect_for_execution(root.path(), deadline()).unwrap();
            if version == "2.0.0" {
                assert!(
                    report.installation_checked && !report.requires_review(),
                    "{report:#?}"
                );
                assert_eq!(report.omitted_optional_dependencies.len(), 1);
            } else {
                assert!(
                    report.requires_review() && !report.installation_checked,
                    "{report:#?}"
                );
                assert!(report.omitted_optional_dependencies.is_empty());
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.code == "dependency_version_mismatch")
                );
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.code == "native_addon")
                );
            }
        }

        let root = fixture(
            json!({"optionalDependencies":{"sharp":"1"}}),
            json!({
                "node_modules/sharp":{
                    "version":"1.0.0","optional":true,"peerDependencies":{"bcrypt":"1"}
                },
                "node_modules/sharp/node_modules/bcrypt":{
                    "version":"1.0.0","optional":true
                }
            }),
        );
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(
            report.requires_review() && !report.installation_checked,
            "{report:#?}"
        );
        assert!(report.omitted_optional_dependencies.is_empty());
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "invalid_peer_placement")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "native_addon")
        );
    }

    #[test]
    fn malformed_optional_metadata_and_legacy_locks_are_not_omission_grants() {
        let malformed = fixture(
            json!({"optionalDependencies":{"bcrypt":"1"}}),
            json!({"node_modules/bcrypt":{
                "version":"1.0.0","optional":true,"hasInstallScript":true,
                "dependencies":{"hidden":false}
            }}),
        );
        assert!(inspect_for_execution(malformed.path(), deadline()).is_err());

        let root = optional_native();
        put(
            root.path(),
            "package-lock.json",
            &json!({
                "lockfileVersion":1,
                "dependencies":{"bcrypt":{"version":"1.0.0","optional":true,"hasInstallScript":true}}
            }),
        );
        let report = inspect_for_execution(root.path(), deadline()).unwrap();
        assert!(report.requires_review() && !report.installation_checked);
        assert!(report.omitted_optional_dependencies.is_empty());
        assert!(
            inspect_for_execution(root.path(), Instant::now() - Duration::from_secs(1)).is_err()
        );
    }

    #[test]
    fn changes_after_complete_inventory_cannot_turn_stale_absence_into_permission() {
        for kind in ["directory", "dangling-link", "parent-drift"] {
            let root = optional_native();
            // Keep node_modules present so the changed leaf is the witnessed
            // missing component, not merely the first missing ancestor.
            fs::create_dir(root.path().join("node_modules")).unwrap();
            let mut report = inspect(root.path(), deadline()).unwrap();
            let original = report.findings.clone();
            let mut capture = Capture::new(root.path(), deadline()).unwrap();
            let manifest = capture
                .read("package.json", super::super::MAX_MANIFEST_BYTES)
                .unwrap()
                .unwrap();
            let lock = capture
                .read("package-lock.json", super::super::MAX_LOCK_BYTES)
                .unwrap()
                .unwrap();
            let packages = super::super::modern(&lock, capture.deadline).unwrap();
            let projects = BTreeMap::from([(String::new(), manifest)]);
            let pending = Pending::capture(
                &capture,
                &packages,
                Some(&lock),
                "package-lock.json",
                &report,
            )
            .unwrap()
            .unwrap();
            super::super::installed::inspect(
                &mut capture,
                &packages,
                &projects,
                Some(&lock),
                &super::super::declaration_selection::Overrides::default(),
                &std::collections::BTreeSet::new(),
                &mut report,
            )
            .unwrap();
            assert!(report.installation_checked);
            let package = root.path().join("node_modules/bcrypt");
            if kind == "directory" {
                fs::create_dir(package).unwrap();
            } else if kind == "dangling-link" {
                symlink("missing-target", package).unwrap();
            } else {
                // The optional leaf remains absent, but the directory that
                // vouched for it no longer matches the complete inventory.
                fs::write(root.path().join("node_modules/unrelated"), b"changed").unwrap();
            }
            let error = pending.complete(&capture, &mut report).unwrap_err();
            assert!(
                error.to_string().contains("optional installation changed"),
                "{error:#}"
            );
            assert_eq!(report.findings, original);
            assert!(report.omitted_optional_dependencies.is_empty());
        }
    }
}

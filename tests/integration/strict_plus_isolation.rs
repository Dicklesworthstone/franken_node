//! Integration tests for strict-plus isolation backend (bd-1vvs).

use frankenengine_node::security::isolation_backend::{
    BackendAuditRecord, EquivalenceLevel, IsolationBackend, IsolationError, PlatformCapabilities,
    select_backend, verify_policy_enforcement,
};
use frankenengine_node::security::sandbox_policy_compiler::AccessLevel;

fn linux_kvm() -> PlatformCapabilities {
    PlatformCapabilities::from_values("linux", "x86_64", true, true, true, true, false, true)
}

fn linux_no_kvm() -> PlatformCapabilities {
    PlatformCapabilities::from_values("linux", "x86_64", false, true, true, true, false, false)
}

fn macos() -> PlatformCapabilities {
    PlatformCapabilities::from_values("macos", "aarch64", false, false, false, false, true, false)
}

#[test]
fn end_to_end_linux_kvm_selection() {
    let sel = select_backend(&linux_kvm()).unwrap();
    assert_eq!(sel.backend, IsolationBackend::MicroVm);
    assert_eq!(sel.equivalence, EquivalenceLevel::Full);
    assert!(verify_policy_enforcement(&sel).is_ok());
}

#[test]
fn end_to_end_linux_hardened_selection() {
    let sel = select_backend(&linux_no_kvm()).unwrap();
    assert_eq!(sel.backend, IsolationBackend::Hardened);
    assert!(verify_policy_enforcement(&sel).is_ok());
}

#[test]
fn end_to_end_macos_selection() {
    let sel = select_backend(&macos()).unwrap();
    assert_eq!(sel.backend, IsolationBackend::OsSandbox);
    assert!(verify_policy_enforcement(&sel).is_ok());
}

#[test]
fn strict_plus_policy_all_deny() {
    let sel = select_backend(&linux_kvm()).unwrap();
    assert_eq!(sel.policy.grants.len(), 6);
    for grant in &sel.policy.grants {
        assert_eq!(
            grant.access,
            AccessLevel::Deny,
            "strict_plus must deny all: {}",
            grant.capability
        );
    }
}

#[test]
fn fallback_chain_maintained() {
    // Even without KVM, we get equivalent isolation
    let sel = select_backend(&linux_no_kvm()).unwrap();
    assert!(sel.backend.is_equivalent());
}

#[test]
fn no_platform_returns_error() {
    let caps = PlatformCapabilities::from_values(
        "unknown", "unknown", false, false, false, false, false, false,
    );
    assert!(matches!(
        select_backend(&caps),
        Err(IsolationError::BackendUnavailable { .. })
    ));
}

#[test]
fn audit_record_captures_probe() {
    let caps = linux_kvm();
    let sel = select_backend(&caps).unwrap();
    let audit = BackendAuditRecord {
        connector_id: "conn-1".into(),
        selected_backend: sel.backend,
        equivalence: sel.equivalence,
        probe_results: sel.capabilities,
        timestamp: "2026-01-01T00:00:00Z".into(),
    };
    assert!(audit.probe_results.has_kvm);
    assert_eq!(audit.selected_backend, IsolationBackend::MicroVm);
}

// Scope PATH to a child test process without mutating the test runner's environment.
#[cfg(target_os = "linux")]
#[test]
fn oci_probe_refuses_project_commands() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    const CHILD: &str = "FRANKEN_NODE_TEST_OCI_PROBE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let caps = PlatformCapabilities::probe();
        assert!(!caps.has_oci_runtime);
        println!("probe-completed");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    for name in ["docker", "podman", "nerdctl"] {
        let executable = dir.path().join(name);
        fs::write(&executable, "#!/bin/sh\necho \"$@\" >> \"$0.launched\"\n").unwrap();
        // Explicitly untrusted even on a root-owned CI volume.
        fs::set_permissions(executable, fs::Permissions::from_mode(0o770)).unwrap();
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "oci_probe_refuses_project_commands",
            "--nocapture",
        ])
        .current_dir(dir.path())
        .env(CHILD, "1")
        .env("PATH", dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("probe-completed"));
    for name in ["docker", "podman", "nerdctl"] {
        assert!(!dir.path().join(format!("{name}.launched")).exists());
    }
}

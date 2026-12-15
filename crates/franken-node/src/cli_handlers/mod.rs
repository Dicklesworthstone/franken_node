//! Domain-scoped CLI command handlers extracted from `crates/franken-node/src/main.rs`
//! (bd-reality-20260923-26n9r.56).

mod bench;
mod debug;
mod deploy;
mod doctor;
mod fleet;
mod fleet_agent;
mod incident;
mod init;
mod ltv;
mod migrate;
mod ops;
mod ops_audit;
mod proofs;
mod registry;
mod remotecap;
mod run;
mod runtime;
mod safe_mode;
mod shared;
mod trust;
mod trust_audit;
mod trust_card;
mod trust_scan;
mod verify;
mod verify_compat;
mod zk_vef;

#[cfg(test)]
mod run_trust_gate_tests;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod signing_key_tests;

pub(crate) use bench::*;
pub(crate) use debug::*;
pub(crate) use deploy::*;
pub(crate) use doctor::*;
pub(crate) use fleet::*;
pub(crate) use fleet_agent::*;
pub(crate) use incident::*;
pub(crate) use init::*;
pub(crate) use ltv::*;
pub(crate) use migrate::*;
pub(crate) use ops::*;
pub(crate) use ops_audit::*;
pub(crate) use proofs::*;
pub(crate) use registry::*;
pub(crate) use remotecap::*;
pub(crate) use run::*;
pub(crate) use runtime::*;
pub(crate) use safe_mode::*;
pub(crate) use shared::*;
pub(crate) use trust::*;
pub(crate) use trust_audit::*;
pub(crate) use trust_card::*;
pub(crate) use trust_scan::*;
pub(crate) use verify::*;
pub(crate) use zk_vef::*;

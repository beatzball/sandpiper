//! The policy language (DESIGN.md §7): what a machine may touch.
//!
//! Policies stack in layers, each one narrower than the one above (§7.1):
//!
//! ```text
//! pool  →  template  →  machine  →  exec (one command)
//! ```
//!
//! A [`Layer`] is one step of that stack. Any of its fields may be left out,
//! at every level, and a field left out inherits the parent's value. A
//! [`Policy`] has every field. It is the result of a resolved stack, and the
//! shape of the pool layer.
//!
//! [`Layer::parse`] and [`Policy::parse`] read JSON, then normalise and check
//! every value, so that later steps only ever compare clean values.
//! [`resolve`] then checks each layer against the result so far and applies
//! it (§7.1). This crate does no I/O.

use serde::{Deserialize, Serialize};

mod narrow;
mod parse;

pub use narrow::{Error, LayerName, Widening, check, check_fs, host_under, resolve, under};
pub use parse::ParseError;

/// A complete policy: every field is given (§7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub fs: Fs,
    pub net: Net,
    /// Grant IDs (§8). Checked against the grant store in M3.
    pub secrets: Vec<String>,
    pub resources: Resources,
    pub time: Time,
}

/// Absolute path prefixes inside the guest. Write implies read, and deny
/// wins over both (§7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fs {
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Net {
    pub egress: Egress,
    pub allow: Vec<NetRule>,
    /// The machine may request preview URLs.
    pub expose: bool,
}

/// Where a machine may connect. `open` exists only in the services pool
/// (M4), so it does not parse here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Egress {
    None,
    Allowlist,
}

/// One host the machine may reach (§7, §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetRule {
    /// An exact name, or `*.` and a suffix, which covers one label or more.
    pub host: String,
    /// Left out means 443. The default is applied at resolve time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// HTTP only. Left out means any method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    /// HTTP only. Left out means `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Resources {
    pub cpus: u32,
    pub memory_mb: u32,
    pub disk_mb: u32,
    pub pids: u32,
}

/// Time limits, in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Time {
    pub idle_ms: u64,
    pub max_ms: u64,
    pub exec_max_ms: u64,
}

/// One layer of the stack (§7.1). Every field may be left out, at every
/// level; a field left out inherits the parent's value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Layer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs: Option<FsLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourcesLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<TimeLayer>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FsLayer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetLayer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<Egress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<NetRule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expose: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourcesLayer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimeLayer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_max_ms: Option<u64>,
}

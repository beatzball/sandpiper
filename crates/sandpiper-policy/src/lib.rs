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
pub use parse::{ParseError, path as normalise_path};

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

/// A complete policy as a layer that gives every field, so that [`check`]
/// can compare it with a parent, such as a pool file with the host ceiling.
impl From<&Policy> for Layer {
    fn from(policy: &Policy) -> Self {
        // Taken apart field by field, so a new field fails to compile here
        // until it is carried over.
        let Policy {
            fs: Fs { read, write, deny },
            net:
                Net {
                    egress,
                    allow,
                    expose,
                },
            secrets,
            resources:
                Resources {
                    cpus,
                    memory_mb,
                    disk_mb,
                    pids,
                },
            time:
                Time {
                    idle_ms,
                    max_ms,
                    exec_max_ms,
                },
        } = policy.clone();
        Layer {
            fs: Some(FsLayer {
                read: Some(read),
                write: Some(write),
                deny: Some(deny),
            }),
            net: Some(NetLayer {
                egress: Some(egress),
                allow: Some(allow),
                expose: Some(expose),
            }),
            secrets: Some(secrets),
            resources: Some(ResourcesLayer {
                cpus: Some(cpus),
                memory_mb: Some(memory_mb),
                disk_mb: Some(disk_mb),
                pids: Some(pids),
            }),
            time: Some(TimeLayer {
                idle_ms: Some(idle_ms),
                max_ms: Some(max_ms),
                exec_max_ms: Some(exec_max_ms),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A policy as a layer serialises to the same JSON, so every field is
    /// given and none changed, and it narrows the policy it came from.
    #[test]
    fn a_policy_as_a_layer_gives_every_field_unchanged() {
        let policy = Policy::parse(
            &json!({
                "fs": { "read": ["/"], "write": ["/tmp"], "deny": ["/tmp/keys"] },
                "net": {
                    "egress": "allowlist",
                    "allow": [
                        { "host": "*.x.com", "methods": ["GET"], "pathPrefix": "/v1" },
                        { "host": "api.y.org", "port": 8443 }
                    ],
                    "expose": true
                },
                "secrets": ["g1"],
                "resources": { "cpus": 2, "memoryMb": 1024, "diskMb": 4096, "pids": 256 },
                "time": { "idleMs": 600000, "maxMs": 3600000, "execMaxMs": 300000 }
            })
            .to_string(),
        )
        .unwrap();
        let layer = Layer::from(&policy);
        assert_eq!(
            serde_json::to_value(&layer).unwrap(),
            serde_json::to_value(&policy).unwrap()
        );
        assert_eq!(check(&layer, &policy), Ok(()));
    }
}

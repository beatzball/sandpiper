//! Narrowing (DESIGN.md §7.1): each layer may only narrow the one above it.
//!
//! [`check`] compares a layer with the policy above it, one function per row
//! of the §7.1 table. [`resolve`] checks each layer of a stack against the
//! result so far, then applies it. A layer that widens is refused, never
//! clipped, so the caller learns the rule.

use std::fmt;

use serde::Serialize;

use crate::{Egress, Fs, Layer, Net, NetRule, Policy, Resources, Time};

/// A rule's port when it leaves one out (§7).
const DEFAULT_PORT: u16 = 443;

/// One layer of the stack, top first (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerName {
    Pool,
    Template,
    Machine,
    Exec,
}

impl fmt::Display for LayerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LayerName::Pool => "pool",
            LayerName::Template => "template",
            LayerName::Machine => "machine",
            LayerName::Exec => "exec",
        })
    }
}

/// A child value that its parent does not allow (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Widening {
    /// Where the child value is, such as `fs.write[1]` or `net.egress`.
    pub field: String,
    /// The child value, as JSON.
    pub child: String,
    /// What the parent allows there.
    pub parent: String,
}

impl fmt::Display for Widening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} is not within {}",
            self.field, self.child, self.parent
        )
    }
}

impl std::error::Error for Widening {}

impl Widening {
    fn new(field: impl Into<String>, child: String, parent: String) -> Self {
        Self {
            field: field.into(),
            child,
            parent,
        }
    }
}

/// A layer of a stack widens the result of the layers above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub layer: LayerName,
    pub widening: Widening,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} layer widens {}", self.layer, self.widening)
    }
}

impl std::error::Error for Error {}

/// True when the prefix `child` is equal to or under `parent`, by whole
/// segments (D9): `/v1/messages/batches` is under `/v1/messages`, and
/// `/v1/messagesX` is not. It serves `fs` paths and a rule's `pathPrefix`.
pub fn under(child: &str, parent: &str) -> bool {
    child == parent
        || parent == "/"
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// True when every name the host `child` covers, `parent` covers too (§7).
/// `*.` covers one label or more, so `a.x.com` and `*.a.x.com` are under
/// `*.x.com`, and `x.com` is not. An exact name is under only itself or a
/// wildcard above it.
pub fn host_under(child: &str, parent: &str) -> bool {
    match (child.strip_prefix("*."), parent.strip_prefix("*.")) {
        (_, None) => child == parent,
        (None, Some(base)) => below(child, base),
        (Some(name), Some(base)) => name == base || below(name, base),
    }
}

/// True when `name` is one label or more below `base`.
fn below(name: &str, base: &str) -> bool {
    name.strip_suffix(base)
        .and_then(|labels| labels.strip_suffix('.'))
        .is_some_and(|labels| !labels.is_empty())
}

/// Checks that `child` only narrows `parent`, one row of the §7.1 table at a
/// time. A field the child leaves out inherits the parent's value, which
/// always narrows.
pub fn check(child: &Layer, parent: &Policy) -> Result<(), Widening> {
    let child = apply(child, parent);
    check_fs(&child.fs, &parent.fs)?;
    net_egress(child.net.egress, parent.net.egress)?;
    net_allow(&child.net.allow, &parent.net.allow)?;
    net_expose(child.net.expose, parent.net.expose)?;
    secrets(&child.secrets, &parent.secrets)?;
    resources(&child.resources, &parent.resources)?;
    time(&child.time, &parent.time)
}

/// Checks the `fs` rows of the §7.1 table on resolved lists. The guest
/// agent calls it on prefixes it has resolved through symlinks.
///
/// It compares effective access: a child `read` or `write` prefix that the
/// child's own `deny` covers grants nothing, so it is skipped. A resolved
/// policy can hold one, such as a machine that adds `deny: ["/tmp"]` and
/// inherits `write: ["/tmp", "/work"]`.
pub fn check_fs(child: &Fs, parent: &Fs) -> Result<(), Widening> {
    fs_read(child, parent)?;
    fs_write(child, parent)?;
    fs_deny(&child.deny, &parent.deny)
}

/// `fs.read`: every child prefix is equal to or under some parent `read` or
/// `write` prefix, and not under a parent `deny`.
fn fs_read(child: &Fs, parent: &Fs) -> Result<(), Widening> {
    for (i, p) in granting(&child.read, &child.deny) {
        let granted = parent.read.iter().chain(&parent.write).any(|q| under(p, q));
        if !granted || covered(p, &parent.deny) {
            let allows = format!(
                "fs.read {} or fs.write {}",
                json(&parent.read),
                json(&parent.write)
            );
            return Err(Widening::new(
                format!("fs.read[{i}]"),
                json(p),
                less_deny(allows, &parent.deny),
            ));
        }
    }
    Ok(())
}

/// `fs.write`: every child prefix is equal to or under some parent `write`
/// prefix (never a read-only one), and not under a parent `deny`.
fn fs_write(child: &Fs, parent: &Fs) -> Result<(), Widening> {
    for (i, p) in granting(&child.write, &child.deny) {
        let granted = parent.write.iter().any(|q| under(p, q));
        if !granted || covered(p, &parent.deny) {
            let allows = format!("fs.write {}", json(&parent.write));
            return Err(Widening::new(
                format!("fs.write[{i}]"),
                json(p),
                less_deny(allows, &parent.deny),
            ));
        }
    }
    Ok(())
}

/// `fs.deny`: the child's deny set contains every parent deny prefix, or a
/// prefix above it. It may add more.
fn fs_deny(child: &[String], parent: &[String]) -> Result<(), Widening> {
    if parent.iter().all(|d| covered(d, child)) {
        Ok(())
    } else {
        Err(Widening::new("fs.deny", json(child), json(parent)))
    }
}

/// The prefixes of `list`, with their index, that `deny` does not cover.
fn granting<'a>(list: &'a [String], deny: &'a [String]) -> impl Iterator<Item = (usize, &'a str)> {
    list.iter()
        .enumerate()
        .filter(|(_, p)| !covered(p, deny))
        .map(|(i, p)| (i, p.as_str()))
}

/// True when `path` is equal to or under one of `prefixes`.
fn covered(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|d| under(path, d))
}

fn less_deny(allows: String, deny: &[String]) -> String {
    if deny.is_empty() {
        allows
    } else {
        format!("{allows} less fs.deny {}", json(deny))
    }
}

/// `net.egress`: `none` ⊆ `allowlist`.
fn net_egress(child: Egress, parent: Egress) -> Result<(), Widening> {
    if child == parent || child == Egress::None {
        Ok(())
    } else {
        Err(Widening::new("net.egress", json(&child), json(&parent)))
    }
}

/// `net.allow`: every child rule is covered by one parent rule: the same or
/// a narrower host, the same port, a method set ⊆, a path prefix under.
fn net_allow(child: &[NetRule], parent: &[NetRule]) -> Result<(), Widening> {
    for (i, rule) in child.iter().enumerate() {
        if !parent.iter().any(|p| covers(p, rule)) {
            return Err(Widening::new(
                format!("net.allow[{i}]"),
                json(rule),
                json(parent),
            ));
        }
    }
    Ok(())
}

/// True when the rule `parent` allows everything the rule `child` allows.
/// A port left out is 443, a method list left out is any method, and a
/// `pathPrefix` left out is `/` (§7). Any method is not within a listed set.
fn covers(parent: &NetRule, child: &NetRule) -> bool {
    let port = |r: &NetRule| r.port.unwrap_or(DEFAULT_PORT);
    fn path_prefix(r: &NetRule) -> &str {
        r.path_prefix.as_deref().unwrap_or("/")
    }
    let methods = match (&child.methods, &parent.methods) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(c), Some(p)) => c.iter().all(|m| p.contains(m)),
    };
    host_under(&child.host, &parent.host)
        && port(child) == port(parent)
        && methods
        && under(path_prefix(child), path_prefix(parent))
}

/// `net.expose`: `false` ⊆ `true`.
fn net_expose(child: bool, parent: bool) -> Result<(), Widening> {
    if child && !parent {
        Err(Widening::new("net.expose", json(&child), json(&parent)))
    } else {
        Ok(())
    }
}

/// `secrets`: child grant IDs ⊆ parent grant IDs. Grants are immutable: a
/// child can drop a grant, never edit one.
fn secrets(child: &[String], parent: &[String]) -> Result<(), Widening> {
    for (i, id) in child.iter().enumerate() {
        if !parent.contains(id) {
            return Err(Widening::new(
                format!("secrets[{i}]"),
                json(id),
                json(parent),
            ));
        }
    }
    Ok(())
}

/// `resources`: each number ≤ parent.
fn resources(child: &Resources, parent: &Resources) -> Result<(), Widening> {
    at_most("resources.cpus", child.cpus, parent.cpus)?;
    at_most("resources.memoryMb", child.memory_mb, parent.memory_mb)?;
    at_most("resources.diskMb", child.disk_mb, parent.disk_mb)?;
    at_most("resources.pids", child.pids, parent.pids)
}

/// `time`: each number ≤ parent.
fn time(child: &Time, parent: &Time) -> Result<(), Widening> {
    at_most("time.idleMs", child.idle_ms, parent.idle_ms)?;
    at_most("time.maxMs", child.max_ms, parent.max_ms)?;
    at_most("time.execMaxMs", child.exec_max_ms, parent.exec_max_ms)
}

fn at_most<T: PartialOrd + fmt::Display>(field: &str, child: T, parent: T) -> Result<(), Widening> {
    if child <= parent {
        Ok(())
    } else {
        Err(Widening::new(field, child.to_string(), parent.to_string()))
    }
}

/// A value as JSON, for a [`Widening`]: strings quoted and escaped, lists
/// in brackets.
fn json<T: Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_string(value).expect("policy values always serialise")
}

/// Applies `child` to `parent`: a field left out takes the parent's value,
/// and a field given replaces it (§7.1). Every rule of the result has a
/// port, 443 where it was left out.
fn apply(child: &Layer, parent: &Policy) -> Policy {
    fn given_or<T: Clone>(given: Option<&T>, inherited: &T) -> T {
        given.unwrap_or(inherited).clone()
    }
    let fs = child.fs.as_ref();
    let net = child.net.as_ref();
    let r = child.resources.as_ref();
    let t = child.time.as_ref();
    let mut policy = Policy {
        fs: Fs {
            read: given_or(fs.and_then(|f| f.read.as_ref()), &parent.fs.read),
            write: given_or(fs.and_then(|f| f.write.as_ref()), &parent.fs.write),
            deny: given_or(fs.and_then(|f| f.deny.as_ref()), &parent.fs.deny),
        },
        net: Net {
            egress: net.and_then(|n| n.egress).unwrap_or(parent.net.egress),
            allow: given_or(net.and_then(|n| n.allow.as_ref()), &parent.net.allow),
            expose: net.and_then(|n| n.expose).unwrap_or(parent.net.expose),
        },
        secrets: given_or(child.secrets.as_ref(), &parent.secrets),
        resources: Resources {
            cpus: r.and_then(|r| r.cpus).unwrap_or(parent.resources.cpus),
            memory_mb: r
                .and_then(|r| r.memory_mb)
                .unwrap_or(parent.resources.memory_mb),
            disk_mb: r
                .and_then(|r| r.disk_mb)
                .unwrap_or(parent.resources.disk_mb),
            pids: r.and_then(|r| r.pids).unwrap_or(parent.resources.pids),
        },
        time: Time {
            idle_ms: t.and_then(|t| t.idle_ms).unwrap_or(parent.time.idle_ms),
            max_ms: t.and_then(|t| t.max_ms).unwrap_or(parent.time.max_ms),
            exec_max_ms: t
                .and_then(|t| t.exec_max_ms)
                .unwrap_or(parent.time.exec_max_ms),
        },
    };
    for rule in &mut policy.net.allow {
        rule.port.get_or_insert(DEFAULT_PORT);
    }
    policy
}

/// Resolves a stack (§7.1): checks each layer against the result so far,
/// then applies it. The first layer that widens is refused, and the error
/// names it, the field, the child value and what the parent allows.
///
/// The result has every rule's port, even when `layers` is empty.
pub fn resolve(top: &Policy, layers: &[(LayerName, &Layer)]) -> Result<Policy, Error> {
    let mut policy = apply(&Layer::default(), top);
    for &(layer, child) in layers {
        check(child, &policy).map_err(|widening| Error { layer, widening })?;
        policy = apply(child, &policy);
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{FsLayer, NetLayer, ResourcesLayer, TimeLayer};

    /// The parent of most tests, shaped like a template's result.
    fn parent() -> Policy {
        Policy::parse(
            &json!({
                "fs": {
                    "read": ["/usr", "/etc"],
                    "write": ["/tmp", "/work"],
                    "deny": ["/work/keys"]
                },
                "net": {
                    "egress": "allowlist",
                    "allow": [
                        { "host": "*.x.com", "methods": ["GET", "POST"], "pathPrefix": "/v1" },
                        { "host": "api.y.org", "port": 8443 }
                    ],
                    "expose": true
                },
                "secrets": ["g1", "g2"],
                "resources": { "cpus": 2, "memoryMb": 1024, "diskMb": 4096, "pids": 256 },
                "time": { "idleMs": 600000, "maxMs": 3600000, "execMaxMs": 300000 }
            })
            .to_string(),
        )
        .unwrap()
    }

    fn layer(v: Value) -> Layer {
        Layer::parse(&v.to_string()).unwrap()
    }

    /// Asserts that `child` narrows `parent`.
    fn narrows_from(parent: &Policy, child: Value) {
        if let Err(w) = check(&layer(child.clone()), parent) {
            panic!("{child} should narrow, but: {w}");
        }
    }

    fn narrows(child: Value) {
        narrows_from(&parent(), child);
    }

    /// Asserts that `child` widens `parent` at `field`.
    fn widens_from(parent: &Policy, child: Value, field: &str) -> Widening {
        let w = check(&layer(child.clone()), parent)
            .expect_err(&format!("{child} should widen {field}"));
        assert_eq!(w.field, field, "{w}");
        w
    }

    fn widens(child: Value, field: &str) -> Widening {
        widens_from(&parent(), child, field)
    }

    fn fs(read: &[&str], write: &[&str], deny: &[&str]) -> Fs {
        let list = |l: &[&str]| l.iter().map(|p| p.to_string()).collect();
        Fs {
            read: list(read),
            write: list(write),
            deny: list(deny),
        }
    }

    /// The policy as a layer that gives every field.
    fn as_layer(p: &Policy) -> Layer {
        serde_json::from_value(serde_json::to_value(p).unwrap()).unwrap()
    }

    // ---- Prefixes, by whole segment (D9) ----

    #[test]
    fn under_takes_equal_paths_and_whole_segments_below() {
        assert!(under("/work", "/work"));
        assert!(under("/work/a", "/work"));
        assert!(under("/work/a/b", "/work"));
        assert!(under("/v1/messages/batches", "/v1/messages"));
        assert!(under("/anything/at/all", "/"));
        assert!(under("/", "/"));
    }

    #[test]
    fn under_never_takes_part_of_a_segment() {
        assert!(!under("/workx", "/work"));
        assert!(!under("/v1/messagesX", "/v1/messages"));
        assert!(!under("/work", "/work/a"));
        assert!(!under("/wor", "/work"));
        assert!(!under("/", "/work"));
    }

    // ---- Hosts (§7) ----

    #[test]
    fn host_under_a_wildcard_takes_one_label_or_more() {
        for child in ["a.x.com", "b.a.x.com", "*.a.x.com", "*.x.com"] {
            assert!(host_under(child, "*.x.com"), "{child}");
        }
    }

    #[test]
    fn host_under_a_wildcard_never_takes_the_bare_suffix() {
        for child in ["x.com", "ax.com", "*.ax.com", "a.x.org", "*.com"] {
            assert!(!host_under(child, "*.x.com"), "{child}");
        }
    }

    #[test]
    fn exact_host_is_under_only_itself() {
        assert!(host_under("a.x.com", "a.x.com"));
        for child in ["b.a.x.com", "*.a.x.com", "x.com", "a.x.co"] {
            assert!(!host_under(child, "a.x.com"), "{child}");
        }
        assert!(!host_under("*.x.com", "x.com"));
    }

    // ---- fs.read ----

    #[test]
    fn fs_read_under_a_parent_read_or_write_prefix_narrows() {
        narrows(json!({ "fs": { "read": ["/usr/lib", "/etc", "/work/a"] } }));
        let parent = fs(&["/usr"], &["/work"], &[]);
        check_fs(&fs(&["/usr/lib", "/work"], &[], &[]), &parent).unwrap();
    }

    #[test]
    fn fs_read_outside_every_parent_prefix_widens() {
        widens(json!({ "fs": { "read": ["/usr", "/home"] } }), "fs.read[1]");
        // By whole segment: `/usrx` is not under `/usr`.
        widens(json!({ "fs": { "read": ["/usrx"] } }), "fs.read[0]");
    }

    #[test]
    fn fs_read_under_a_parent_deny_widens() {
        let w = widens(
            json!({ "fs": { "read": ["/work/keys/id"], "deny": [] } }),
            "fs.read[0]",
        );
        assert_eq!(w.child, r#""/work/keys/id""#);
        assert!(w.parent.contains(r#"less fs.deny ["/work/keys"]"#), "{w}");
        let parent = fs(&["/"], &[], &["/secret"]);
        let e = check_fs(&fs(&["/secret/a"], &[], &[]), &parent).unwrap_err();
        assert_eq!(e.field, "fs.read[0]");
    }

    // ---- fs.write ----

    #[test]
    fn fs_write_under_a_parent_write_prefix_narrows() {
        narrows(json!({ "fs": { "write": ["/work/out", "/tmp"] } }));
        narrows(json!({ "fs": { "write": [] } }));
    }

    #[test]
    fn fs_write_under_a_read_only_prefix_widens() {
        let w = widens(json!({ "fs": { "write": ["/usr/lib"] } }), "fs.write[0]");
        assert_eq!(
            w.parent,
            r#"fs.write ["/tmp","/work"] less fs.deny ["/work/keys"]"#
        );
        let parent = fs(&["/data"], &["/work"], &[]);
        let e = check_fs(&fs(&[], &["/data"], &[]), &parent).unwrap_err();
        assert_eq!(e.field, "fs.write[0]");
    }

    #[test]
    fn fs_write_under_a_parent_deny_widens() {
        widens(
            json!({ "fs": { "write": ["/work/keys/new"], "deny": [] } }),
            "fs.write[0]",
        );
    }

    // ---- fs.deny ----

    #[test]
    fn fs_deny_that_keeps_every_parent_prefix_narrows() {
        narrows(json!({ "fs": { "deny": ["/work/keys", "/tmp/cache"] } }));
        // A prefix above the parent's covers it.
        narrows(json!({ "fs": { "deny": ["/work"] } }));
    }

    #[test]
    fn fs_deny_that_drops_a_parent_prefix_widens() {
        let w = widens(json!({ "fs": { "deny": ["/tmp/cache"] } }), "fs.deny");
        assert_eq!(w.child, r#"["/tmp/cache"]"#);
        assert_eq!(w.parent, r#"["/work/keys"]"#);
        // A prefix below the parent's does not cover it.
        widens(json!({ "fs": { "deny": ["/work/keys/a"] } }), "fs.deny");
    }

    // ---- net.egress ----

    #[test]
    fn egress_none_narrows_allowlist() {
        narrows(json!({ "net": { "egress": "none" } }));
        narrows(json!({ "net": { "egress": "allowlist" } }));
    }

    #[test]
    fn egress_allowlist_widens_none() {
        let mut p = parent();
        p.net.egress = Egress::None;
        narrows_from(&p, json!({ "net": { "egress": "none" } }));
        let w = widens_from(
            &p,
            json!({ "net": { "egress": "allowlist" } }),
            "net.egress",
        );
        assert_eq!(
            w.to_string(),
            r#"net.egress: "allowlist" is not within "none""#
        );
    }

    // ---- net.allow ----

    #[test]
    fn net_rule_covered_by_a_parent_rule_narrows() {
        narrows(json!({ "net": { "allow": [
            { "host": "a.x.com", "methods": ["GET"], "pathPrefix": "/v1/messages" },
            { "host": "*.a.x.com", "port": 443, "methods": ["POST", "GET"], "pathPrefix": "/v1" },
            { "host": "api.y.org", "port": 8443, "methods": ["PUT"], "pathPrefix": "/x" }
        ] } }));
        narrows(json!({ "net": { "allow": [] } }));
    }

    #[test]
    fn net_rule_with_a_wider_or_other_host_widens() {
        let rule = |host: &str| {
            json!({ "net": { "allow": [
            { "host": host, "methods": ["GET"], "pathPrefix": "/v1" }
        ] } })
        };
        widens(rule("x.com"), "net.allow[0]");
        widens(rule("*.com"), "net.allow[0]");
        widens(rule("b.y.org"), "net.allow[0]");
    }

    #[test]
    fn net_rule_port_must_match_and_defaults_to_443() {
        narrows(json!({ "net": { "allow": [
            { "host": "a.x.com", "port": 443, "methods": ["GET"], "pathPrefix": "/v1" }
        ] } }));
        widens(
            json!({ "net": { "allow": [
                { "host": "a.x.com", "port": 8443, "methods": ["GET"], "pathPrefix": "/v1" }
            ] } }),
            "net.allow[0]",
        );
        // Left out on the child means 443, which is not the parent's 8443.
        widens(
            json!({ "net": { "allow": [{ "host": "api.y.org" }] } }),
            "net.allow[0]",
        );
    }

    #[test]
    fn net_rule_methods_must_be_a_subset() {
        widens(
            json!({ "net": { "allow": [
                { "host": "a.x.com", "methods": ["GET", "PUT"], "pathPrefix": "/v1" }
            ] } }),
            "net.allow[0]",
        );
        // Left out means any method, which is not within a listed set.
        widens(
            json!({ "net": { "allow": [{ "host": "a.x.com", "pathPrefix": "/v1" }] } }),
            "net.allow[0]",
        );
    }

    #[test]
    fn net_rule_path_prefix_must_be_under_by_whole_segment() {
        for prefix in [json!("/v1x"), json!("/"), json!(null)] {
            let mut rule = json!({ "host": "a.x.com", "methods": ["GET"] });
            if !prefix.is_null() {
                rule["pathPrefix"] = prefix;
            }
            widens(json!({ "net": { "allow": [rule] } }), "net.allow[0]");
        }
    }

    #[test]
    fn net_allow_widening_names_the_rule_and_the_parent_rules() {
        let w = widens(
            json!({ "net": { "allow": [
                { "host": "api.y.org", "port": 8443 },
                { "host": "x.com" }
            ] } }),
            "net.allow[1]",
        );
        assert_eq!(w.child, r#"{"host":"x.com","port":443}"#);
        assert!(w.parent.contains(r#""host":"*.x.com""#), "{w}");
    }

    // ---- net.expose ----

    #[test]
    fn expose_false_narrows_true() {
        narrows(json!({ "net": { "expose": false } }));
        narrows(json!({ "net": { "expose": true } }));
    }

    #[test]
    fn expose_true_widens_false() {
        let mut p = parent();
        p.net.expose = false;
        narrows_from(&p, json!({ "net": { "expose": false } }));
        widens_from(&p, json!({ "net": { "expose": true } }), "net.expose");
    }

    // ---- secrets ----

    #[test]
    fn secrets_that_drop_a_grant_narrow() {
        narrows(json!({ "secrets": ["g2"] }));
        narrows(json!({ "secrets": [] }));
    }

    #[test]
    fn secret_the_parent_lacks_widens() {
        let w = widens(json!({ "secrets": ["g1", "g3"] }), "secrets[1]");
        assert_eq!(
            w.to_string(),
            r#"secrets[1]: "g3" is not within ["g1","g2"]"#
        );
    }

    // ---- resources ----

    #[test]
    fn resources_at_or_below_the_parent_narrow() {
        narrows(json!({ "resources": { "cpus": 1, "memoryMb": 1024, "diskMb": 64, "pids": 8 } }));
    }

    #[test]
    fn each_resource_above_the_parent_widens() {
        for (field, value) in [
            ("cpus", 3),
            ("memoryMb", 1025),
            ("diskMb", 4097),
            ("pids", 257),
        ] {
            widens(
                json!({ "resources": { field: value } }),
                &format!("resources.{field}"),
            );
        }
    }

    // ---- time ----

    #[test]
    fn time_at_or_below_the_parent_narrows() {
        narrows(json!({ "time": { "idleMs": 1, "maxMs": 3600000, "execMaxMs": 500 } }));
    }

    #[test]
    fn each_time_limit_above_the_parent_widens() {
        for (field, value) in [
            ("idleMs", 600001),
            ("maxMs", 3600001),
            ("execMaxMs", 300001),
        ] {
            let w = widens(
                json!({ "time": { field: value } }),
                &format!("time.{field}"),
            );
            assert_eq!(w.child, value.to_string());
        }
    }

    // ---- Effective access ----

    #[test]
    fn resolved_policy_is_within_itself() {
        let p = parent();
        check_fs(&p.fs, &p.fs).unwrap();
        check(&as_layer(&p), &p).unwrap();
        let tmp_denied = fs(&["/"], &["/tmp", "/work"], &["/tmp"]);
        check_fs(&tmp_denied, &tmp_denied).unwrap();
    }

    #[test]
    fn prefix_under_the_childs_own_deny_grants_nothing_and_is_skipped() {
        // A machine adds `deny: ["/tmp"]` and inherits `write: ["/tmp", "/work"]`.
        let mut template = parent();
        template.fs.deny = vec![];
        narrows_from(&template, json!({ "fs": { "deny": ["/tmp"] } }));
        let parent = fs(&["/"], &["/work"], &[]);
        check_fs(&fs(&["/"], &["/etc/x", "/work"], &["/etc"]), &parent).unwrap();
    }

    // ---- apply ----

    #[test]
    fn omitted_fields_inherit_and_given_fields_replace() {
        let p = apply(
            &layer(json!({
                "fs": { "write": ["/work"] },
                "net": { "egress": "none" },
                "resources": { "pids": 64 }
            })),
            &parent(),
        );
        let top = parent();
        assert_eq!(p.fs.write, ["/work"]);
        assert_eq!((&p.fs.read, &p.fs.deny), (&top.fs.read, &top.fs.deny));
        assert_eq!(p.net.egress, Egress::None);
        assert_eq!(p.net.expose, top.net.expose);
        assert_eq!(p.secrets, top.secrets);
        assert_eq!((p.resources.pids, p.resources.cpus), (64, 2));
        assert_eq!(p.time, top.time);
    }

    #[test]
    fn apply_gives_every_rule_its_port() {
        let p = apply(&Layer::default(), &parent());
        let ports: Vec<_> = p.net.allow.iter().map(|r| r.port).collect();
        assert_eq!(ports, [Some(443), Some(8443)]);
        let p = apply(
            &layer(json!({ "net": { "allow": [{ "host": "a.x.com" }] } })),
            &parent(),
        );
        assert_eq!(p.net.allow[0].port, Some(443));
    }

    #[test]
    fn empty_layer_changes_nothing() {
        let top = resolve(&parent(), &[]).unwrap();
        assert_eq!(apply(&Layer::default(), &top), top);
        let empty = Layer::default();
        let layers = [(LayerName::Template, &empty), (LayerName::Machine, &empty)];
        assert_eq!(resolve(&parent(), &layers).unwrap(), top);
    }

    // ---- resolve ----

    /// The most a host allows, as the top of a stack.
    fn ceiling() -> Policy {
        Policy::parse(
            &json!({
                "fs": { "read": ["/"], "write": ["/tmp", "/work"], "deny": [] },
                "net": { "egress": "allowlist", "allow": [{ "host": "*.x.com" }], "expose": true },
                "secrets": ["g1", "g2", "g3"],
                "resources": { "cpus": 4, "memoryMb": 4096, "diskMb": 8192, "pids": 1024 },
                "time": { "idleMs": 600000, "maxMs": 3600000, "execMaxMs": 300000 }
            })
            .to_string(),
        )
        .unwrap()
    }

    #[test]
    fn four_layer_stack_resolves() {
        let pool = layer(json!({
            "net": { "expose": false },
            "secrets": ["g1", "g2"],
            "resources": { "cpus": 2 }
        }));
        let template = layer(json!({
            "fs": { "read": ["/usr", "/etc", "/work"] },
            "net": { "allow": [{ "host": "api.x.com", "methods": ["GET", "POST"] }] }
        }));
        let machine = layer(json!({
            "fs": { "deny": ["/tmp"] },
            "secrets": ["g1"],
            "time": { "maxMs": 60000 }
        }));
        let exec = layer(json!({
            "fs": { "write": ["/work/out"] },
            "net": { "egress": "none" },
            "resources": { "pids": 64 },
            "time": { "execMaxMs": 5000 }
        }));
        let p = resolve(
            &ceiling(),
            &[
                (LayerName::Pool, &pool),
                (LayerName::Template, &template),
                (LayerName::Machine, &machine),
                (LayerName::Exec, &exec),
            ],
        )
        .unwrap();
        assert_eq!(
            p.fs,
            fs(&["/usr", "/etc", "/work"], &["/work/out"], &["/tmp"])
        );
        assert_eq!(
            p.net,
            Net {
                egress: Egress::None,
                allow: vec![NetRule {
                    host: "api.x.com".into(),
                    port: Some(443),
                    methods: Some(vec!["GET".into(), "POST".into()]),
                    path_prefix: None,
                }],
                expose: false,
            }
        );
        assert_eq!(p.secrets, ["g1"]);
        assert_eq!(
            p.resources,
            Resources {
                cpus: 2,
                memory_mb: 4096,
                disk_mb: 8192,
                pids: 64
            }
        );
        assert_eq!(
            p.time,
            Time {
                idle_ms: 600000,
                max_ms: 60000,
                exec_max_ms: 5000
            }
        );
    }

    #[test]
    fn widening_names_the_layer_the_field_the_child_and_the_parent() {
        let template = layer(json!({ "resources": { "cpus": 2 } }));
        let machine = layer(json!({ "fs": { "write": ["/etc"] } }));
        let e = resolve(
            &ceiling(),
            &[
                (LayerName::Template, &template),
                (LayerName::Machine, &machine),
            ],
        )
        .unwrap_err();
        assert_eq!(e.layer, LayerName::Machine);
        assert_eq!(e.widening.field, "fs.write[0]");
        assert_eq!(
            e.to_string(),
            r#"machine layer widens fs.write[0]: "/etc" is not within fs.write ["/tmp","/work"]"#
        );
    }

    #[test]
    fn each_layer_is_checked_against_the_result_so_far() {
        let template = layer(json!({ "fs": { "write": ["/work"] } }));
        let machine = layer(json!({ "fs": { "write": ["/tmp"] } }));
        // The machine layer alone narrows the ceiling...
        resolve(&ceiling(), &[(LayerName::Machine, &machine)]).unwrap();
        // ...but not the template's result.
        let e = resolve(
            &ceiling(),
            &[
                (LayerName::Template, &template),
                (LayerName::Machine, &machine),
            ],
        )
        .unwrap_err();
        assert_eq!(e.layer, LayerName::Machine);
        assert_eq!(e.widening.field, "fs.write[0]");
    }

    #[test]
    fn layer_names_read_in_lower_case() {
        let names = [
            LayerName::Pool,
            LayerName::Template,
            LayerName::Machine,
            LayerName::Exec,
        ];
        let text: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        assert_eq!(text, ["pool", "template", "machine", "exec"]);
    }

    // ---- Randomized ----

    const PATHS: [&str; 10] = [
        "/", "/a", "/a/b", "/a/b/c", "/ab", "/b", "/b/c", "/tmp", "/work", "/work/x",
    ];
    const SEGMENTS: [&str; 3] = ["a", "b", "s"];
    const HOSTS: [&str; 8] = [
        "x.com",
        "a.x.com",
        "b.a.x.com",
        "*.x.com",
        "*.a.x.com",
        "ax.com",
        "y.org",
        "*.y.org",
    ];
    const PORTS: [Option<u16>; 4] = [None, Some(443), Some(80), Some(8443)];
    const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
    const PREFIXES: [&str; 5] = ["/", "/v1", "/v1/messages", "/v1/messagesX", "/v2"];
    const SECRETS: [&str; 5] = ["g1", "g2", "g3", "g4", "g5"];

    /// Xorshift, as in the decoder test in `sandpiper-proto`.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn chance(&mut self) -> bool {
            self.next() & 1 == 1
        }

        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[self.below(items.len())]
        }

        fn between(&mut self, min: u64, max: u64) -> u64 {
            min + self.next() % (max - min + 1)
        }

        /// `Some(f(self))` half the time.
        fn maybe<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> Option<T> {
            if self.chance() { Some(f(self)) } else { None }
        }

        fn some_of(&mut self, items: &[impl ToString]) -> Vec<String> {
            items
                .iter()
                .filter(|_| self.chance())
                .map(|i| i.to_string())
                .collect()
        }

        fn methods(&mut self) -> Option<Vec<String>> {
            self.maybe(|r| r.some_of(&METHODS))
        }

        fn policy(&mut self) -> Policy {
            let paths = |r: &mut Self| -> Vec<String> {
                (0..r.below(4))
                    .map(|_| r.pick(&PATHS).to_string())
                    .collect()
            };
            Policy {
                fs: Fs {
                    read: paths(self),
                    write: paths(self),
                    deny: paths(self),
                },
                net: Net {
                    egress: *self.pick(&[Egress::None, Egress::Allowlist]),
                    allow: (0..self.below(4)).map(|_| self.rule()).collect(),
                    expose: self.chance(),
                },
                secrets: self.some_of(&SECRETS),
                resources: Resources {
                    cpus: self.between(1, 16) as u32,
                    memory_mb: self.between(64, 16384) as u32,
                    disk_mb: self.between(64, 16384) as u32,
                    pids: self.between(8, 4096) as u32,
                },
                time: Time {
                    idle_ms: self.between(1, 10_000_000),
                    max_ms: self.between(1, 10_000_000),
                    exec_max_ms: self.between(1, 10_000_000),
                },
            }
        }

        fn rule(&mut self) -> NetRule {
            NetRule {
                host: self.pick(&HOSTS).to_string(),
                port: *self.pick(&PORTS),
                methods: self.methods(),
                path_prefix: self.maybe(|r| r.pick(&PREFIXES).to_string()),
            }
        }

        /// `path`, or a path zero to two segments below it.
        fn below_path(&mut self, path: &str) -> String {
            let mut out = path.to_owned();
            for _ in 0..self.below(3) {
                if !out.ends_with('/') {
                    out.push('/');
                }
                out.push_str(self.pick(&SEGMENTS));
            }
            out
        }

        /// `path`, or a prefix above it.
        fn above_path(&mut self, path: &str) -> String {
            let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            let keep = self.below(segments.len() + 1);
            format!("/{}", segments[..keep].join("/"))
        }

        /// Up to three prefixes, each equal to or under one of `parents`.
        fn under_any(&mut self, parents: &[String]) -> Vec<String> {
            if parents.is_empty() {
                return vec![];
            }
            (0..self.below(4))
                .map(|_| {
                    let p = self.pick(parents);
                    self.below_path(p)
                })
                .collect()
        }

        /// A rule that the parent rule covers.
        fn narrow_rule(&mut self, parent: &NetRule) -> NetRule {
            let host = match parent.host.strip_prefix("*.") {
                Some(base) => self
                    .pick(&[
                        format!("*.{base}"),
                        format!("*.s.{base}"),
                        format!("s.{base}"),
                        format!("t.s.{base}"),
                    ])
                    .clone(),
                None => parent.host.clone(),
            };
            let port = match parent.port {
                None | Some(443) => *self.pick(&[None, Some(443)]),
                Some(n) => Some(n),
            };
            let methods = match &parent.methods {
                None => self.methods(),
                Some(list) => Some(self.some_of(list)),
            };
            let path_prefix = match &parent.path_prefix {
                None => self.maybe(|r| r.pick(&PREFIXES).to_string()),
                Some(p) => Some(self.below_path(p)),
            };
            NetRule {
                host,
                port,
                methods,
                path_prefix,
            }
        }

        /// A layer that only narrows `p`. Each field is left out half the time.
        fn narrow(&mut self, p: &Policy) -> Layer {
            Layer {
                fs: self.maybe(|r| FsLayer {
                    read: r.maybe(|r| r.under_any(&[&p.fs.read[..], &p.fs.write].concat())),
                    write: r.maybe(|r| r.under_any(&p.fs.write)),
                    deny: r.maybe(|r| {
                        let mut deny: Vec<String> =
                            p.fs.deny.iter().map(|d| r.above_path(d)).collect();
                        for _ in 0..r.below(3) {
                            deny.push(r.pick(&PATHS).to_string());
                        }
                        deny
                    }),
                }),
                net: self.maybe(|r| NetLayer {
                    egress: r.maybe(|r| match p.net.egress {
                        Egress::Allowlist => *r.pick(&[Egress::None, Egress::Allowlist]),
                        Egress::None => Egress::None,
                    }),
                    allow: r.maybe(|r| {
                        if p.net.allow.is_empty() {
                            return vec![];
                        }
                        (0..r.below(4))
                            .map(|_| {
                                let parent = r.pick(&p.net.allow);
                                r.narrow_rule(parent)
                            })
                            .collect()
                    }),
                    expose: r.maybe(|r| p.net.expose && r.chance()),
                }),
                secrets: self.maybe(|r| r.some_of(&p.secrets)),
                resources: self.maybe(|r| {
                    let most = &p.resources;
                    ResourcesLayer {
                        cpus: r.maybe(|r| r.between(1, most.cpus.into()) as u32),
                        memory_mb: r.maybe(|r| r.between(64, most.memory_mb.into()) as u32),
                        disk_mb: r.maybe(|r| r.between(64, most.disk_mb.into()) as u32),
                        pids: r.maybe(|r| r.between(8, most.pids.into()) as u32),
                    }
                }),
                time: self.maybe(|r| TimeLayer {
                    idle_ms: r.maybe(|r| r.between(1, p.time.idle_ms)),
                    max_ms: r.maybe(|r| r.between(1, p.time.max_ms)),
                    exec_max_ms: r.maybe(|r| r.between(1, p.time.exec_max_ms)),
                }),
            }
        }
    }

    /// A stable stand-in for a property test: random policies, and random
    /// stacks of one to four layers that only narrow them. Every stack must
    /// resolve, and each result must be within its parent and the top.
    #[test]
    fn random_narrowing_stacks_resolve_within_their_parents() {
        let names = [
            LayerName::Pool,
            LayerName::Template,
            LayerName::Machine,
            LayerName::Exec,
        ];
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for round in 0..2_000 {
            // Through the parser, so the generators only make valid values.
            let top = Policy::parse(&serde_json::to_string(&rng.policy()).unwrap()).unwrap();
            let mut layers = Vec::new();
            let mut so_far = top.clone();
            for &name in &names[..1 + rng.below(names.len())] {
                let layer = rng.narrow(&so_far);
                let layer = Layer::parse(&serde_json::to_string(&layer).unwrap()).unwrap();
                let next = resolve(&so_far, &[(name, &layer)]).unwrap_or_else(|e| {
                    panic!("round {round}: {e}\nparent: {so_far:?}\nlayer: {layer:?}")
                });
                check(&as_layer(&next), &so_far)
                    .unwrap_or_else(|w| panic!("round {round}: {w}\nresult: {next:?}"));
                so_far = next;
                layers.push((name, layer));
            }
            let stack: Vec<(LayerName, &Layer)> = layers.iter().map(|(n, l)| (*n, l)).collect();
            let resolved = resolve(&top, &stack).unwrap();
            assert_eq!(resolved, so_far, "round {round}");
            check(&as_layer(&resolved), &top).unwrap_or_else(|w| {
                panic!("round {round}: {w}\ntop: {top:?}\nresult: {resolved:?}")
            });
            check_fs(&resolved.fs, &resolved.fs).unwrap();
        }
    }
}

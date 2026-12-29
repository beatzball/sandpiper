//! Parsing, then normalising and checking every value (§7, §7.1).
//!
//! The rules are kept small so that the narrowing check (§7.1) only ever
//! compares clean values: normalised paths, plain host names, known methods.

use std::fmt;
use std::net::Ipv6Addr;

use serde::Serialize;
use serde_json::Value;

use crate::{Layer, NetRule, Policy};

/// Most entries in any one list: each `fs` list, `net.allow` and `secrets`.
const MAX_ENTRIES: usize = 64;
const MAX_PATH: usize = 4096;
const MAX_HOST: usize = 253;
const MAX_LABEL: usize = 63;
const MAX_PATH_PREFIX: usize = 1024;
const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// The smallest value of each number. A time limit may be as short as 1 ms:
/// M1 accepts any positive `ttl` and `timeoutMs`, so there is no larger floor.
/// The order is the order of the values given to [`floors`].
const FLOORS: [(&str, u64); 7] = [
    ("resources.cpus", 1),
    ("resources.memoryMb", 64),
    ("resources.diskMb", 64),
    ("resources.pids", 8),
    ("time.idleMs", 1),
    ("time.maxMs", 1),
    ("time.execMaxMs", 1),
];

/// A layer or policy that does not parse, or a value that breaks a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Where the bad value is, such as `fs.write[2]`. Empty when the whole
    /// text is at fault: it is not an object, or it does not parse, and the
    /// reason then names the field and the line.
    pub path: String,
    pub reason: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.reason)
        } else {
            write!(f, "{}: {}", self.path, self.reason)
        }
    }
}

impl std::error::Error for ParseError {}

impl ParseError {
    fn shape(e: serde_json::Error) -> Self {
        Self {
            path: String::new(),
            reason: e.to_string(),
        }
    }

    fn at(path: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            reason: reason.into(),
        }
    }
}

impl Layer {
    /// Parses one layer from JSON, then normalises and checks every value.
    pub fn parse(text: &str) -> Result<Layer, ParseError> {
        let mut layer: Layer = serde_json::from_str(text).map_err(ParseError::shape)?;
        check_shape(text, &layer)?;
        layer.normalise()?;
        Ok(layer)
    }

    fn normalise(&mut self) -> Result<(), ParseError> {
        if let Some(fs) = &mut self.fs {
            for (at, list) in [
                ("fs.read", &mut fs.read),
                ("fs.write", &mut fs.write),
                ("fs.deny", &mut fs.deny),
            ] {
                if let Some(list) = list {
                    paths(list, at)?;
                }
            }
        }
        if let Some(rules) = self.net.as_ref().and_then(|n| n.allow.as_deref()) {
            net_rules(rules)?;
        }
        if let Some(ids) = &self.secrets {
            entries(ids.len(), "secrets")?;
        }
        let r = self.resources.as_ref();
        let t = self.time.as_ref();
        floors([
            r.and_then(|r| r.cpus).map(u64::from),
            r.and_then(|r| r.memory_mb).map(u64::from),
            r.and_then(|r| r.disk_mb).map(u64::from),
            r.and_then(|r| r.pids).map(u64::from),
            t.and_then(|t| t.idle_ms),
            t.and_then(|t| t.max_ms),
            t.and_then(|t| t.exec_max_ms),
        ])
    }
}

impl Policy {
    /// Parses a complete policy from JSON, then normalises and checks every
    /// value.
    pub fn parse(text: &str) -> Result<Policy, ParseError> {
        let mut policy: Policy = serde_json::from_str(text).map_err(ParseError::shape)?;
        check_shape(text, &policy)?;
        policy.normalise()?;
        Ok(policy)
    }

    fn normalise(&mut self) -> Result<(), ParseError> {
        paths(&mut self.fs.read, "fs.read")?;
        paths(&mut self.fs.write, "fs.write")?;
        paths(&mut self.fs.deny, "fs.deny")?;
        net_rules(&self.net.allow)?;
        entries(self.secrets.len(), "secrets")?;
        let (r, t) = (&self.resources, &self.time);
        floors([
            Some(r.cpus.into()),
            Some(r.memory_mb.into()),
            Some(r.disk_mb.into()),
            Some(r.pids.into()),
            Some(t.idle_ms),
            Some(t.max_ms),
            Some(t.exec_max_ms),
        ])
    }
}

/// Refuses the shapes that serde reads and §7 does not have: a list where an
/// object belongs (a derived struct also reads from a list, by field
/// position, past `deny_unknown_fields`), `null` for a field that may be left
/// out, and `{"none": null}` for `"none"`.
///
/// `typed` is what the typed parse made of `text`, before any value is
/// normalised. Written out again it has the only accepted shape, so a new
/// field or struct needs nothing here. The typed parse must come first: it
/// refuses a key given twice, which a [`Value`] would drop.
fn check_shape(text: &str, typed: &impl Serialize) -> Result<(), ParseError> {
    let given: Value = serde_json::from_str(text).map_err(ParseError::shape)?;
    let want = serde_json::to_value(typed).map_err(ParseError::shape)?;
    same_shape(&given, &want, "")
}

/// Compares the two from `at` down, and names the first difference in shape.
fn same_shape(given: &Value, want: &Value, at: &str) -> Result<(), ParseError> {
    let reason = match (given, want) {
        (Value::Null, _) => "must not be null; leave the field out instead",
        (Value::Object(given), Value::Object(want)) => {
            for (key, value) in given {
                let at = if at.is_empty() {
                    key.clone()
                } else {
                    format!("{at}.{key}")
                };
                // Only a field given as `null` is not written out again.
                same_shape(value, want.get(key).unwrap_or(&Value::Null), &at)?;
            }
            return Ok(());
        }
        (Value::Array(given), Value::Array(want)) => {
            for (i, (given, want)) in given.iter().zip(want).enumerate() {
                same_shape(given, want, &format!("{at}[{i}]"))?;
            }
            return Ok(());
        }
        (_, Value::Object(_)) => "must be an object",
        (Value::Object(_), _) => "must be a string",
        _ => return Ok(()),
    };
    Err(ParseError::at(at, reason))
}

fn entries(n: usize, at: &str) -> Result<(), ParseError> {
    if n > MAX_ENTRIES {
        return Err(ParseError::at(
            at,
            format!("holds {n} entries; at most {MAX_ENTRIES} are allowed"),
        ));
    }
    Ok(())
}

/// Checks each number given against its floor in [`FLOORS`].
fn floors(values: [Option<u64>; FLOORS.len()]) -> Result<(), ParseError> {
    for (&(at, min), value) in FLOORS.iter().zip(values) {
        if let Some(v) = value
            && v < min
        {
            return Err(ParseError::at(
                at,
                format!("must be at least {min}, not {v}"),
            ));
        }
    }
    Ok(())
}

/// Normalises each path of one `fs` list in place.
fn paths(list: &mut [String], at: &str) -> Result<(), ParseError> {
    entries(list.len(), at)?;
    for (i, p) in list.iter_mut().enumerate() {
        *p = path(p).map_err(|reason| ParseError::at(format!("{at}[{i}]"), reason))?;
    }
    Ok(())
}

/// Normalises an absolute guest path. It drops `.` and empty components, so
/// `//work/./a/` becomes `/work/a`. A `..` component is refused: it cannot be
/// resolved without the guest's symlinks, which the guest agent resolves at
/// apply time (§7.1). The host agent also calls it on an exec's `cwd`.
pub fn path(p: &str) -> Result<String, String> {
    if p.len() > MAX_PATH {
        return Err(format!("is longer than {MAX_PATH} bytes"));
    }
    if p.contains('\0') {
        return Err("holds a NUL byte".to_owned());
    }
    if !p.starts_with('/') {
        return Err(format!("must be an absolute path: {p:?}"));
    }
    let mut out = String::with_capacity(p.len());
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                return Err(format!(
                    "holds a `..` component, which cannot be resolved before the guest resolves symlinks: {p:?}"
                ));
            }
            part => {
                out.push('/');
                out.push_str(part);
            }
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

fn net_rules(rules: &[NetRule]) -> Result<(), ParseError> {
    entries(rules.len(), "net.allow")?;
    for (i, rule) in rules.iter().enumerate() {
        let at = |field: &str| format!("net.allow[{i}].{field}");
        host(&rule.host).map_err(|reason| ParseError::at(at("host"), reason))?;
        if rule.port == Some(0) {
            return Err(ParseError::at(at("port"), "must be 1 to 65535, not 0"));
        }
        if let Some(list) = &rule.methods {
            methods(list, &at("methods"))?;
        }
        if let Some(p) = &rule.path_prefix {
            path_prefix(p).map_err(|reason| ParseError::at(at("pathPrefix"), reason))?;
        }
    }
    Ok(())
}

/// A host is an exact name or `*.` and a suffix (§7). Literal IP addresses
/// go nowhere (§7.3), so a rule cannot name one.
fn host(h: &str) -> Result<(), String> {
    if is_ip_address(h) {
        return Err(format!(
            "{h:?} is an IP address; a rule names a host, and literal IPs go nowhere (§7.3)"
        ));
    }
    if !h.is_ascii() {
        return Err(format!(
            "{h:?} must be ASCII; write an international name in its `xn--` form"
        ));
    }
    if h.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("{h:?} must be lower case"));
    }
    if h.len() > MAX_HOST {
        return Err(format!("is longer than {MAX_HOST} bytes"));
    }
    let name = h.strip_prefix("*.").unwrap_or(h);
    let labels = usize::from(name.len() < h.len()) + name.split('.').count();
    if labels < 2 {
        return Err(format!(
            "{h:?} needs at least two labels, such as `example.com`"
        ));
    }
    for label in name.split('.') {
        host_label(label).map_err(|reason| format!("{h:?}: {reason}"))?;
    }
    // The wall check asks the egress proxy for a name under `invalid`, and no
    // rule may allow it (§4.2).
    if name.rsplit('.').next() == Some("invalid") {
        return Err(format!(
            "{h:?} is under `invalid`, a reserved name that never resolves (RFC 6761)"
        ));
    }
    Ok(())
}

fn host_label(label: &str) -> Result<(), String> {
    if label.contains('*') {
        return Err(
            "`*` is allowed only as the whole first label, as in `*.example.com`".to_owned(),
        );
    }
    if label.is_empty() || label.len() > MAX_LABEL {
        return Err(format!("each label must be 1 to {MAX_LABEL} bytes"));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "label {label:?} may hold only letters, digits and `-`"
        ));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(format!("label {label:?} must not start or end with `-`"));
    }
    Ok(())
}

/// True for an IP address in any form a resolver or URL parser accepts:
/// IPv6 with or without brackets, and IPv4 dotted, shortened (`127.1`), in
/// octal, in hex or as one integer. Like the WHATWG URL standard, a host
/// whose last label is a number is taken as IPv4. No top-level domain is a
/// number, so no real name is refused.
fn is_ip_address(h: &str) -> bool {
    if h.starts_with('[') || h.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    let last = h
        .strip_suffix('.')
        .unwrap_or(h)
        .rsplit('.')
        .next()
        .unwrap_or("");
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
        || hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn methods(list: &[String], at: &str) -> Result<(), ParseError> {
    for (i, m) in list.iter().enumerate() {
        let at = format!("{at}[{i}]");
        if !METHODS.contains(&m.as_str()) {
            let reason = if METHODS.contains(&m.to_ascii_uppercase().as_str()) {
                format!("{m:?} must be upper case")
            } else {
                format!("{m:?} is not one of {}", METHODS.join(", "))
            };
            return Err(ParseError::at(at, reason));
        }
        if list[..i].contains(m) {
            return Err(ParseError::at(
                at,
                format!("{m:?} repeats an earlier method"),
            ));
        }
    }
    Ok(())
}

/// An HTTP path prefix. Characters that a client or server may decode or
/// cut (space, `?`, `#`, `%`) are refused, so the proxy and the server see
/// the same path.
fn path_prefix(p: &str) -> Result<(), String> {
    if p.len() > MAX_PATH_PREFIX {
        return Err(format!("is longer than {MAX_PATH_PREFIX} bytes"));
    }
    if !p.starts_with('/') {
        return Err(format!("must start with `/`: {p:?}"));
    }
    if let Some(c) = p
        .chars()
        .find(|&c| !c.is_ascii_graphic() || matches!(c, '?' | '#' | '%'))
    {
        return Err(format!(
            "must be printable ASCII with no space, `?`, `#` or `%`; found {c:?}"
        ));
    }
    if p.split('/').any(|s| s == "." || s == "..") {
        return Err(format!("holds a `.` or `..` segment: {p:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::Egress;

    /// A complete policy that passes every check.
    fn full() -> Value {
        json!({
            "fs": { "read": ["/"], "write": ["/tmp", "/work"], "deny": [] },
            "net": {
                "egress": "allowlist",
                "allow": [{
                    "host": "api.example.com",
                    "port": 443,
                    "methods": ["GET", "POST"],
                    "pathPrefix": "/v1/messages"
                }],
                "expose": false
            },
            "secrets": ["grant-1"],
            "resources": { "cpus": 2, "memoryMb": 1024, "diskMb": 4096, "pids": 1024 },
            "time": { "idleMs": 600000, "maxMs": 3600000, "execMaxMs": 300000 }
        })
    }

    fn layer(v: Value) -> Result<Layer, ParseError> {
        Layer::parse(&v.to_string())
    }

    fn layer_err(v: Value) -> ParseError {
        layer(v).expect_err("the layer should be refused")
    }

    /// Asserts that the error names `path` and that its reason holds `word`.
    fn assert_refused(e: &ParseError, path: &str, word: &str) {
        assert_eq!(e.path, path, "{e}");
        assert!(e.reason.contains(word), "{e:?} should mention {word:?}");
    }

    fn fs_read(paths: Value) -> Result<Layer, ParseError> {
        layer(json!({ "fs": { "read": paths } }))
    }

    fn rule(rule: Value) -> Result<Layer, ParseError> {
        layer(json!({ "net": { "allow": [rule] } }))
    }

    fn host(h: &str) -> Result<Layer, ParseError> {
        rule(json!({ "host": h }))
    }

    fn read_list(l: &Layer) -> &[String] {
        l.fs.as_ref().unwrap().read.as_deref().unwrap()
    }

    // ---- Shape ----

    #[test]
    fn full_policy_parses_and_round_trips() {
        let p = Policy::parse(&full().to_string()).unwrap();
        assert_eq!(p.net.egress, Egress::Allowlist);
        assert_eq!(p.time.exec_max_ms, 300_000);
        let again = Policy::parse(&serde_json::to_string(&p).unwrap()).unwrap();
        assert_eq!(again, p);
    }

    #[test]
    fn policy_with_a_missing_field_is_refused() {
        let mut v = full();
        v["fs"].as_object_mut().unwrap().remove("deny");
        let e = Policy::parse(&v.to_string()).unwrap_err();
        assert!(e.reason.contains("deny"), "{e}");
    }

    #[test]
    fn empty_layer_parses_to_nothing_given() {
        assert_eq!(layer(json!({})).unwrap(), Layer::default());
    }

    #[test]
    fn layer_may_give_one_field_and_leave_out_its_siblings() {
        let l = fs_read(json!(["/work"])).unwrap();
        let fs = l.fs.as_ref().unwrap();
        assert_eq!(fs.read.as_deref(), Some(&["/work".to_owned()][..]));
        assert!(fs.write.is_none() && fs.deny.is_none());
        assert!(l.net.is_none() && l.secrets.is_none());
        assert!(l.resources.is_none() && l.time.is_none());
        assert_eq!(
            serde_json::to_value(&l).unwrap(),
            json!({ "fs": { "read": ["/work"] } })
        );
    }

    #[test]
    fn unknown_field_is_refused_at_every_level() {
        for v in [
            json!({ "fss": {} }),
            json!({ "fs": { "reed": [] } }),
            json!({ "net": { "allow": [{ "host": "a.com", "proto": "tcp" }] } }),
        ] {
            let e = layer_err(v);
            assert!(e.reason.contains("unknown field"), "{e}");
        }
        let mut v = full();
        v["time"]["ttl"] = json!(5);
        assert!(Policy::parse(&v.to_string()).is_err());
    }

    #[test]
    fn egress_none_and_allowlist_parse() {
        for (text, want) in [("none", Egress::None), ("allowlist", Egress::Allowlist)] {
            let l = layer(json!({ "net": { "egress": text } })).unwrap();
            assert_eq!(l.net.unwrap().egress, Some(want));
        }
    }

    #[test]
    fn egress_open_is_refused() {
        let e = layer_err(json!({ "net": { "egress": "open" } }));
        assert!(e.reason.contains("open"), "{e}");
    }

    #[test]
    fn egress_written_as_an_object_is_refused() {
        for name in ["none", "allowlist"] {
            let e = layer_err(json!({ "net": { "egress": { name: null } } }));
            assert_refused(&e, "net.egress", "string");
        }
        let mut v = full();
        v["net"]["egress"] = json!({ "none": null });
        let e = Policy::parse(&v.to_string()).unwrap_err();
        assert_refused(&e, "net.egress", "string");
    }

    #[test]
    fn layer_refuses_a_list_where_an_object_belongs() {
        for (v, at) in [
            (json!([]), ""),
            (json!({ "fs": [] }), "fs"),
            (json!({ "fs": [["/work"]] }), "fs"),
            (json!({ "net": [] }), "net"),
            (
                json!({ "net": { "allow": [["a.com", 80]] } }),
                "net.allow[0]",
            ),
            (json!({ "resources": [2] }), "resources"),
            (json!({ "time": [1000] }), "time"),
        ] {
            let e = layer(v.clone()).expect_err(&v.to_string());
            assert_refused(&e, at, "object");
        }
    }

    #[test]
    fn policy_refuses_a_list_where_an_object_belongs() {
        // Each list holds the values of one struct, in field order.
        for (pointer, at, list) in [
            ("/fs", "fs", json!([["/"], ["/tmp"], []])),
            ("/net", "net", json!(["none", [], false])),
            (
                "/net/allow/0",
                "net.allow[0]",
                json!(["a.com", 80, ["GET"], "/"]),
            ),
            ("/resources", "resources", json!([2, 1024, 4096, 1024])),
            ("/time", "time", json!([600000, 3600000, 300000])),
        ] {
            let mut v = full();
            *v.pointer_mut(pointer).unwrap() = list;
            let e = Policy::parse(&v.to_string()).expect_err(at);
            assert_refused(&e, at, "object");
        }
        let v = full();
        let whole = json!([v["fs"], v["net"], v["secrets"], v["resources"], v["time"]]);
        let e = Policy::parse(&whole.to_string()).unwrap_err();
        assert_refused(&e, "", "object");
    }

    /// Only a field left out inherits (§7.1). A `null` is not left out.
    #[test]
    fn null_is_refused_for_every_field_that_may_be_left_out() {
        for at in [
            "fs",
            "fs.read",
            "fs.write",
            "fs.deny",
            "net",
            "net.egress",
            "net.allow",
            "net.expose",
            "secrets",
            "resources",
            "resources.cpus",
            "resources.memoryMb",
            "resources.diskMb",
            "resources.pids",
            "time",
            "time.idleMs",
            "time.maxMs",
            "time.execMaxMs",
        ] {
            let v = match at.split_once('.') {
                Some((section, field)) => json!({ section: { field: null } }),
                None => json!({ at: null }),
            };
            assert_refused(&layer_err(v), at, "null");
        }
        for field in ["port", "methods", "pathPrefix"] {
            let at = format!("net.allow[0].{field}");
            let e = rule(json!({ "host": "a.com", field: null })).expect_err(field);
            assert_refused(&e, &at, "null");
            let mut v = full();
            v["net"]["allow"][0][field] = Value::Null;
            let e = Policy::parse(&v.to_string()).expect_err(field);
            assert_refused(&e, &at, "null");
        }
    }

    #[test]
    fn empty_objects_and_lists_still_parse() {
        let v = json!({
            "fs": { "read": [] },
            "net": { "allow": [] },
            "secrets": [],
            "resources": {},
            "time": {}
        });
        assert_eq!(serde_json::to_value(layer(v.clone()).unwrap()).unwrap(), v);
    }

    /// The shape check reads the text again as a [`Value`], which keeps the
    /// last of two equal keys. The typed parse runs first and refuses them.
    #[test]
    fn a_key_given_twice_is_refused() {
        for text in [
            r#"{"fs":{},"fs":{}}"#,
            r#"{"fs":{"write":[],"write":["/work"]}}"#,
            r#"{"net":{"allow":[{"host":"a.com","host":"b.com"}]}}"#,
        ] {
            let e = Layer::parse(text).expect_err(text);
            assert!(e.reason.contains("duplicate field"), "{e}");
        }
    }

    #[test]
    fn error_names_the_field_path() {
        let e = layer_err(json!({ "fs": { "write": ["/tmp", "/work", "work"] } }));
        assert_eq!(e.path, "fs.write[2]");
        assert!(e.to_string().starts_with("fs.write[2]: "), "{e}");
    }

    // ---- Paths ----

    #[test]
    fn path_normalises_dot_and_empty_components() {
        let l = fs_read(json!(["//work/./a/", "/", "/./", "/tmp//x"])).unwrap();
        assert_eq!(read_list(&l), ["/work/a", "/", "/", "/tmp/x"]);
    }

    #[test]
    fn path_must_be_absolute() {
        assert_refused(
            &fs_read(json!(["work/a"])).unwrap_err(),
            "fs.read[0]",
            "absolute",
        );
        assert_refused(&fs_read(json!([""])).unwrap_err(), "fs.read[0]", "absolute");
    }

    #[test]
    fn path_with_a_dot_dot_component_is_refused() {
        let e = layer_err(json!({ "fs": { "deny": ["/ok", "/work/../etc"] } }));
        assert_refused(&e, "fs.deny[1]", "..");
        assert!(fs_read(json!(["/work/.."])).is_err());
        // A name that only starts with dots is an ordinary name.
        assert_eq!(
            read_list(&fs_read(json!(["/a/..b/...c"])).unwrap()),
            ["/a/..b/...c"]
        );
    }

    #[test]
    fn path_with_a_nul_byte_is_refused() {
        assert_refused(
            &fs_read(json!(["/work/a\u{0}b"])).unwrap_err(),
            "fs.read[0]",
            "NUL",
        );
    }

    #[test]
    fn path_length_limit_is_4096_bytes() {
        let at_limit = format!("/{}", "a".repeat(4095));
        assert!(fs_read(json!([at_limit])).is_ok());
        let over = format!("/{}", "a".repeat(4096));
        assert_refused(&fs_read(json!([over])).unwrap_err(), "fs.read[0]", "4096");
    }

    #[test]
    fn path_list_limit_is_64_entries() {
        let list: Vec<String> = (0..64).map(|i| format!("/p{i}")).collect();
        assert!(layer(json!({ "fs": { "write": list } })).is_ok());
        let list: Vec<String> = (0..65).map(|i| format!("/p{i}")).collect();
        assert_refused(
            &layer_err(json!({ "fs": { "write": list } })),
            "fs.write",
            "64",
        );
    }

    #[test]
    fn policy_paths_are_normalised_too() {
        let mut v = full();
        v["fs"]["write"] = json!(["/tmp/", "//work/."]);
        let p = Policy::parse(&v.to_string()).unwrap();
        assert_eq!(p.fs.write, ["/tmp", "/work"]);
        v["fs"]["deny"] = json!(["/x/../y"]);
        let e = Policy::parse(&v.to_string()).unwrap_err();
        assert_eq!(e.path, "fs.deny[0]");
    }

    // ---- Hosts ----

    #[test]
    fn exact_hosts_parse() {
        for h in [
            "api.example.com",
            "a-b.x.io",
            "x1.y2",
            "xn--bcher-kva.example",
        ] {
            assert!(host(h).is_ok(), "{h}");
        }
    }

    #[test]
    fn wildcard_as_the_whole_first_label_parses() {
        assert!(host("*.x.com").is_ok());
        assert!(host("*.a.x.com").is_ok());
    }

    #[test]
    fn wildcard_anywhere_else_is_refused() {
        for h in [
            "a.*.x.com",
            "*x.com",
            "x.*",
            "*",
            "*.",
            "**.x.com",
            "*.*.x.com",
        ] {
            let e = host(h).expect_err(h);
            assert_eq!(e.path, "net.allow[0].host", "{h}");
        }
    }

    #[test]
    fn upper_case_and_non_ascii_hosts_are_refused() {
        assert_refused(
            &host("Example.com").unwrap_err(),
            "net.allow[0].host",
            "lower case",
        );
        assert_refused(
            &host("bücher.example").unwrap_err(),
            "net.allow[0].host",
            "ASCII",
        );
    }

    #[test]
    fn host_labels_hold_only_letters_digits_and_hyphens() {
        for h in ["a_b.com", "a b.com", "a.com:443", "a/b.com"] {
            assert!(host(h).is_err(), "{h}");
        }
        assert!(host("-a.com").is_err());
        assert!(host("a-.com").is_err());
        assert!(host("a.-com").is_err());
    }

    #[test]
    fn host_labels_are_1_to_63_bytes() {
        let ok = format!("{}.com", "a".repeat(63));
        assert!(host(&ok).is_ok());
        let long = format!("{}.com", "a".repeat(64));
        assert_refused(&host(&long).unwrap_err(), "net.allow[0].host", "63");
        assert!(host("a..com").is_err());
        assert!(host(".a.com").is_err());
        assert!(host("a.com.").is_err());
    }

    #[test]
    fn host_length_limit_is_253_bytes() {
        // Four labels of 61 bytes and the dots make 247; add six.
        let base = vec!["a".repeat(61); 4].join(".");
        let at_limit = format!("{base}.bbbbb");
        assert_eq!(at_limit.len(), 253);
        assert!(host(&at_limit).is_ok());
        let over = format!("{base}.bbbbbb");
        assert_refused(&host(&over).unwrap_err(), "net.allow[0].host", "253");
    }

    #[test]
    fn host_needs_at_least_two_labels() {
        assert!(host("x.com").is_ok());
        assert_refused(
            &host("localhost").unwrap_err(),
            "net.allow[0].host",
            "two labels",
        );
        assert!(host("").is_err());
    }

    #[test]
    fn hosts_under_invalid_are_refused() {
        for h in ["*.invalid", "a.invalid", "*.a.invalid"] {
            assert_refused(&host(h).expect_err(h), "net.allow[0].host", "RFC 6761");
        }
        for h in ["invalid.com", "*.invalid.com", "a.notinvalid"] {
            assert!(host(h).is_ok(), "{h}");
        }
    }

    #[test]
    fn ip_addresses_in_any_form_are_refused() {
        for h in [
            "127.0.0.1",
            "::1",
            "[::1]",
            "0x7f.1",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "10.0.0.1.",
            "::ffff:127.0.0.1",
            "[::ffff:7f00:1]",
            "169.254.169.254",
            "fe80::1",
            "a.b.0x",
        ] {
            assert_refused(&host(h).expect_err(h), "net.allow[0].host", "IP address");
        }
    }

    #[test]
    fn digits_inside_a_name_are_not_an_ip_address() {
        assert!(host("1.2.3.example").is_ok());
        assert!(host("0x7f.example").is_ok());
        assert!(host("123abc.com").is_ok());
    }

    // ---- Ports ----

    #[test]
    fn ports_1_to_65535_parse() {
        for p in [1, 443, 65535] {
            let l = rule(json!({ "host": "a.com", "port": p })).unwrap();
            assert_eq!(l.net.unwrap().allow.unwrap()[0].port, Some(p));
        }
        let l = host("a.com").unwrap();
        assert_eq!(
            l.net.unwrap().allow.unwrap()[0].port,
            None,
            "443 is applied at resolve time"
        );
    }

    #[test]
    fn port_0_and_above_65535_are_refused() {
        let e = rule(json!({ "host": "a.com", "port": 0 })).unwrap_err();
        assert_refused(&e, "net.allow[0].port", "65535");
        assert!(rule(json!({ "host": "a.com", "port": 65536 })).is_err());
        assert!(rule(json!({ "host": "a.com", "port": -1 })).is_err());
    }

    // ---- Methods ----

    #[test]
    fn every_listed_method_parses() {
        let all = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
        assert!(rule(json!({ "host": "a.com", "methods": all })).is_ok());
    }

    #[test]
    fn unknown_lower_case_and_repeated_methods_are_refused() {
        let e = rule(json!({ "host": "a.com", "methods": ["GET", "get"] })).unwrap_err();
        assert_refused(&e, "net.allow[0].methods[1]", "upper case");
        let e = rule(json!({ "host": "a.com", "methods": ["TRACE"] })).unwrap_err();
        assert_refused(&e, "net.allow[0].methods[0]", "GET");
        let e = rule(json!({ "host": "a.com", "methods": ["GET", "PUT", "GET"] })).unwrap_err();
        assert_refused(&e, "net.allow[0].methods[2]", "repeat");
    }

    // ---- pathPrefix ----

    #[test]
    fn path_prefix_parses() {
        for p in [
            "/",
            "/v1/messages",
            "/a-b_c~d/e.json",
            "/repo.git/git-upload-pack",
        ] {
            assert!(
                rule(json!({ "host": "a.com", "pathPrefix": p })).is_ok(),
                "{p}"
            );
        }
    }

    #[test]
    fn path_prefix_must_start_with_a_slash() {
        let e = rule(json!({ "host": "a.com", "pathPrefix": "v1" })).unwrap_err();
        assert_refused(&e, "net.allow[0].pathPrefix", "/");
        assert!(rule(json!({ "host": "a.com", "pathPrefix": "" })).is_err());
    }

    #[test]
    fn path_prefix_refuses_space_query_fragment_percent_and_non_printable() {
        for p in ["/a b", "/a?b", "/a#b", "/a%2e", "/a\tb", "/a\u{7f}", "/é"] {
            let e = rule(json!({ "host": "a.com", "pathPrefix": p })).expect_err(p);
            assert_eq!(e.path, "net.allow[0].pathPrefix", "{p}");
        }
    }

    #[test]
    fn path_prefix_refuses_dot_and_dot_dot_segments() {
        for p in ["/a/../b", "/a/./b", "/..", "/a/.", "/."] {
            let e = rule(json!({ "host": "a.com", "pathPrefix": p })).expect_err(p);
            assert_eq!(e.path, "net.allow[0].pathPrefix", "{p}");
        }
        assert!(rule(json!({ "host": "a.com", "pathPrefix": "/a/.b/..c" })).is_ok());
    }

    #[test]
    fn path_prefix_length_limit_is_1024_bytes() {
        let at_limit = format!("/{}", "a".repeat(1023));
        assert!(rule(json!({ "host": "a.com", "pathPrefix": at_limit })).is_ok());
        let over = format!("/{}", "a".repeat(1024));
        let e = rule(json!({ "host": "a.com", "pathPrefix": over })).unwrap_err();
        assert_refused(&e, "net.allow[0].pathPrefix", "1024");
    }

    // ---- Numbers ----

    #[test]
    fn numbers_at_their_floor_parse() {
        let l = layer(json!({
            "resources": { "cpus": 1, "memoryMb": 64, "diskMb": 64, "pids": 8 },
            "time": { "idleMs": 1, "maxMs": 1, "execMaxMs": 1 }
        }));
        assert!(l.is_ok(), "{l:?}");
    }

    #[test]
    fn numbers_below_their_floor_are_refused() {
        for (section, field, value) in [
            ("resources", "cpus", 0),
            ("resources", "memoryMb", 63),
            ("resources", "diskMb", 63),
            ("resources", "pids", 7),
            ("time", "idleMs", 0),
            ("time", "maxMs", 0),
            ("time", "execMaxMs", 0),
        ] {
            let e = layer_err(json!({ section: { field: value } }));
            assert_refused(&e, &format!("{section}.{field}"), "at least");
        }
    }

    #[test]
    fn exec_max_ms_of_500_parses_and_0_is_refused() {
        let l = layer(json!({ "time": { "execMaxMs": 500 } })).unwrap();
        assert_eq!(l.time.unwrap().exec_max_ms, Some(500));
        let e = layer_err(json!({ "time": { "execMaxMs": 0 } }));
        assert_refused(&e, "time.execMaxMs", "at least 1");
    }

    #[test]
    fn policy_numbers_are_checked_too() {
        let mut v = full();
        v["resources"]["pids"] = json!(0);
        let e = Policy::parse(&v.to_string()).unwrap_err();
        assert_eq!(e.path, "resources.pids");
    }

    // ---- Counts ----

    #[test]
    fn net_rule_limit_is_64() {
        let rules: Vec<Value> = (0..64)
            .map(|i| json!({ "host": format!("h{i}.com") }))
            .collect();
        assert!(layer(json!({ "net": { "allow": rules } })).is_ok());
        let rules: Vec<Value> = (0..65)
            .map(|i| json!({ "host": format!("h{i}.com") }))
            .collect();
        assert_refused(
            &layer_err(json!({ "net": { "allow": rules } })),
            "net.allow",
            "64",
        );
    }

    #[test]
    fn secret_limit_is_64() {
        let ids: Vec<String> = (0..64).map(|i| format!("g{i}")).collect();
        assert!(layer(json!({ "secrets": ids })).is_ok());
        let ids: Vec<String> = (0..65).map(|i| format!("g{i}")).collect();
        assert_refused(&layer_err(json!({ "secrets": ids })), "secrets", "64");
    }

    #[test]
    fn a_later_bad_rule_is_named_by_its_index() {
        let e = layer_err(json!({ "net": { "allow": [
            { "host": "a.com" },
            { "host": "b.com", "pathPrefix": "/x?y" }
        ] } }));
        assert_eq!(e.path, "net.allow[1].pathPrefix");
    }
}

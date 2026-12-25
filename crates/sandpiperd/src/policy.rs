//! The pool and template layers of a machine's policy (DESIGN.md §7.1).
//!
//! The pool layer is the top of the stack. It is the operator's
//! `--pool-policy` file, which may only narrow the host ceiling, or else the
//! host ceiling with no network. The template layer is an optional file
//! beside the template's image. Both files are JSON in the shape of §7 (D1).

use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;

use sandpiper_policy::{Egress, Fs, Layer, Net, Policy, Resources, Time, Widening, check};

use crate::machines::Error;

/// Each machine's disk, in MiB. The ceiling only: D11 refuses a template
/// image larger than the resolved `diskMb`.
const DISK_MB: u32 = 4096;
/// Processes in one machine. The guest enforces it (§7.2).
const PIDS: u32 = 1024;

/// The most the host allows (§7.1), from the host agent's flags: any read,
/// writes under `/tmp` and `/work`, an empty allowlist, and the host's
/// resource and time limits.
pub fn host_ceiling(
    cpus: u8,
    mem_mib: u32,
    idle: Duration,
    max: Duration,
    exec_max: Duration,
) -> Policy {
    Policy {
        fs: Fs {
            read: vec!["/".into()],
            write: vec!["/tmp".into(), "/work".into()],
            deny: vec![],
        },
        net: Net {
            egress: Egress::Allowlist,
            allow: vec![],
            expose: false,
        },
        secrets: vec![],
        resources: Resources {
            cpus: cpus.into(),
            memory_mb: mem_mib,
            disk_mb: DISK_MB,
            pids: PIDS,
        },
        time: Time {
            idle_ms: millis(idle),
            max_ms: millis(max),
            exec_max_ms: millis(exec_max),
        },
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The pool policy: the operator's `--pool-policy` file, a complete policy
/// (D1) that must narrow `ceiling`; or else `ceiling` with `net.egress:
/// none`, so no machine has a network until M2 part 2.
pub fn pool_policy(file: Option<&Path>, ceiling: &Policy) -> io::Result<Policy> {
    let Some(file) = file else {
        let mut pool = ceiling.clone();
        pool.net.egress = Egress::None;
        return Ok(pool);
    };
    let fail = |e: &dyn std::fmt::Display| io::Error::other(format!("{}: {e}", file.display()));
    let text = fs::read_to_string(file).map_err(|e| fail(&e))?;
    let pool = Policy::parse(&text).map_err(|e| fail(&e))?;
    within_ceiling(&pool, ceiling).map_err(|w| fail(&format!("widens the host ceiling: {w}")))?;
    Ok(pool)
}

/// Checks `pool` against `ceiling` on every field but `net.allow`. The
/// host has no list of public hosts, so the operator's pool file is the
/// top of the stack, and the ceiling, for `net.allow`.
fn within_ceiling(pool: &Policy, ceiling: &Policy) -> Result<(), Widening> {
    let mut ceiling = ceiling.clone();
    ceiling.net.allow = pool.net.allow.clone();
    check(&Layer::from(pool), &ceiling)
}

/// The template layer (D1): `<state>/templates/<name>.policy.json`, or an
/// empty layer when the template has none. A file that does not parse
/// fails the create with 500; it is never skipped. The caller checks
/// `name` first, as `Manager::template_image` does.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "Manager::create reads it from M2 part 1 task 4")
)]
pub fn template_layer(state: &Path, name: &str) -> Result<Layer, Error> {
    let file = format!("{name}.policy.json");
    let text = match fs::read_to_string(state.join("templates").join(&file)) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Layer::default()),
        Err(e) => {
            return Err(Error::new(
                500,
                format!("cannot read template policy {file}: {e}"),
            ));
        }
    };
    Layer::parse(&text)
        .map_err(|e| Error::new(500, format!("template policy {file} does not parse: {e}")))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::*;

    fn ceiling() -> Policy {
        host_ceiling(
            2,
            1024,
            Duration::from_secs(15 * 60),
            Duration::from_secs(4 * 3600),
            Duration::from_secs(3600),
        )
    }

    /// A fresh directory with `templates/` in it, removed when dropped.
    struct TempState(PathBuf);

    impl TempState {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("sandpiperd-test-{}", crate::ids::random_hex(8)));
            fs::create_dir_all(dir.join("templates")).unwrap();
            Self(dir)
        }

        fn write(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, text).unwrap();
            path
        }
    }

    impl Drop for TempState {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A pool file within [`ceiling`], with `patch` merged over its top
    /// level.
    fn pool_file(patch: Value) -> String {
        let mut pool = json!({
            "fs": { "read": ["/usr", "/work"], "write": ["/work"], "deny": ["/work/keys"] },
            "net": { "egress": "none", "allow": [], "expose": false },
            "secrets": [],
            "resources": { "cpus": 1, "memoryMb": 512, "diskMb": 2048, "pids": 256 },
            "time": { "idleMs": 60000, "maxMs": 3600000, "execMaxMs": 600000 }
        });
        for (k, v) in patch.as_object().unwrap() {
            pool[k] = v.clone();
        }
        pool.to_string()
    }

    #[test]
    fn host_ceiling_round_trips_through_parse() {
        let ceiling = ceiling();
        let text = serde_json::to_string(&ceiling).unwrap();
        assert_eq!(Policy::parse(&text).unwrap(), ceiling);
        assert_eq!(
            serde_json::to_value(&ceiling).unwrap(),
            json!({
                "fs": { "read": ["/"], "write": ["/tmp", "/work"], "deny": [] },
                "net": { "egress": "allowlist", "allow": [], "expose": false },
                "secrets": [],
                "resources": { "cpus": 2, "memoryMb": 1024, "diskMb": 4096, "pids": 1024 },
                "time": { "idleMs": 900000, "maxMs": 14400000, "execMaxMs": 3600000 }
            })
        );
    }

    #[test]
    fn no_pool_file_gives_the_ceiling_with_no_network() {
        let mut want = ceiling();
        want.net.egress = Egress::None;
        assert_eq!(pool_policy(None, &ceiling()).unwrap(), want);
    }

    #[test]
    fn a_pool_file_within_the_ceiling_is_the_pool() {
        let state = TempState::new();
        let text = pool_file(json!({}));
        let path = state.write("pool.json", &text);
        let pool = pool_policy(Some(&path), &ceiling()).unwrap();
        assert_eq!(pool, Policy::parse(&text).unwrap());
    }

    #[test]
    fn a_pool_file_that_widens_the_ceiling_is_refused() {
        let state = TempState::new();
        for (patch, field) in [
            (
                json!({ "fs": { "read": ["/"], "write": ["/etc"], "deny": [] } }),
                "fs.write[0]",
            ),
            (
                json!({ "net": { "egress": "none", "allow": [], "expose": true } }),
                "net.expose",
            ),
            (json!({ "secrets": ["g1"] }), "secrets[0]"),
            (
                json!({ "resources": { "cpus": 3, "memoryMb": 512, "diskMb": 2048, "pids": 256 } }),
                "resources.cpus",
            ),
            (
                json!({ "time": { "idleMs": 60000, "maxMs": 14400001, "execMaxMs": 600000 } }),
                "time.maxMs",
            ),
        ] {
            let path = state.write("pool.json", &pool_file(patch.clone()));
            let e = pool_policy(Some(&path), &ceiling())
                .expect_err(&format!("{patch} should widen {field}"))
                .to_string();
            assert!(e.contains("widens the host ceiling"), "{e}");
            assert!(e.contains(&format!("{field}: ")), "{e}");
        }
    }

    /// The host has no list of public hosts, so the pool file is the
    /// ceiling for `net.allow`.
    #[test]
    fn a_pool_file_with_net_allow_rules_is_accepted() {
        let state = TempState::new();
        let text = pool_file(json!({
            "net": {
                "egress": "allowlist",
                "allow": [
                    { "host": "*.example.com" },
                    { "host": "api.example.org", "port": 8443, "methods": ["GET"], "pathPrefix": "/v1" }
                ],
                "expose": false
            }
        }));
        let path = state.write("pool.json", &text);
        let pool = pool_policy(Some(&path), &ceiling()).unwrap();
        assert_eq!(pool, Policy::parse(&text).unwrap());
    }

    #[test]
    fn a_pool_file_that_does_not_parse_is_refused() {
        let state = TempState::new();
        let path = state.write("pool.json", "");
        let e = pool_policy(Some(&path), &ceiling())
            .unwrap_err()
            .to_string();
        assert!(e.contains("EOF while parsing"), "{e}");
        let missing = state.0.join("missing.json");
        assert!(pool_policy(Some(&missing), &ceiling()).is_err());
    }

    #[test]
    fn a_missing_template_file_gives_an_empty_layer() {
        let state = TempState::new();
        assert_eq!(template_layer(&state.0, "node").unwrap(), Layer::default());
    }

    #[test]
    fn a_template_file_is_the_template_layer() {
        let state = TempState::new();
        let text =
            json!({ "fs": { "write": ["/work"] }, "resources": { "pids": 128 } }).to_string();
        state.write("templates/node.policy.json", &text);
        assert_eq!(
            template_layer(&state.0, "node").unwrap(),
            Layer::parse(&text).unwrap()
        );
    }

    #[test]
    fn a_bad_template_file_fails_with_500_and_the_parse_error() {
        let state = TempState::new();
        state.write(
            "templates/node.policy.json",
            r#"{ "fs": { "write": ["work"] } }"#,
        );
        let e = template_layer(&state.0, "node").unwrap_err();
        assert_eq!(e.status, 500);
        assert!(e.message.contains("node.policy.json"), "{}", e.message);
        assert!(
            e.message.contains("fs.write[0]: must be an absolute path"),
            "{}",
            e.message
        );
    }
}

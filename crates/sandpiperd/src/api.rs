//! The HTTP API (DESIGN.md §6, the M1 part). JSON in; JSON or NDJSON
//! event streams out. Every route but `/v1/health` needs the bearer token.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Json, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sandpiper_policy::{Layer, NetLayer, ResourcesLayer, TimeLayer};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::wrappers::ReceiverStream;

use crate::events::{Event, Log, follow};
use crate::ids;
use crate::machines::{self, CreateRequest, ExecArgs, Manager};

/// Largest request body: an exec's stdin travels inside it.
const MAX_BODY: usize = 16 << 20;
/// Largest `metadata` a machine may carry, as JSON text.
const MAX_METADATA: usize = 4096;

pub struct App {
    pub mgr: Arc<Manager>,
    pub log: Arc<Log>,
    pub token: String,
}

pub fn router(app: Arc<App>) -> Router {
    let v1 = Router::new()
        .route("/v1/machines", post(create))
        .route("/v1/machines/{id}", get(info).delete(destroy))
        .route("/v1/machines/{id}/exec", post(exec))
        .route("/v1/events", get(events))
        .layer(middleware::from_fn_with_state(Arc::clone(&app), auth))
        .layer(DefaultBodyLimit::max(MAX_BODY));
    Router::new()
        .route(
            "/v1/health",
            get(async |State(app): State<Arc<App>>| Json(app.mgr.health())),
        )
        .merge(v1)
        .with_state(app)
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

impl From<machines::Error> for ApiError {
    fn from(e: machines::Error) -> Self {
        Self(
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            e.message,
        )
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

async fn auth(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq(given.as_bytes(), app.token.as_bytes()) {
        return ApiError(
            StatusCode::UNAUTHORIZED,
            "missing or wrong bearer token".into(),
        )
        .into_response();
    }
    next.run(req).await
}

/// Compare without a timing difference that depends on where they differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn machine_id(id: &str) -> Result<(), ApiError> {
    if ids::is_id(id, "m") {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no machine {id:?}"),
        ))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateBody {
    template: String,
    /// The short form of `policy.time.idleMs` and `maxMs` (D12).
    ttl: Option<Ttl>,
    /// The machine layer of the policy (§7.1).
    policy: Option<Value>,
    metadata: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ttl {
    idle_ms: Option<u64>,
    max_ms: Option<u64>,
}

/// The machine layer of a create (§7.1): `policy`, with `ttl` as the short
/// form of its `time.idleMs` and `time.maxMs` (D12).
fn machine_layer(policy: Option<Value>, ttl: Option<Ttl>) -> Result<Layer, ApiError> {
    let mut layer = match policy {
        Some(p) => Layer::parse(&p.to_string()).map_err(|e| bad(format!("policy: {e}")))?,
        None => Layer::default(),
    };
    if let Some(ttl) = ttl {
        let time = layer.time.get_or_insert_default();
        if time.idle_ms.is_some() || time.max_ms.is_some() {
            return Err(bad("give ttl or policy.time, not both"));
        }
        // The same floor as `time` in a policy.
        for (field, ms) in [("idleMs", ttl.idle_ms), ("maxMs", ttl.max_ms)] {
            if ms == Some(0) {
                return Err(bad(format!("ttl.{field}: must be at least 1, not 0")));
            }
        }
        time.idle_ms = ttl.idle_ms;
        time.max_ms = ttl.max_ms;
    }
    Ok(layer)
}

async fn create(
    State(app): State<Arc<App>>,
    Json(body): Json<CreateBody>,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(m) = &body.metadata
        && m.to_string().len() > MAX_METADATA
    {
        return Err(bad(format!("metadata is over {MAX_METADATA} bytes")));
    }
    let req = CreateRequest {
        policy: machine_layer(body.policy, body.ttl)?,
        template: body.template,
        metadata: body.metadata,
    };
    let mgr = Arc::clone(&app.mgr);
    let info = blocking(move || Ok(mgr.create(req)?)).await?;
    Ok((StatusCode::CREATED, Json(info)))
}

async fn info(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    machine_id(&id)?;
    let mgr = Arc::clone(&app.mgr);
    Ok(Json(blocking(move || Ok(mgr.info(&id)?)).await?))
}

async fn destroy(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    machine_id(&id)?;
    let mgr = Arc::clone(&app.mgr);
    blocking(move || Ok(mgr.destroy(&id)?)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExecBody {
    cmd: Vec<String>,
    cwd: Option<String>,
    env: Option<BTreeMap<String, String>>,
    /// UTF-8 text for the command's stdin.
    stdin: Option<String>,
    /// Bytes for the command's stdin, base64. Not with `stdin`.
    stdin_base64: Option<String>,
    /// The short form of `policy.time.execMaxMs` (D12).
    timeout_ms: Option<u64>,
    /// The exec layer of the policy (§7.1).
    policy: Option<Value>,
}

/// The exec layer of an exec (§7.1): `policy`, with `timeoutMs` as the
/// short form of its `time.execMaxMs` (D12). It may narrow only what D3
/// lists: `fs`, `resources.pids`, `time.execMaxMs` and `net.egress`.
fn exec_layer(policy: Option<Value>, timeout_ms: Option<u64>) -> Result<Layer, ApiError> {
    let mut layer = match policy {
        Some(p) => Layer::parse(&p.to_string()).map_err(|e| bad(format!("policy: {e}")))?,
        None => Layer::default(),
    };
    if let Some(field) = machine_only_field(&layer) {
        return Err(bad(format!(
            "{field} cannot be narrowed per exec; egress and resources belong to the machine (§7.2)"
        )));
    }
    if let Some(ms) = timeout_ms {
        let time = layer.time.get_or_insert_default();
        if time.exec_max_ms.is_some() {
            return Err(bad("give timeoutMs or policy.time.execMaxMs, not both"));
        }
        // The same floor as `time` in a policy.
        if ms == 0 {
            return Err(bad("timeoutMs: must be at least 1, not 0"));
        }
        time.exec_max_ms = Some(ms);
    }
    Ok(layer)
}

/// The first field of `layer` that only a machine may narrow (D3, §7.2),
/// if it gives one. The proxy cannot tell two execs apart, so a narrower
/// rule per exec could not be kept.
fn machine_only_field(layer: &Layer) -> Option<&'static str> {
    // Taken apart field by field, so a new field fails to compile here
    // until it is sorted into one side or the other.
    let Layer {
        fs: _,
        net,
        secrets,
        resources,
        time,
    } = layer;
    let NetLayer {
        egress: _,
        allow,
        expose,
    } = net.clone().unwrap_or_default();
    let ResourcesLayer {
        cpus,
        memory_mb,
        disk_mb,
        pids: _,
    } = resources.clone().unwrap_or_default();
    let TimeLayer {
        idle_ms,
        max_ms,
        exec_max_ms: _,
    } = time.clone().unwrap_or_default();
    [
        ("net.allow", allow.is_some()),
        ("net.expose", expose.is_some()),
        ("secrets", secrets.is_some()),
        ("resources.cpus", cpus.is_some()),
        ("resources.memoryMb", memory_mb.is_some()),
        ("resources.diskMb", disk_mb.is_some()),
        ("time.idleMs", idle_ms.is_some()),
        ("time.maxMs", max_ms.is_some()),
    ]
    .into_iter()
    .find_map(|(field, given)| given.then_some(field))
}

fn exec_args(body: ExecBody) -> Result<ExecArgs, ApiError> {
    let stdin = match (body.stdin, body.stdin_base64) {
        (Some(_), Some(_)) => return Err(bad("give stdin or stdinBase64, not both")),
        (Some(s), None) => s.into_bytes(),
        (None, Some(b)) => B64
            .decode(b)
            .map_err(|e| bad(format!("stdinBase64: {e}")))?,
        (None, None) => Vec::new(),
    };
    let env = body.env.unwrap_or_default();
    for (k, v) in &env {
        if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
            return Err(bad(format!("bad environment variable {k:?}")));
        }
    }
    if body.cmd.iter().any(|a| a.contains('\0'))
        || body.cwd.as_ref().is_some_and(|c| c.contains('\0'))
    {
        return Err(bad("cmd and cwd must not contain NUL"));
    }
    Ok(ExecArgs {
        cmd: body.cmd,
        env: env.into_iter().collect(),
        cwd: body.cwd,
        stdin,
        policy: exec_layer(body.policy, body.timeout_ms)?,
    })
}

fn ndjson(
    rx: tokio::sync::mpsc::Receiver<Result<axum::body::Bytes, std::convert::Infallible>>,
) -> Response {
    (
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        Body::from_stream(ReceiverStream::new(rx)),
    )
        .into_response()
}

/// Run a command. The response streams the exec's events as NDJSON and
/// ends with `exec.exited`, `exec.timedout` or `exec.failed`. If the client
/// goes, the exec goes on; `/v1/events` replays it.
async fn exec(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    Json(body): Json<ExecBody>,
) -> Result<Response, ApiError> {
    machine_id(&id)?;
    let args = exec_args(body)?;
    let mgr = Arc::clone(&app.mgr);
    let id2 = id.clone();
    let (exec, seq, plan, args) = blocking(move || {
        let (exec, seq, plan) = mgr.begin_exec(&id2, &args)?;
        Ok((exec, seq, plan, args))
    })
    .await?;
    let (mgr, id2, exec2) = (Arc::clone(&app.mgr), id.clone(), exec.clone());
    tokio::task::spawn_blocking(move || mgr.run_exec(&id2, &exec2, args, plan));
    let mine = move |e: &Event| e.str("exec") == Some(exec.as_str());
    let mine2 = mine.clone();
    // The machine's end goes out too, so a client can tell it from a
    // dropped connection.
    let keep = move |e: &Event| mine(e) || e.kind == "machine.destroyed";
    Ok(ndjson(follow(
        Arc::clone(&app.log),
        id,
        seq,
        keep,
        move |e| {
            e.kind == "machine.destroyed"
                || (mine2(e)
                    && matches!(
                        e.kind.as_str(),
                        "exec.exited" | "exec.timedout" | "exec.failed"
                    ))
        },
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventsQuery {
    machine: String,
    from: Option<u64>,
}

/// A machine's events from `from` on, then live, ending after
/// `machine.destroyed`.
async fn events(
    State(app): State<Arc<App>>,
    Query(q): Query<EventsQuery>,
) -> Result<Response, ApiError> {
    machine_id(&q.machine)?;
    let (log, m) = (Arc::clone(&app.log), q.machine.clone());
    let known = blocking(move || Ok(!log.read(&m, 1, 1)?.is_empty())).await?;
    if !known {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no machine {}", q.machine),
        ));
    }
    Ok(ndjson(follow(
        Arc::clone(&app.log),
        q.machine,
        q.from.unwrap_or(1),
        |_| true,
        |e| e.kind == "machine.destroyed",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_compare() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    fn body(v: Value) -> ExecBody {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn exec_args_are_checked() {
        let a = exec_args(body(json!({"cmd": ["cat"], "stdinBase64": "aGk="}))).unwrap();
        assert_eq!(a.stdin, b"hi");
        assert!(
            exec_args(body(
                json!({"cmd": ["cat"], "stdin": "a", "stdinBase64": "YQ=="})
            ))
            .is_err()
        );
        assert!(exec_args(body(json!({"cmd": ["env"], "env": {"A=B": "c"}}))).is_err());
        assert!(exec_args(body(json!({"cmd": ["env"], "env": {"": "c"}}))).is_err());
        assert!(exec_args(body(json!({"cmd": ["a\u{0}b"]}))).is_err());
        assert!(serde_json::from_value::<ExecBody>(json!({"cmd": [], "shell": true})).is_err());
    }

    /// The exec layer of an exec body.
    fn exec_layer_of(v: Value) -> Result<Layer, ApiError> {
        exec_args(body(v)).map(|a| a.policy)
    }

    #[test]
    fn an_exec_layer_may_hold_only_what_d3_lists() {
        let l = exec_layer_of(json!({
            "cmd": ["true"],
            "policy": {
                "fs": { "read": ["/usr"], "write": ["/work"], "deny": ["/work/keys"] },
                "net": { "egress": "none" },
                "resources": { "pids": 64 },
                "time": { "execMaxMs": 500 }
            }
        }))
        .unwrap();
        assert_eq!(l.resources.and_then(|r| r.pids), Some(64));
        assert_eq!(
            exec_layer_of(json!({"cmd": ["true"]})).unwrap(),
            Layer::default()
        );
        for (field, policy) in [
            ("net.allow", json!({ "net": { "allow": [] } })),
            ("net.expose", json!({ "net": { "expose": false } })),
            ("secrets", json!({ "secrets": [] })),
            ("resources.cpus", json!({ "resources": { "cpus": 1 } })),
            (
                "resources.memoryMb",
                json!({ "resources": { "memoryMb": 256 } }),
            ),
            (
                "resources.diskMb",
                json!({ "resources": { "diskMb": 256 } }),
            ),
            ("time.idleMs", json!({ "time": { "idleMs": 1500 } })),
            ("time.maxMs", json!({ "time": { "maxMs": 2500 } })),
        ] {
            let e = refused(exec_layer_of(json!({"cmd": ["true"], "policy": policy})));
            assert_eq!(
                e,
                format!(
                    "{field} cannot be narrowed per exec; egress and resources belong to the machine (§7.2)"
                )
            );
        }
    }

    #[test]
    fn timeout_ms_is_the_short_form_of_exec_max_ms() {
        let l = exec_layer_of(json!({
            "cmd": ["true"],
            "timeoutMs": 500,
            "policy": { "resources": { "pids": 64 } }
        }))
        .unwrap();
        assert_eq!(l.time.and_then(|t| t.exec_max_ms), Some(500));
        let e = refused(exec_layer_of(json!({"cmd": ["true"], "timeoutMs": 0})));
        assert!(e.contains("must be at least 1"), "{e}");
    }

    #[test]
    fn timeout_ms_and_policy_exec_max_ms_together_are_refused() {
        let e = refused(exec_layer_of(json!({
            "cmd": ["true"],
            "timeoutMs": 500,
            "policy": { "time": { "execMaxMs": 500 } }
        })));
        assert_eq!(e, "give timeoutMs or policy.time.execMaxMs, not both");
    }

    #[test]
    fn an_exec_policy_that_does_not_parse_is_refused_with_its_message() {
        let e = refused(exec_layer_of(json!({
            "cmd": ["true"],
            "policy": { "fs": { "read": ["usr"] } }
        })));
        assert!(e.starts_with("policy: "), "{e}");
        assert!(e.contains("fs.read[0]: must be an absolute path"), "{e}");
    }

    /// The machine layer of a create body.
    fn layer(v: Value) -> Result<Layer, ApiError> {
        let b: CreateBody = serde_json::from_value(v).unwrap();
        machine_layer(b.policy, b.ttl)
    }

    fn refused(r: Result<Layer, ApiError>) -> String {
        let e = r.expect_err("should be refused");
        assert_eq!(e.0, StatusCode::BAD_REQUEST, "{}", e.1);
        e.1
    }

    #[test]
    fn ttl_is_the_short_form_of_policy_time() {
        let l = layer(json!({
            "template": "base",
            "ttl": { "idleMs": 1500, "maxMs": 2500 },
            "policy": { "time": { "execMaxMs": 500 }, "resources": { "cpus": 1 } }
        }))
        .unwrap();
        let want = Layer::parse(
            &json!({
                "time": { "idleMs": 1500, "maxMs": 2500, "execMaxMs": 500 },
                "resources": { "cpus": 1 }
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(l, want);
        assert_eq!(
            layer(json!({"template": "base"})).unwrap(),
            Layer::default()
        );
    }

    #[test]
    fn ttl_and_policy_time_together_are_refused() {
        for (ttl, time) in [
            (json!({ "idleMs": 1500 }), json!({ "idleMs": 1500 })),
            (json!({ "idleMs": 1500 }), json!({ "maxMs": 2500 })),
            (json!({ "maxMs": 2500 }), json!({ "idleMs": 1500 })),
            (json!({}), json!({ "maxMs": 2500 })),
        ] {
            let body = json!({ "template": "base", "ttl": ttl, "policy": { "time": time } });
            assert_eq!(
                refused(layer(body)),
                "give ttl or policy.time, not both",
                "{ttl} with {time}"
            );
        }
    }

    #[test]
    fn a_zero_ttl_is_refused() {
        for ttl in [json!({ "idleMs": 0 }), json!({ "maxMs": 0 })] {
            let e = refused(layer(json!({ "template": "base", "ttl": ttl })));
            assert!(e.contains("must be at least 1"), "{e}");
        }
    }

    #[test]
    fn a_policy_that_does_not_parse_is_refused_with_its_message() {
        let e = refused(layer(json!({
            "template": "base",
            "policy": { "fs": { "write": ["work"] } }
        })));
        assert!(e.contains("fs.write[0]: must be an absolute path"), "{e}");
        let e = refused(layer(
            json!({ "template": "base", "policy": { "net": { "egress": "open" } } }),
        ));
        assert!(e.starts_with("policy: "), "{e}");
    }
}

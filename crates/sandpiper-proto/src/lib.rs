//! Wire protocol between the host and the guest agent (DESIGN.md §4.4).
//!
//! A frame is a big-endian `u32` length, then one type byte, then the
//! payload. The length counts the type byte and the payload. Frames are
//! capped at [`MAX_FRAME`] so a hostile guest cannot make the host allocate
//! without bound.
//!
//! One connection carries one exchange:
//!
//! ```text
//! guest → host   Ready(version)
//! host  → guest  Exec(request)                    request carries its Confine
//! host  → guest  Stdin(bytes)*  Stdin(empty)      empty = end of input
//! guest → host   Stdout(bytes)* Stderr(bytes)*    interleaved
//! guest → host   Error(text)?                     only if the command could not start
//! guest → host   Exit(status)
//! ```

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// The vsock port the guest agent listens on.
pub const GUEST_PORT: u32 = 1024;

/// Bumped whenever a frame's meaning changes. Version 2: every `Exec`
/// carries its [`Confine`].
pub const PROTOCOL_VERSION: u16 = 2;

/// Largest payload a frame may carry, in bytes.
pub const MAX_FRAME: usize = 1 << 20;

/// Default cap on each output stream of one exec, in bytes.
pub const DEFAULT_OUTPUT_CAP: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub cwd: Option<String>,
    /// The guest kills the command's process group after this long and
    /// marks its `Exit` as timed out. The host keeps its own, later limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Required, with no default: a request without one does not decode,
    /// so the guest never runs an exec unconfined.
    pub confine: Confine,
}

/// The in-guest confinement of one exec (§4.4, §7.2), resolved by the host
/// from the policy stack (§7.1). Every field is required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confine {
    /// One to [`MAX_FS_LEVELS`] levels of the stack, top first. The guest
    /// applies the last one. Each level must lie within the one above it;
    /// the guest checks this again after resolving symlinks (§7.1). An
    /// empty chain, or a longer one, does not decode.
    #[serde(deserialize_with = "bounded_fs_chain")]
    pub fs_chain: Vec<Fs>,
    /// The `pids` limit of the machine's whole workload cgroup.
    pub pids_machine: u32,
    /// The `pids` limit of this exec's own cgroup.
    pub pids_exec: u32,
    /// Refuse internet sockets. True only when the exec narrows egress
    /// below the machine's.
    pub no_net: bool,
}

/// Most levels a [`Confine::fs_chain`] may hold.
pub const MAX_FS_LEVELS: usize = 4;

fn bounded_fs_chain<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Fs>, D::Error> {
    let chain = Vec::<Fs>::deserialize(d)?;
    if chain.is_empty() || chain.len() > MAX_FS_LEVELS {
        return Err(serde::de::Error::custom(format!(
            "fs_chain holds {} levels, not 1 to {MAX_FS_LEVELS}",
            chain.len()
        )));
    }
    Ok(chain)
}

/// One level's filesystem rules (§7): absolute path prefixes inside the
/// guest. `write` implies read; `deny` wins over both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fs {
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub deny: Vec<String>,
}

impl Confine {
    /// For development: read everything, write `/tmp` and `/work`, which
    /// is what an M1 exec could do.
    pub fn permissive() -> Self {
        Confine {
            fs_chain: vec![Fs {
                read: vec!["/".into()],
                write: vec!["/tmp".into(), "/work".into()],
                deny: Vec::new(),
            }],
            pids_machine: 1024,
            pids_exec: 1024,
            no_net: false,
        }
    }

    /// For the host's wall check, in place of the machine's policy: the probe
    /// reads what it inspects and writes nothing, and keeps its network so
    /// its canaries reach the wall they test. Both `pids` limits are
    /// `pids_machine`, the value the probe checks for. Nothing else can be
    /// changed.
    pub fn wall_probe(pids_machine: u32) -> Self {
        Confine {
            fs_chain: vec![Fs {
                read: vec!["/".into()],
                write: Vec::new(),
                deny: Vec::new(),
            }],
            pids_machine,
            pids_exec: pids_machine,
            no_net: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExitStatus {
    /// The process exit code, or 128 + signal number if it was killed.
    pub code: i32,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    /// The guest killed the command at its `timeout_ms`.
    pub timed_out: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Ready { version: u16 },
    Exec(ExecRequest),
    Stdin(Vec<u8>),
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(ExitStatus),
    Error(String),
}

const T_READY: u8 = 1;
const T_EXEC: u8 = 2;
const T_STDIN: u8 = 3;
const T_STDOUT: u8 = 4;
const T_STDERR: u8 = 5;
const T_EXIT: u8 = 6;
const T_ERROR: u8 = 7;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

impl Frame {
    /// The frame's type name, safe to log: it never includes guest data.
    pub fn kind(&self) -> &'static str {
        match self {
            Frame::Ready { .. } => "Ready",
            Frame::Exec(_) => "Exec",
            Frame::Stdin(_) => "Stdin",
            Frame::Stdout(_) => "Stdout",
            Frame::Stderr(_) => "Stderr",
            Frame::Exit(_) => "Exit",
            Frame::Error(_) => "Error",
        }
    }

    fn encode_payload(&self) -> io::Result<(u8, Vec<u8>)> {
        Ok(match self {
            Frame::Ready { version } => (T_READY, version.to_be_bytes().to_vec()),
            Frame::Exec(req) => (T_EXEC, serde_json::to_vec(req).map_err(io::Error::other)?),
            Frame::Stdin(b) => (T_STDIN, b.clone()),
            Frame::Stdout(b) => (T_STDOUT, b.clone()),
            Frame::Stderr(b) => (T_STDERR, b.clone()),
            Frame::Exit(s) => {
                let mut p = s.code.to_be_bytes().to_vec();
                p.push(
                    u8::from(s.stdout_truncated)
                        | (u8::from(s.stderr_truncated) << 1)
                        | (u8::from(s.timed_out) << 2),
                );
                (T_EXIT, p)
            }
            Frame::Error(msg) => (T_ERROR, msg.as_bytes().to_vec()),
        })
    }

    fn decode_payload(kind: u8, p: Vec<u8>) -> io::Result<Frame> {
        Ok(match kind {
            T_READY => {
                let b: [u8; 2] = p.try_into().map_err(|_| invalid("bad Ready payload"))?;
                Frame::Ready {
                    version: u16::from_be_bytes(b),
                }
            }
            T_EXEC => Frame::Exec(serde_json::from_slice(&p).map_err(|e| invalid(e.to_string()))?),
            T_STDIN => Frame::Stdin(p),
            T_STDOUT => Frame::Stdout(p),
            T_STDERR => Frame::Stderr(p),
            T_EXIT => {
                let b: [u8; 5] = p.try_into().map_err(|_| invalid("bad Exit payload"))?;
                Frame::Exit(ExitStatus {
                    code: i32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                    stdout_truncated: b[4] & 1 != 0,
                    stderr_truncated: b[4] & 2 != 0,
                    timed_out: b[4] & 4 != 0,
                })
            }
            T_ERROR => Frame::Error(String::from_utf8_lossy(&p).into_owned()),
            other => return Err(invalid(format!("unknown frame type {other}"))),
        })
    }
}

/// Write one frame. Fails without writing if the payload exceeds [`MAX_FRAME`].
pub fn write_frame<W: Write>(w: &mut W, frame: &Frame) -> io::Result<()> {
    let (kind, payload) = frame.encode_payload()?;
    if payload.len() > MAX_FRAME {
        return Err(invalid(format!(
            "frame payload of {} bytes exceeds the cap",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len() + 1).expect("bounded by MAX_FRAME");
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(&payload);
    w.write_all(&buf)?;
    w.flush()
}

/// Read one frame. Returns `Ok(None)` on a clean end of stream before a
/// frame starts; a stream that ends mid-frame is an error.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut len = [0u8; 4];
    loop {
        match r.read(&mut len[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            // Nothing consumed yet, so retrying cannot desync the stream.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    r.read_exact(&mut len[1..])?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len - 1 > MAX_FRAME {
        return Err(invalid(format!("frame length {len} out of range")));
    }
    let mut kind = [0u8; 1];
    r.read_exact(&mut kind)?;
    let mut payload = vec![0u8; len - 1];
    r.read_exact(&mut payload)?;
    Frame::decode_payload(kind[0], payload).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(f: Frame) {
        let mut buf = Vec::new();
        write_frame(&mut buf, &f).unwrap();
        let mut r = buf.as_slice();
        assert_eq!(read_frame(&mut r).unwrap(), Some(f));
        assert_eq!(read_frame(&mut r).unwrap(), None);
    }

    #[test]
    fn every_frame_round_trips() {
        round_trip(Frame::Ready {
            version: PROTOCOL_VERSION,
        });
        round_trip(Frame::Exec(ExecRequest {
            argv: vec!["echo".into(), "hello".into()],
            env: vec![("A".into(), "b".into())],
            cwd: Some("/work".into()),
            timeout_ms: Some(1500),
            confine: Confine::permissive(),
        }));
        round_trip(Frame::Stdin(b"in".to_vec()));
        round_trip(Frame::Stdin(Vec::new()));
        round_trip(Frame::Stdout(b"out".to_vec()));
        round_trip(Frame::Stderr(vec![0, 255]));
        round_trip(Frame::Exit(ExitStatus {
            code: -1,
            stdout_truncated: true,
            stderr_truncated: false,
            timed_out: true,
        }));
        round_trip(Frame::Error("no such file".into()));
    }

    #[test]
    fn rejects_oversized_length_without_allocating() {
        let mut buf = (u32::MAX).to_be_bytes().to_vec();
        buf.push(T_STDOUT);
        assert!(read_frame(&mut buf.as_slice()).is_err());
    }

    #[test]
    fn rejects_zero_length() {
        let buf = 0u32.to_be_bytes();
        assert!(read_frame(&mut buf.as_slice()).is_err());
    }

    #[test]
    fn rejects_unknown_type() {
        let buf = [0, 0, 0, 1, 99];
        assert!(read_frame(&mut buf.as_slice()).is_err());
    }

    #[test]
    fn truncated_frame_is_an_error_not_eof() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &Frame::Stdout(b"hello".to_vec())).unwrap();
        buf.truncate(buf.len() - 2);
        assert!(read_frame(&mut buf.as_slice()).is_err());
    }

    #[test]
    fn refuses_to_write_oversized_payload() {
        let mut buf = Vec::new();
        assert!(write_frame(&mut buf, &Frame::Stdout(vec![0; MAX_FRAME + 1])).is_err());
        assert!(buf.is_empty());
    }

    /// A stable stand-in for the fuzz target in `fuzz/`, so CI exercises
    /// the decoder with hostile input on every change: random streams, and
    /// valid frames with random bytes flipped.
    #[test]
    fn decoder_survives_random_and_mutated_input() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut valid = Vec::new();
        for f in [
            Frame::Ready { version: 1 },
            Frame::Exec(ExecRequest {
                argv: vec!["sh".into(), "-c".into(), "true".into()],
                env: vec![("K".into(), "v".into())],
                cwd: None,
                timeout_ms: None,
                confine: Confine::permissive(),
            }),
            Frame::Stdout(b"output".to_vec()),
            Frame::Exit(ExitStatus {
                code: 3,
                stderr_truncated: true,
                ..Default::default()
            }),
        ] {
            write_frame(&mut valid, &f).unwrap();
        }
        for round in 0..20_000 {
            let input: Vec<u8> = if round % 2 == 0 {
                let len = (next() % 64) as usize;
                (0..len).map(|_| next() as u8).collect()
            } else {
                let mut v = valid.clone();
                for _ in 0..=(next() % 4) {
                    let i = (next() as usize) % v.len();
                    v[i] = next() as u8;
                }
                v
            };
            let mut r = input.as_slice();
            while let Ok(Some(frame)) = read_frame(&mut r) {
                let mut buf = Vec::new();
                if write_frame(&mut buf, &frame).is_ok() {
                    assert_eq!(read_frame(&mut buf.as_slice()).unwrap(), Some(frame));
                }
            }
        }
    }

    /// Three levels, as the host sends them: template, machine, exec.
    fn three_level_exec() -> ExecRequest {
        ExecRequest {
            argv: vec!["ls".into()],
            env: Vec::new(),
            cwd: Some("/work/app".into()),
            timeout_ms: None,
            confine: Confine {
                fs_chain: vec![
                    Fs {
                        read: vec!["/".into()],
                        write: vec!["/tmp".into(), "/work".into()],
                        deny: vec!["/etc/shadow".into()],
                    },
                    Fs {
                        read: vec!["/usr".into(), "/work".into()],
                        write: vec!["/work/app".into()],
                        deny: vec!["/etc/shadow".into()],
                    },
                    Fs {
                        read: vec!["/usr".into()],
                        write: vec!["/work/app/out".into()],
                        deny: vec!["/etc/shadow".into(), "/work/app/.env".into()],
                    },
                ],
                pids_machine: 256,
                pids_exec: 64,
                no_net: true,
            },
        }
    }

    #[test]
    fn exec_round_trips_with_its_confine() {
        round_trip(Frame::Exec(three_level_exec()));
        round_trip(Frame::Exec(ExecRequest {
            confine: Confine::wall_probe(128),
            ..three_level_exec()
        }));
    }

    /// The JSON payload of [`three_level_exec`], changed by `edit`, as an
    /// `Exec` frame payload.
    fn decode_edited(edit: impl FnOnce(&mut serde_json::Value)) -> io::Result<Frame> {
        let mut v = serde_json::to_value(three_level_exec()).unwrap();
        edit(&mut v);
        Frame::decode_payload(T_EXEC, serde_json::to_vec(&v).unwrap())
    }

    #[test]
    fn exec_without_a_full_confine_does_not_decode() {
        assert!(decode_edited(|_| {}).is_ok());
        let missing_confine = decode_edited(|v| {
            v.as_object_mut().unwrap().remove("confine");
        });
        assert!(missing_confine.unwrap_err().to_string().contains("confine"));
        let empty_chain = decode_edited(|v| v["confine"]["fs_chain"] = serde_json::json!([]));
        assert!(empty_chain.unwrap_err().to_string().contains("fs_chain"));
        let five_levels = decode_edited(|v| {
            let level = v["confine"]["fs_chain"][0].clone();
            v["confine"]["fs_chain"] = serde_json::json!(vec![level; 5]);
        });
        assert!(five_levels.unwrap_err().to_string().contains("fs_chain"));
        // Every field is required: none falls back to a default.
        for field in ["fs_chain", "pids_machine", "pids_exec", "no_net"] {
            let r = decode_edited(|v| {
                v["confine"].as_object_mut().unwrap().remove(field);
            });
            assert!(r.is_err(), "decoded without confine.{field}");
        }
        for field in ["read", "write", "deny"] {
            let r = decode_edited(|v| {
                v["confine"]["fs_chain"][1]
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
            });
            assert!(r.is_err(), "decoded without fs.{field}");
        }
    }

    #[test]
    fn bad_fixed_size_payloads_are_errors() {
        assert!(Frame::decode_payload(T_READY, vec![1]).is_err());
        assert!(Frame::decode_payload(T_EXIT, vec![0; 4]).is_err());
    }
}

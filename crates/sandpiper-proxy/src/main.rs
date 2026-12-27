//! `sandpiper-proxy` — the egress proxy process, one per host (DESIGN.md
//! §7.3). It does not serve yet.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("sandpiper-proxy: not ready");
    ExitCode::from(2)
}

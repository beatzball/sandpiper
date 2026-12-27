//! The egress proxy's rules (DESIGN.md §7.3): which addresses it may connect
//! to, which host names it takes from a guest, and how it finds the name in a
//! TLS hello.
//!
//! Everything a guest sends is hostile. The code here does no I/O, except the
//! Linux transport in [`control`], so it builds and tests on any system; the
//! binary of the same name needs Linux.

pub mod addr;
pub mod control;
pub mod dns;
pub mod hello;
pub mod host;
pub mod limits;
pub mod rules;

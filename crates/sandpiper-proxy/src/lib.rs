//! The egress proxy's rules (DESIGN.md §7.3): which addresses it may connect
//! to, and which host names it takes from a guest.
//!
//! Everything a guest sends is hostile. The code here does no I/O, except the
//! Linux transport in [`control`], so it builds and tests on any system; the
//! binary of the same name needs Linux.

pub mod addr;
pub mod control;
pub mod dns;
pub mod host;
pub mod limits;
pub mod rules;

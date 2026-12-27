//! Feed arbitrary bytes to the ClientHello parser, as a hostile guest would.
//! Run with `cargo +nightly fuzz run client_hello` from
//! `crates/sandpiper-proxy`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sandpiper_proxy::hello::{Hello, parse};
use sandpiper_proxy::host::host_name;

fuzz_target!(|data: &[u8]| {
    // The bytes come one at a time. The first answer must stay.
    let mut answer = Hello::NeedMore;
    for end in 0..=data.len() {
        let now = parse(&data[..end]);
        if answer == Hello::NeedMore {
            answer = now;
        } else {
            assert_eq!(now, answer, "the answer changed at byte {end}");
        }
    }
    if let Hello::Sni(name) = &answer {
        assert_eq!(host_name(name.as_bytes()).as_ref(), Some(name));
    }
});

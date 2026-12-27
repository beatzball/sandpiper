//! Feed arbitrary bytes to the DNS query parser, as a hostile guest would.
//! Run with `cargo +nightly fuzz run dns_query` from `crates/sandpiper-proxy`.
#![no_main]

use std::net::Ipv4Addr;

use libfuzzer_sys::fuzz_target;
use sandpiper_proxy::dns::{Answer, Response, TYPE_A, answer, parse_query, parse_response};

const ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

fuzz_target!(|data: &[u8]| {
    let Some(query) = parse_query(data) else {
        return;
    };
    assert!(query.name.bytes().all(|byte| byte.is_ascii_graphic()));
    for kind in [Answer::A(ADDRESS), Answer::Empty, Answer::NoSuchName] {
        assert!(answer(&query, kind).len() <= 512);
    }
    // The answer to a good question is one that a client can read.
    if let Some(host) = query.host()
        && query.qtype == TYPE_A
    {
        assert_eq!(
            parse_response(&answer(&query, Answer::A(ADDRESS)), query.id, host),
            Response::Addresses(vec![ADDRESS])
        );
    }
});

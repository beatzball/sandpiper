//! Feed arbitrary bytes to the DNS response parser, as a hostile resolver
//! would. Run with `cargo +nightly fuzz run dns_response` from
//! `crates/sandpiper-proxy`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sandpiper_proxy::dns::{Response, build_query, parse_response};

const ID: u16 = 0x1234;
const HOST: &str = "a.example.com";

fuzz_target!(|data: &[u8]| {
    check(data);
    // Most random packets are for another query. So also give the parser one
    // with the right header and question: the first byte is the number of
    // answer records, and the rest are the records.
    if let Some((&count, records)) = data.split_first() {
        let mut packet = build_query(ID, HOST).expect("HOST is a host name");
        packet[2] |= 0x80;
        packet[7] = count;
        packet.extend(records);
        assert_ne!(parse_response(&packet, ID, HOST), Response::Mismatch);
        check(&packet);
    }
});

fn check(packet: &[u8]) {
    if let Response::Addresses(list) = parse_response(packet, ID, HOST) {
        assert!(list.len() <= 16);
        for address in list {
            let octets = address.octets();
            assert!(packet.windows(4).any(|bytes| bytes == octets));
        }
    }
}

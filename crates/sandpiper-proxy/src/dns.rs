//! The DNS packets of the proxy (DESIGN.md §7.3): the queries it takes from a
//! guest, its answers to them, and its own queries to the upstream resolver.
//!
//! Every packet that comes in is hostile, from the guest and from the
//! resolver. Each loop here has a fixed limit, and nothing here can panic.

use std::net::Ipv4Addr;

use crate::host::host_name;

/// The longest query that the proxy reads from a guest.
pub const MAX_QUERY: usize = 1232;

const HEADER: usize = 12;
const MAX_LABEL: u8 = 63;
/// A name as it is on the wire: 253 bytes of text, the first length byte and
/// the zero byte at the end.
const MAX_WIRE_NAME: usize = 255;
const MAX_JUMPS: usize = 32;
const MAX_CNAMES: usize = 8;
const MAX_ADDRESSES: usize = 16;

/// Seconds that a guest may keep a made-up address.
const ANSWER_TTL: u32 = 5;

pub const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;

const FLAG_RESPONSE: u16 = 0x8000;
const FLAG_TRUNCATED: u16 = 0x0200;
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
const FLAG_RECURSION_AVAILABLE: u16 = 0x0080;
const OPCODE_MASK: u16 = 0x7800;
const RCODE_MASK: u16 = 0x000f;
const RCODE_NO_SUCH_NAME: u16 = 3;

/// One question from a guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub recursion_desired: bool,
    /// The name in lower case, as printable ASCII without spaces. A byte that
    /// is not printable, and a `.` or `\` inside a label, is `\DDD`, its value
    /// in three decimal digits. The root name is `.`.
    pub name: String,
    pub qtype: u16,
    /// The question as the guest sent it. The answer repeats it byte for
    /// byte: a client may mix upper and lower case, and check that.
    pub question: Vec<u8>,
}

impl Query {
    /// The name, if it is one that a policy rule can name.
    pub fn host(&self) -> Option<&str> {
        // An escaped name holds a `\`, so it is never a host name.
        host_name(self.name.as_bytes()).map(|_| self.name.as_str())
    }
}

/// What the proxy tells a guest about a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// One address. Only for a question of type A.
    A(Ipv4Addr),
    /// The name exists, but has no record of the asked type.
    Empty,
    NoSuchName,
}

/// What a packet from the upstream resolver says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// Not the answer to this query. The caller keeps waiting.
    Mismatch,
    /// The answer did not fit. The caller asks again over TCP.
    Truncated,
    Failed,
    /// The addresses of the name, at most 16. The list can be empty.
    Addresses(Vec<Ipv4Addr>),
}

/// Reads a query from a guest. `None` for a packet that is not one plain
/// question: the proxy does not answer it.
pub fn parse_query(packet: &[u8]) -> Option<Query> {
    if packet.len() > MAX_QUERY {
        return None;
    }
    let header = Header::read(packet)?;
    if header.flags & (FLAG_RESPONSE | OPCODE_MASK) != 0
        || (header.questions, header.answers, header.authorities) != (1, 0, 0)
        || header.additionals > 1
    {
        return None;
    }
    let question = Question::read(packet)?;
    if question.class != CLASS_IN {
        return None;
    }
    let mut end = question.end;
    if header.additionals == 1 {
        // EDNS (RFC 6891): the one other record that a query may hold. The
        // proxy checks its shape, and ignores what it says.
        let record = Record::read(packet, end, 0)?;
        if record.rtype != TYPE_OPT || record.owner != Name::root() {
            return None;
        }
        end = record.end;
    }
    if end != packet.len() {
        return None;
    }
    Some(Query {
        id: header.id,
        recursion_desired: header.flags & FLAG_RECURSION_DESIRED != 0,
        name: question.name.escaped(),
        qtype: question.qtype,
        question: packet.get(HEADER..question.end)?.to_vec(),
    })
}

/// The proxy's answer to a query from [`parse_query`]. It is at most 287
/// bytes, so it always fits in a UDP packet.
pub fn answer(query: &Query, answer: Answer) -> Vec<u8> {
    let mut flags = FLAG_RESPONSE | FLAG_RECURSION_AVAILABLE;
    if query.recursion_desired {
        flags |= FLAG_RECURSION_DESIRED;
    }
    if answer == Answer::NoSuchName {
        flags |= RCODE_NO_SUCH_NAME;
    }
    let answers = u16::from(matches!(answer, Answer::A(_)));
    let mut out = header(query.id, flags, answers);
    out.extend(&query.question);
    if let Answer::A(address) = answer {
        // The owner is a pointer to the name in the question.
        out.extend((0xc000 | HEADER as u16).to_be_bytes());
        out.extend(TYPE_A.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out.extend(ANSWER_TTL.to_be_bytes());
        out.extend(4u16.to_be_bytes());
        out.extend(address.octets());
    }
    out
}

/// A query for the IPv4 addresses of `host`, for the upstream resolver.
/// `None` if `host` is not a host name.
pub fn build_query(id: u16, host: &str) -> Option<Vec<u8>> {
    let name = Name::from_host(host)?;
    let mut out = header(id, FLAG_RECURSION_DESIRED, 0);
    out.extend(name.0);
    out.extend(TYPE_A.to_be_bytes());
    out.extend(CLASS_IN.to_be_bytes());
    Some(out)
}

/// Reads the resolver's answer to `build_query(id, host)`. Only the question
/// and the answer records count; the other sections are not read.
pub fn parse_response(packet: &[u8], id: u16, host: &str) -> Response {
    let (Some(header), Some(question), Some(asked)) = (
        Header::read(packet),
        Question::read(packet),
        Name::from_host(host),
    ) else {
        return Response::Mismatch;
    };
    if header.id != id
        || header.flags & (FLAG_RESPONSE | OPCODE_MASK) != FLAG_RESPONSE
        || header.questions != 1
        || question.name != asked
        || (question.qtype, question.class) != (TYPE_A, CLASS_IN)
    {
        return Response::Mismatch;
    }
    if header.flags & RCODE_MASK != 0 {
        return Response::Failed;
    }
    if header.flags & FLAG_TRUNCATED != 0 {
        return Response::Truncated;
    }
    match read_addresses(packet, question.end, header.answers, asked) {
        Some(addresses) => Response::Addresses(addresses),
        None => Response::Failed,
    }
}

/// The addresses at the end of the CNAME chain that starts at `asked`.
/// `None` if a record is malformed or the chain is too long.
fn read_addresses(packet: &[u8], mut at: usize, count: u16, asked: Name) -> Option<Vec<Ipv4Addr>> {
    let mut aliases: Vec<(Name, Name)> = Vec::new();
    let mut addresses: Vec<(Name, Ipv4Addr)> = Vec::new();
    for _ in 0..count {
        let record = Record::read(packet, at, MAX_JUMPS)?;
        at = record.end;
        if record.class != CLASS_IN {
            continue;
        }
        let data = packet.get(record.data..record.end)?;
        if record.rtype == TYPE_CNAME {
            let (target, end) = Name::read(packet, record.data, MAX_JUMPS)?;
            if end != record.end {
                return None;
            }
            aliases.push((record.owner, target));
        } else if record.rtype == TYPE_A
            && let Ok(octets) = <[u8; 4]>::try_from(data)
        {
            addresses.push((record.owner, octets.into()));
        }
    }

    let mut name = &asked;
    let mut followed = 0;
    // The records can be in any order.
    while let Some((_, target)) = aliases.iter().find(|(owner, _)| owner == name) {
        if followed == MAX_CNAMES {
            return None;
        }
        followed += 1;
        name = target;
    }
    Some(
        addresses
            .iter()
            .filter(|(owner, _)| owner == name)
            .map(|(_, address)| *address)
            .take(MAX_ADDRESSES)
            .collect(),
    )
}

/// A header with one question, and no authority or additional records.
fn header(id: u16, flags: u16, answers: u16) -> Vec<u8> {
    [id, flags, 1, answers, 0, 0]
        .iter()
        .flat_map(|field| field.to_be_bytes())
        .collect()
}

fn u16_at(packet: &[u8], at: usize) -> Option<u16> {
    let bytes = packet.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(bytes.try_into().ok()?))
}

struct Header {
    id: u16,
    flags: u16,
    questions: u16,
    answers: u16,
    authorities: u16,
    additionals: u16,
}

impl Header {
    fn read(packet: &[u8]) -> Option<Header> {
        Some(Header {
            id: u16_at(packet, 0)?,
            flags: u16_at(packet, 2)?,
            questions: u16_at(packet, 4)?,
            answers: u16_at(packet, 6)?,
            authorities: u16_at(packet, 8)?,
            additionals: u16_at(packet, 10)?,
        })
    }
}

struct Question {
    name: Name,
    qtype: u16,
    class: u16,
    /// Where the next record starts.
    end: usize,
}

impl Question {
    /// Reads the first question. Its name holds no pointer: there is no
    /// earlier name to point to.
    fn read(packet: &[u8]) -> Option<Question> {
        let (name, at) = Name::read(packet, HEADER, 0)?;
        Some(Question {
            name,
            qtype: u16_at(packet, at)?,
            class: u16_at(packet, at + 2)?,
            end: at + 4,
        })
    }
}

/// A record whose data is `packet[data..end]`, inside the packet.
struct Record {
    owner: Name,
    rtype: u16,
    class: u16,
    data: usize,
    end: usize,
}

impl Record {
    fn read(packet: &[u8], at: usize, max_jumps: usize) -> Option<Record> {
        let (owner, at) = Name::read(packet, at, max_jumps)?;
        // Four bytes of TTL come between the class and the length.
        let length = u16_at(packet, at + 8)?;
        let data = at + 10;
        let end = data + usize::from(length);
        if end > packet.len() {
            return None;
        }
        Some(Record {
            owner,
            rtype: u16_at(packet, at)?,
            class: u16_at(packet, at + 2)?,
            data,
            end,
        })
    }
}

/// A name in lower case, in wire form without pointers: each label after its
/// length, then a zero byte. Two names are the same if the bytes are; a `.`
/// inside a label cannot look like the end of one.
#[derive(Debug, PartialEq, Eq)]
struct Name(Vec<u8>);

impl Name {
    fn root() -> Name {
        Name(vec![0])
    }

    fn from_host(host: &str) -> Option<Name> {
        let mut wire = Vec::with_capacity(host.len() + 2);
        for label in host_name(host.as_bytes())?.split('.') {
            // `host_name` keeps a label under 64 bytes.
            wire.push(label.len() as u8);
            wire.extend(label.as_bytes());
        }
        wire.push(0);
        Some(Name(wire))
    }

    /// Reads the name at `start`, and gives the place after it. A pointer
    /// must point to before the part of the name that holds it, so no name
    /// can loop.
    fn read(packet: &[u8], start: usize, max_jumps: usize) -> Option<(Name, usize)> {
        let mut wire = Vec::new();
        let mut at = start;
        let mut part = start;
        let mut end = None;
        let mut jumps = 0;
        loop {
            match *packet.get(at)? {
                0 => {
                    wire.push(0);
                    return Some((Name(wire), end.unwrap_or(at + 1)));
                }
                length @ 1..=MAX_LABEL => {
                    let next = at + 1 + usize::from(length);
                    let label = packet.get(at + 1..next)?;
                    // One byte for the length, and one for the zero at the end.
                    if wire.len() + 1 + label.len() + 1 > MAX_WIRE_NAME {
                        return None;
                    }
                    wire.push(length);
                    wire.extend(label.iter().map(u8::to_ascii_lowercase));
                    at = next;
                }
                0xc0.. => {
                    let target = usize::from(u16_at(packet, at)? & 0x3fff);
                    if target >= part || jumps == max_jumps {
                        return None;
                    }
                    jumps += 1;
                    end.get_or_insert(at + 2);
                    at = target;
                    part = target;
                }
                // 0x40 to 0xbf: label types that nobody uses.
                _ => return None,
            }
        }
    }

    /// See [`Query::name`].
    fn escaped(&self) -> String {
        let mut out = String::new();
        let mut rest = self.0.as_slice();
        while let Some((&length, tail)) = rest.split_first() {
            let (label, next) = tail.split_at(usize::from(length).min(tail.len()));
            if label.is_empty() {
                break;
            }
            if !out.is_empty() {
                out.push('.');
            }
            for &byte in label {
                if byte.is_ascii_graphic() && byte != b'.' && byte != b'\\' {
                    out.push(char::from(byte));
                } else {
                    out.push_str(&format!("\\{byte:03}"));
                }
            }
            rest = next;
        }
        if out.is_empty() {
            out.push('.');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: u16 = 0x1234;
    const HOST: &str = "a.example.com";
    const ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    /// A pointer to the name in the question.
    const ASKED: [u8; 2] = [0xc0, 12];

    /// A name in wire form, from its labels.
    fn wire(labels: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for label in labels {
            out.push(label.len() as u8);
            out.extend(*label);
        }
        out.push(0);
        out
    }

    fn wire_host(host: &str) -> Vec<u8> {
        let labels: Vec<&[u8]> = host.split('.').map(str::as_bytes).collect();
        wire(&labels)
    }

    /// A packet from a guest that asks for `name`, already in wire form.
    fn query_for(name: &[u8], qtype: u16) -> Vec<u8> {
        let mut out = header(ID, FLAG_RECURSION_DESIRED, 0);
        out.extend(name);
        out.extend(qtype.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out
    }

    fn query() -> Vec<u8> {
        query_for(&wire_host(HOST), TYPE_A)
    }

    /// The same query with an EDNS record that holds one option.
    fn edns_query() -> Vec<u8> {
        let mut out = query();
        out[11] = 1;
        out.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 6]);
        out.extend([0, 10, 0, 2, 7, 7]);
        out
    }

    fn record(owner: &[u8], rtype: u16, data: &[u8]) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend(rtype.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out.extend(60u32.to_be_bytes());
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
        out
    }

    /// The resolver's answer to a query for `HOST`, with these records.
    fn response(records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = build_query(ID, HOST).unwrap();
        out[2] |= 0x80;
        out[7] = records.len() as u8;
        out.extend(records.concat());
        out
    }

    fn parsed(records: &[Vec<u8>]) -> Response {
        parse_response(&response(records), ID, HOST)
    }

    fn addresses(list: &[[u8; 4]]) -> Response {
        Response::Addresses(list.iter().map(|&octets| octets.into()).collect())
    }

    /// `HOST` is an alias of `n1.test`, and so on, for `length` aliases. The
    /// last name has the address 1.1.1.1.
    fn chain(length: usize) -> Vec<Vec<u8>> {
        let name = |i: usize| match i {
            0 => wire_host(HOST),
            _ => wire_host(&format!("n{i}.test")),
        };
        let mut records: Vec<Vec<u8>> = (0..length)
            .map(|i| record(&name(i), TYPE_CNAME, &name(i + 1)))
            .collect();
        records.push(record(&name(length), TYPE_A, &[1, 1, 1, 1]));
        records
    }

    #[test]
    fn a_query_is_read() {
        for packet in [query(), edns_query()] {
            let query = parse_query(&packet).unwrap();
            assert_eq!(query.id, ID);
            assert!(query.recursion_desired);
            assert_eq!(query.name, HOST);
            assert_eq!(query.host(), Some(HOST));
            assert_eq!(query.qtype, TYPE_A);
            assert_eq!(query.question, packet[HEADER..HEADER + 19]);
        }
        let aaaa = parse_query(&query_for(&wire_host(HOST), 28)).unwrap();
        assert_eq!(aaaa.qtype, 28);
    }

    #[test]
    fn an_answer_is_the_header_the_question_and_the_address() {
        let packet = query();
        let out = answer(&parse_query(&packet).unwrap(), Answer::A(ADDRESS));
        // QR, RD and RA; one question, one answer.
        assert_eq!(out[..12], [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        assert_eq!(out[12..31], packet[12..]);
        assert_eq!(
            out[31..],
            [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 198, 18, 0, 1]
        );
        assert_eq!(
            parse_response(&out, ID, HOST),
            Response::Addresses(vec![ADDRESS])
        );
    }

    #[test]
    fn an_answer_without_an_address_has_no_record() {
        let packet = query();
        let query = parse_query(&packet).unwrap();
        for (kind, rcode, read) in [
            (Answer::Empty, 0, addresses(&[])),
            (Answer::NoSuchName, 3, Response::Failed),
        ] {
            let out = answer(&query, kind);
            assert_eq!(
                out[..12],
                [0x12, 0x34, 0x81, 0x80 | rcode, 0, 1, 0, 0, 0, 0, 0, 0]
            );
            assert_eq!(out[12..], packet[12..]);
            assert_eq!(parse_response(&out, ID, HOST), read);
        }
    }

    #[test]
    fn recursion_desired_is_copied() {
        let mut packet = query();
        packet[2] = 0;
        let query = parse_query(&packet).unwrap();
        assert!(!query.recursion_desired);
        assert_eq!(answer(&query, Answer::Empty)[2], 0x80);
    }

    #[test]
    fn mixed_case_is_echoed_and_the_name_is_lower_case() {
        let packet = query_for(&wire_host("A.eXample.COM"), TYPE_A);
        let query = parse_query(&packet).unwrap();
        assert_eq!(query.host(), Some(HOST));
        let out = answer(&query, Answer::A(ADDRESS));
        assert_eq!(out[12..31], packet[12..31]);
        assert_eq!(
            parse_response(&out, ID, HOST),
            Response::Addresses(vec![ADDRESS])
        );
    }

    #[test]
    fn a_name_that_is_not_a_host_is_escaped() {
        for (labels, name) in [
            (&[b"_dmarc".as_slice(), b"a", b"com"][..], "_dmarc.a.com"),
            (&[b"localhost"], "localhost"),
            // One label, not the host `a.com`.
            (&[b"a.com"], "a\\046com"),
            (&[b"a.b", b"com"], "a\\046b.com"),
            (&[b"a\\046b", b"com"], "a\\092046b.com"),
            (&[b"\0\n \x7f\xff", b"com"], "\\000\\010\\032\\127\\255.com"),
            (&[], "."),
        ] {
            let query = parse_query(&query_for(&wire(labels), TYPE_A)).unwrap();
            assert_eq!(query.name, name);
            assert_eq!(query.host(), None, "{name}");
        }
    }

    #[test]
    fn labels_and_names_have_their_limits() {
        let (l63, l61, l62) = ([b'a'; 63], [b'a'; 61], [b'a'; 62]);
        // 63 * 3 + 61 bytes and three dots make 253.
        let longest = query_for(&wire(&[&l63, &l63, &l63, &l61]), TYPE_A);
        let query = parse_query(&longest).unwrap();
        assert_eq!(query.name.len(), 253);
        assert_eq!(answer(&query, Answer::A(ADDRESS)).len(), 287);
        let over = query_for(&wire(&[&l63, &l63, &l63, &l62]), TYPE_A);
        assert_eq!(parse_query(&over), None);
        let label_64 = query_for(&wire(&[&[b'a'; 64], b"com"]), TYPE_A);
        assert_eq!(parse_query(&label_64), None);
    }

    #[test]
    fn a_query_is_at_most_1232_bytes() {
        let sized = |length: usize| {
            let mut out = query();
            out[11] = 1;
            let data = length - out.len() - 11;
            out.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
            out.extend((data as u16).to_be_bytes());
            out.resize(length, 0);
            out
        };
        assert!(parse_query(&sized(1232)).is_some());
        assert_eq!(parse_query(&sized(1233)), None);
    }

    #[test]
    fn a_packet_that_is_not_one_plain_question_is_refused() {
        let edit = |at: usize, value: u8| {
            let mut packet = query();
            packet[at] = value;
            packet
        };
        let mut two_questions = edit(5, 2);
        two_questions.extend_from_slice(&query()[HEADER..]);
        let mut pointer = header(ID, FLAG_RECURSION_DESIRED, 0);
        pointer.extend([1, b'a', 0xc0, 4, 0, 1, 0, 1]);
        let mut with_answer = query();
        with_answer[7] = 1;
        with_answer.extend(record(&ASKED, TYPE_A, &[1, 1, 1, 1]));
        let mut with_authority = with_answer.clone();
        with_authority[7] = 0;
        with_authority[9] = 1;
        let mut with_other_additional = with_answer.clone();
        with_other_additional[7] = 0;
        with_other_additional[11] = 1;
        let mut two_additional = edns_query();
        two_additional[11] = 2;
        two_additional.extend_from_slice(&edns_query()[query().len()..]);
        let mut named_edns = query();
        named_edns[11] = 1;
        named_edns.extend(record(&wire_host("a"), TYPE_OPT, &[]));
        let mut extra_byte = query();
        extra_byte.push(0);
        let class = query().len() - 1;
        for (what, packet) in [
            ("a response", edit(2, 0x81)),
            ("opcode 1", edit(2, 0x09)),
            ("class CH", edit(class, 3)),
            ("no question", edit(5, 0)),
            ("two questions", two_questions),
            ("a pointer in the question", pointer),
            ("an answer", with_answer),
            ("an authority", with_authority),
            (
                "an additional record that is not EDNS",
                with_other_additional,
            ),
            ("two additional records", two_additional),
            ("EDNS with a name", named_edns),
            ("a byte after the end", extra_byte),
        ] {
            assert_eq!(parse_query(&packet), None, "{what}");
        }
    }

    #[test]
    fn a_cut_query_is_refused() {
        for packet in [query(), edns_query()] {
            for length in 0..packet.len() {
                assert_eq!(parse_query(&packet[..length]), None, "{length}");
            }
        }
    }

    #[test]
    fn our_query_is_plain_and_only_for_a_host() {
        let packet = build_query(ID, "A.Example.com").unwrap();
        assert_eq!(packet, query());
        for bad in ["localhost", "1.2.3.4", "a..com", "a_b.com", ""] {
            assert_eq!(build_query(ID, bad), None, "{bad}");
        }
    }

    #[test]
    fn a_response_to_another_query_is_a_mismatch() {
        let good = response(&[record(&ASKED, TYPE_A, &[1, 1, 1, 1])]);
        assert_eq!(parse_response(&good, ID, HOST), addresses(&[[1, 1, 1, 1]]));
        assert_eq!(
            parse_response(&good, ID, "A.EXAMPLE.com"),
            addresses(&[[1, 1, 1, 1]])
        );
        assert_eq!(parse_response(&good, ID + 1, HOST), Response::Mismatch);
        assert_eq!(
            parse_response(&good, ID, "b.example.com"),
            Response::Mismatch
        );
        for (what, at, value) in [
            ("a query", 2, 0x01),
            ("opcode 1", 2, 0x89),
            ("no question", 5, 0),
            ("two questions", 5, 2),
            ("type AAAA", 28, 28),
            ("class CH", 30, 3),
        ] {
            let mut packet = good.clone();
            packet[at] = value;
            assert_eq!(
                parse_response(&packet, ID, HOST),
                Response::Mismatch,
                "{what}"
            );
        }
    }

    #[test]
    fn a_label_with_a_dot_is_not_the_asked_name() {
        let mut packet = response(&[]);
        // `a.example.com` as one label of 13 bytes has the same length.
        packet[12] = 13;
        packet[14] = b'.';
        packet[22] = b'.';
        assert_eq!(parse_response(&packet, ID, HOST), Response::Mismatch);
    }

    #[test]
    fn an_error_code_fails_and_a_truncated_answer_says_so() {
        let mut packet = response(&[record(&ASKED, TYPE_A, &[1, 1, 1, 1])]);
        for rcode in 1..16 {
            packet[3] = rcode;
            assert_eq!(parse_response(&packet, ID, HOST), Response::Failed);
        }
        packet[3] = 0;
        packet[2] |= 0x02;
        assert_eq!(parse_response(&packet, ID, HOST), Response::Truncated);
    }

    #[test]
    fn a_cut_response_gives_no_address() {
        let packet = response(&chain(2));
        let question = query().len();
        for length in 0..packet.len() {
            let expected = if length < question {
                Response::Mismatch
            } else {
                Response::Failed
            };
            assert_eq!(parse_response(&packet[..length], ID, HOST), expected);
        }
    }

    #[test]
    fn only_addresses_at_the_end_of_the_chain_count() {
        let other = wire_host("other.test");
        // An unrelated name, with an address and an alias.
        assert_eq!(
            parsed(&[
                record(&other, TYPE_A, &[9, 9, 9, 9]),
                record(&other, TYPE_CNAME, &ASKED),
            ]),
            addresses(&[])
        );
        // The asked name has an alias, so its own address does not count.
        let mut records = chain(2);
        records.push(record(&ASKED, TYPE_A, &[9, 9, 9, 9]));
        assert_eq!(parsed(&records), addresses(&[[1, 1, 1, 1]]));
        records.reverse();
        assert_eq!(parsed(&records), addresses(&[[1, 1, 1, 1]]));
    }

    #[test]
    fn a_chain_has_at_most_8_aliases() {
        assert_eq!(parsed(&chain(8)), addresses(&[[1, 1, 1, 1]]));
        assert_eq!(parsed(&chain(9)), Response::Failed);
        let to_itself = record(&ASKED, TYPE_CNAME, &ASKED);
        assert_eq!(parsed(&[to_itself]), Response::Failed);
    }

    #[test]
    fn records_that_are_not_ipv4_addresses_are_skipped() {
        let mut chaos = record(&ASKED, TYPE_A, &[8, 8, 8, 8]);
        chaos[5] = 3;
        assert_eq!(
            parsed(&[
                record(&ASKED, TYPE_A, &[9; 16]),
                record(&ASKED, TYPE_A, &[]),
                record(&ASKED, 28, &[9; 16]),
                record(&ASKED, 28, &[9; 4]),
                chaos,
                record(&ASKED, TYPE_A, &[1, 1, 1, 1]),
            ]),
            addresses(&[[1, 1, 1, 1]])
        );
    }

    #[test]
    fn at_most_16_addresses_are_given() {
        let records: Vec<Vec<u8>> = (0..20)
            .map(|i| record(&ASKED, TYPE_A, &[1, 1, 1, i]))
            .collect();
        let expected: Vec<[u8; 4]> = (0..16).map(|i| [1, 1, 1, i]).collect();
        assert_eq!(parsed(&records), addresses(&expected));
    }

    #[test]
    fn the_other_sections_are_not_read() {
        let mut packet = response(&[record(&ASKED, TYPE_A, &[1, 1, 1, 1])]);
        packet[9] = 1;
        packet[11] = 1;
        packet.extend([0xff; 7]);
        assert_eq!(
            parse_response(&packet, ID, HOST),
            addresses(&[[1, 1, 1, 1]])
        );
    }

    #[test]
    fn a_pointer_points_strictly_backward() {
        let start = query().len() as u8;
        for (what, owner) in [
            ("to itself", vec![0xc0, start]),
            ("to its own label", vec![1, b'a', 0xc0, start]),
            ("forward", vec![0xc0, start + 2]),
            ("past the end", vec![0xff, 0xff]),
            ("half a pointer", vec![0xc0]),
        ] {
            let mut packet = response(&[owner]);
            assert_eq!(
                parse_response(&packet, ID, HOST),
                Response::Failed,
                "{what}"
            );
            // With a full record after it, only the pointer can be at fault.
            packet.extend(record(&[0], TYPE_A, &[1, 1, 1, 1]));
            assert_eq!(
                parse_response(&packet, ID, HOST),
                Response::Failed,
                "{what}"
            );
        }
    }

    /// `data` in a record of an unused type, then an A record whose owner is
    /// a pointer to `target` in it.
    fn owner_at(data: &[u8], target: usize) -> Response {
        let start = query().len() + 12 + target;
        let pointer = (0xc000 | start as u16).to_be_bytes();
        parsed(&[
            record(&ASKED, 99, data),
            record(&pointer, TYPE_A, &[1, 1, 1, 1]),
            record(&ASKED, TYPE_A, &[2, 2, 2, 2]),
        ])
    }

    #[test]
    fn a_name_has_at_most_32_jumps() {
        // Pointer `i` points to pointer `i - 1`; the first, to the question.
        let base = query().len() + 12;
        let mut data = ASKED.to_vec();
        for i in 0..32 {
            data.extend((0xc000 | (base + 2 * i) as u16).to_be_bytes());
        }
        // The owner's own pointer is one jump, and pointer `i` adds `i + 1`.
        assert_eq!(
            owner_at(&data, 2 * 30),
            addresses(&[[1, 1, 1, 1], [2, 2, 2, 2]])
        );
        assert_eq!(owner_at(&data, 2 * 31), Response::Failed);
    }

    #[test]
    fn a_name_over_253_bytes_in_a_response_fails() {
        let (l63, l61, l62) = ([b'a'; 63], [b'a'; 61], [b'a'; 62]);
        let longest = wire(&[&l63, &l63, &l63, &l61]);
        assert_eq!(owner_at(&longest, 0), addresses(&[[2, 2, 2, 2]]));
        let over = wire(&[&l63, &l63, &l63, &l62]);
        assert_eq!(owner_at(&over, 0), Response::Failed);
    }

    #[test]
    fn an_alias_fills_its_record_exactly() {
        let mut long = wire_host("n1.test");
        long.push(0);
        assert_eq!(
            parsed(&[record(&ASKED, TYPE_CNAME, &long)]),
            Response::Failed
        );
        let short = &wire_host("n1.test")[..8];
        assert_eq!(
            parsed(&[record(&ASKED, TYPE_CNAME, short)]),
            Response::Failed
        );
    }

    /// A stable stand-in for the fuzz targets in `fuzz/`, so CI gives the
    /// parsers hostile input on every change: random packets, and good ones
    /// with random bytes changed.
    #[test]
    fn the_parsers_survive_random_and_changed_packets() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut compressed = chain(3);
        compressed.push(record(&ASKED, TYPE_CNAME, &[1, b'a', 0xc0, 14]));
        let good = [query(), edns_query(), response(&compressed)];
        let (mut queries, mut answers) = (0, 0);
        for round in 0..20_000 {
            let packet: Vec<u8> = if round % 4 == 0 {
                let length = (next() % 64) as usize;
                (0..length).map(|_| next() as u8).collect()
            } else {
                let mut packet = good[round % good.len()].clone();
                for _ in 0..=(next() % 4) {
                    let at = (next() as usize) % packet.len();
                    packet[at] = next() as u8;
                }
                packet
            };
            if let Some(query) = parse_query(&packet) {
                queries += 1;
                for kind in [Answer::A(ADDRESS), Answer::Empty, Answer::NoSuchName] {
                    assert!(answer(&query, kind).len() <= 512);
                }
            }
            if let Response::Addresses(list) = parse_response(&packet, ID, HOST) {
                answers += 1;
                assert!(list.len() <= MAX_ADDRESSES);
                for address in list {
                    assert!(packet.windows(4).any(|bytes| bytes == address.octets()));
                }
            }
        }
        // The changes are small enough that many packets still parse.
        assert!(queries > 1000 && answers > 1000, "{queries} {answers}");
    }
}

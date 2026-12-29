//! Reads the host name (SNI) from the first bytes of a TLS connection
//! (DESIGN.md §7.3). The proxy never answers the hello: it judges the name
//! and passes the same bytes on.
//!
//! The rules are stricter than TLS asks. Every length must fit exactly, so
//! that the server behind the proxy cannot read the hello in another way.

use crate::host;

/// The most bytes [`parse`] reads, with the record headers. A hello that does
/// not end within them is [`Hello::NotTls`].
pub const MAX_HELLO: usize = 16384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hello {
    /// All is well so far, but the hello is not complete.
    NeedMore,
    /// Not a ClientHello that the proxy accepts.
    NotTls,
    /// A good ClientHello, but it names no host, or not a plain host name.
    NoSni,
    /// The host name, checked by [`host::host_name`] and in lower case.
    Sni(String),
}

/// Judges the first bytes of a connection. Call it again with the whole
/// buffer each time more bytes come. An answer other than
/// [`Hello::NeedMore`] is final: more bytes never change it.
///
/// A wrong field gives [`Hello::NotTls`] as soon as its last byte is there,
/// so other protocols are refused at once.
pub fn parse(buf: &[u8]) -> Hello {
    match join_records(buf).and_then(|message| read_message(&message)) {
        Ok(Some(name)) => Hello::Sni(name),
        Ok(None) => Hello::NoSni,
        Err(Stop::More) => Hello::NeedMore,
        Err(Stop::Bad) => Hello::NotTls,
    }
}

const HANDSHAKE_RECORD: u8 = 22;
const VERSION_MAJOR: u8 = 3;
const CLIENT_HELLO: u8 = 1;
const MESSAGE_HEADER: usize = 4;
const RANDOM: usize = 32;
const MAX_SESSION_ID: usize = 32;
const SERVER_NAME: u16 = 0;
const HOST_NAME: u8 = 0;

/// Why reading stops before the end of the hello.
enum Stop {
    /// The next byte is not here yet.
    More,
    /// The bytes break a rule.
    Bad,
}

/// Reads one part of the hello whose length is known, though its last bytes
/// may not be here yet.
struct Reader<'a> {
    have: &'a [u8],
    /// How many bytes the part has left, here or not. Never less than `have`.
    left: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8], len: usize) -> Reader<'a> {
        Reader {
            have: &buf[..buf.len().min(len)],
            left: len,
        }
    }

    /// The next `len` bytes as a part of their own. They must fit in this
    /// part, but need not be here yet.
    fn part(&mut self, len: usize) -> Result<Reader<'a>, Stop> {
        if len > self.left {
            return Err(Stop::Bad);
        }
        let part = Reader::new(self.have, len);
        self.have = &self.have[part.have.len()..];
        self.left -= len;
        Ok(part)
    }

    /// The next `len` bytes, all of them.
    fn bytes(&mut self, len: usize) -> Result<&'a [u8], Stop> {
        let part = self.part(len)?;
        if part.is_here() {
            Ok(part.have)
        } else {
            Err(Stop::More)
        }
    }

    /// A big-endian number of `width` bytes, at most 3.
    fn number(&mut self, width: usize) -> Result<usize, Stop> {
        let bytes = self.bytes(width)?;
        Ok(bytes.iter().fold(0, |n, &b| n << 8 | usize::from(b)))
    }

    fn byte(&mut self) -> Result<u8, Stop> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Stop> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn is_here(&self) -> bool {
        self.have.len() == self.left
    }

    fn at_end(&self) -> bool {
        self.left == 0
    }

    /// Nothing may be left over.
    fn end(&self) -> Result<(), Stop> {
        if self.at_end() {
            Ok(())
        } else {
            Err(Stop::Bad)
        }
    }
}

fn require(rule: bool) -> Result<(), Stop> {
    if rule { Ok(()) } else { Err(Stop::Bad) }
}

/// The handshake message, or its start, without the record headers. A client
/// may split it over several records. The last record must end where the
/// message ends; the bytes after that record are not looked at.
fn join_records(buf: &[u8]) -> Result<Vec<u8>, Stop> {
    let mut stream = Reader::new(buf, MAX_HELLO);
    let mut message = Vec::new();
    // The length of all records so far, as their headers give it.
    let mut joined = 0;
    loop {
        let record = match next_record(&mut stream) {
            Ok(record) => record,
            // The message so far may already break a rule.
            Err(Stop::More) => return Ok(message),
            Err(Stop::Bad) => return Err(Stop::Bad),
        };
        message.extend_from_slice(record.have);
        joined += record.left;
        if let Some(&[_, a, b, c]) = message.first_chunk::<MESSAGE_HEADER>() {
            let total = MESSAGE_HEADER + u32::from_be_bytes([0, a, b, c]) as usize;
            // The rest must still fit under the limit.
            require(joined <= total && total - joined <= stream.left)?;
            if joined == total {
                return Ok(message);
            }
        }
        if !record.is_here() {
            return Ok(message);
        }
    }
}

/// The body of the next record. TLS allows 1 to 16384 bytes; a body that goes
/// over [`MAX_HELLO`] is refused here too, which is the lower limit.
fn next_record<'a>(stream: &mut Reader<'a>) -> Result<Reader<'a>, Stop> {
    require(stream.byte()? == HANDSHAKE_RECORD)?;
    require(stream.byte()? == VERSION_MAJOR)?;
    stream.byte()?; // The minor version: clients differ, and it means nothing.
    let len = stream.number(2)?;
    require(len > 0)?;
    stream.part(len)
}

/// Reads a ClientHello (RFC 8446 §4.1.2) and gives its host name.
fn read_message(message: &[u8]) -> Result<Option<String>, Stop> {
    let mut message = Reader::new(message, usize::MAX);
    require(message.byte()? == CLIENT_HELLO)?;
    let len = message.number(3)?;
    let mut body = message.part(len)?;
    let complete = body.is_here();

    body.part(2)?; // The version.
    body.part(RANDOM)?;
    let session_id = body.byte()?.into();
    require(session_id <= MAX_SESSION_ID)?;
    body.part(session_id)?;
    let cipher_suites = body.number(2)?;
    require(cipher_suites > 0 && cipher_suites % 2 == 0)?;
    body.part(cipher_suites)?;
    let compression = body.byte()?.into();
    require(compression > 0)?;
    body.part(compression)?;

    // An old client may leave the extensions out, with their length.
    let name = if body.at_end() {
        None
    } else {
        let len = body.number(2)?;
        let extensions = body.part(len)?;
        body.end()?;
        read_extensions(extensions)?
    };
    // `part` steps over bytes that are not here yet.
    if complete { Ok(name) } else { Err(Stop::More) }
}

fn read_extensions(mut extensions: Reader) -> Result<Option<String>, Stop> {
    let mut name = None;
    // One bit for each type. A list to search would cost a hostile hello with
    // thousands of extensions far more time.
    let mut seen = [0u64; 1024];
    while !extensions.at_end() {
        let kind = extensions.u16()?;
        let (word, bit) = (usize::from(kind / 64), 1 << (kind % 64));
        require(seen[word] & bit == 0)?;
        seen[word] |= bit;
        let len = extensions.number(2)?;
        let extension = extensions.part(len)?;
        // Every other extension is the server's business. That includes
        // Encrypted Client Hello (0xfe0d), where the true name may be another
        // one: Chrome sends a dummy that looks the same as a real one, so to
        // refuse it breaks browsers. It gives a guest nothing over the domain
        // fronting that §7.3 already states for opaque rules.
        if kind == SERVER_NAME {
            name = read_server_name(extension)?;
        }
    }
    Ok(name)
}

/// Reads the server_name extension (RFC 6066 §3): a list of exactly one entry
/// of type `host_name`.
fn read_server_name(mut extension: Reader) -> Result<Option<String>, Stop> {
    let len = extension.number(2)?;
    let mut list = extension.part(len)?;
    extension.end()?;
    require(list.byte()? == HOST_NAME)?;
    let len = list.number(2)?;
    let name = list.part(len)?;
    list.end()?;
    if !name.is_here() {
        return Err(Stop::More);
    }
    Ok(host::host_name(name.have))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `openssl s_client -connect 127.0.0.1:PORT -servername a.example`
    /// sends (OpenSSL 3.0.13).
    #[rustfmt::skip]
    const OPENSSL: &[u8] = b"\
        \x16\x03\x01\x01\x32\x01\x00\x01\x2e\x03\x03\xe7\x37\x3f\x5f\x4b\x8c\x02\
        \x84\xaa\x8a\x51\xd1\xd8\x28\x89\x42\xb7\xca\xc0\x8e\x13\x6a\x01\x7f\x9c\
        \x0f\xc3\x19\x88\x41\xe1\xfc\x20\x6f\x0b\x82\xf8\xbe\x0f\xa7\x23\x6d\x17\
        \xf3\x76\x7d\x47\xcc\x86\x3f\x7b\xc8\xf5\x9c\x11\x81\x60\x13\x20\xf7\x15\
        \x35\x0a\xbd\x3d\x00\x3e\x13\x02\x13\x03\x13\x01\xc0\x2c\xc0\x30\x00\x9f\
        \xcc\xa9\xcc\xa8\xcc\xaa\xc0\x2b\xc0\x2f\x00\x9e\xc0\x24\xc0\x28\x00\x6b\
        \xc0\x23\xc0\x27\x00\x67\xc0\x0a\xc0\x14\x00\x39\xc0\x09\xc0\x13\x00\x33\
        \x00\x9d\x00\x9c\x00\x3d\x00\x3c\x00\x35\x00\x2f\x00\xff\x01\x00\x00\xa7\
        \x00\x00\x00\x0e\x00\x0c\x00\x00\x09\x61\x2e\x65\x78\x61\x6d\x70\x6c\x65\
        \x00\x0b\x00\x04\x03\x00\x01\x02\x00\x0a\x00\x16\x00\x14\x00\x1d\x00\x17\
        \x00\x1e\x00\x19\x00\x18\x01\x00\x01\x01\x01\x02\x01\x03\x01\x04\x00\x23\
        \x00\x00\x00\x16\x00\x00\x00\x17\x00\x00\x00\x0d\x00\x2a\x00\x28\x04\x03\
        \x05\x03\x06\x03\x08\x07\x08\x08\x08\x09\x08\x0a\x08\x0b\x08\x04\x08\x05\
        \x08\x06\x04\x01\x05\x01\x06\x01\x03\x03\x03\x01\x03\x02\x04\x02\x05\x02\
        \x06\x02\x00\x2b\x00\x05\x04\x03\x04\x03\x03\x00\x2d\x00\x02\x01\x01\x00\
        \x33\x00\x26\x00\x24\x00\x1d\x00\x20\x36\x61\xf3\x17\x12\x91\xd9\xbc\xcf\
        \x7c\x0f\x77\xc7\x53\x9c\x13\x66\xa7\x98\xb5\x9d\x58\xec\x99\xd3\x73\x86\
        \x5f\xf9\x51\x27\x29\
    ";

    /// A 16-bit length, then the bytes.
    fn with_len(body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(body.len()).unwrap();
        [&len.to_be_bytes(), body].concat()
    }

    fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
        [&kind.to_be_bytes()[..], &with_len(body)].concat()
    }

    /// A server_name extension with one entry for each `(type, name)`.
    fn server_name(entries: &[(u8, &[u8])]) -> Vec<u8> {
        let list: Vec<u8> = entries
            .iter()
            .flat_map(|(kind, name)| [&[*kind][..], &with_len(name)].concat())
            .collect();
        extension(SERVER_NAME, &with_len(&list))
    }

    fn supported_versions() -> Vec<u8> {
        extension(43, &[2, 3, 4])
    }

    /// The handshake message with these bytes after the compression methods.
    fn message_ending(end: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([0x5a; RANDOM]);
        body.extend([4, 0xa1, 0xa2, 0xa3, 0xa4]); // session id
        body.extend([0, 4, 0x13, 0x01, 0x13, 0x02]); // cipher suites
        body.extend([1, 0]); // compression
        body.extend(end);
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        [&[CLIENT_HELLO], &len[1..], &body].concat()
    }

    fn message(extensions: &[Vec<u8>]) -> Vec<u8> {
        message_ending(&with_len(&extensions.concat()))
    }

    /// The message in records of at most `size` bytes.
    fn records(message: &[u8], size: usize) -> Vec<u8> {
        message
            .chunks(size)
            .flat_map(|body| [&[HANDSHAKE_RECORD, 3, 1][..], &with_len(body)].concat())
            .collect()
    }

    /// One record with these extensions.
    fn hello(extensions: &[Vec<u8>]) -> Vec<u8> {
        records(&message(extensions), MAX_HELLO)
    }

    fn hello_for(name: &[u8]) -> Vec<u8> {
        hello(&[server_name(&[(HOST_NAME, name)]), supported_versions()])
    }

    /// A hello for `a.example` in records of `size` bytes, `len` bytes long
    /// with its record headers.
    fn padded(len: usize, size: usize) -> Vec<u8> {
        let with_padding = |padding: usize| {
            let name = server_name(&[(HOST_NAME, b"a.example")]);
            message(&[name, extension(21, &vec![0; padding])])
        };
        let headers = 5 * len.div_ceil(5 + size);
        let padding = len - headers - with_padding(0).len();
        let hello = records(&with_padding(padding), size);
        assert_eq!(hello.len(), len);
        hello
    }

    fn sni(name: &str) -> Hello {
        Hello::Sni(name.into())
    }

    /// The hello gives `answer`, and every shorter start of it `NeedMore`.
    fn assert_only_whole(hello: &[u8], answer: &Hello) {
        for cut in 0..hello.len() {
            assert_eq!(parse(&hello[..cut]), Hello::NeedMore, "cut at {cut}");
        }
        assert_eq!(parse(hello), *answer);
    }

    #[test]
    fn a_plain_hello_gives_its_name_only_when_it_is_whole() {
        assert_only_whole(&hello_for(b"a.example"), &sni("a.example"));
    }

    #[test]
    fn a_hello_from_openssl_gives_its_name() {
        assert_only_whole(OPENSSL, &sni("a.example"));
    }

    #[test]
    fn a_hello_may_be_split_over_records() {
        let message = message(&[server_name(&[(HOST_NAME, b"a.example")])]);
        for size in [1, 2, 3, 4, 5, 50, message.len() - 1] {
            assert_only_whole(&records(&message, size), &sni("a.example"));
        }
    }

    #[test]
    fn bytes_after_the_last_record_change_nothing() {
        // A TLS 1.3 client may send early data right after its hello.
        let mut buf = hello_for(b"a.example");
        buf.extend(b"\x17\x03\x03\x00\x01x");
        assert_eq!(parse(&buf), sni("a.example"));
        buf.resize(MAX_HELLO * 2, 0xff);
        assert_eq!(parse(&buf), sni("a.example"));
    }

    #[test]
    fn a_record_that_goes_on_after_the_hello_is_refused() {
        let mut message = message(&[server_name(&[(HOST_NAME, b"a.example")])]);
        message.push(CLIENT_HELLO);
        assert_eq!(parse(&records(&message, MAX_HELLO)), Hello::NotTls);
        let size = message.len() - 2;
        assert_eq!(parse(&records(&message, size)), Hello::NotTls);
    }

    #[test]
    fn another_record_type_inside_the_hello_is_refused() {
        let message = message(&[server_name(&[(HOST_NAME, b"a.example")])]);
        let mut buf = records(&message[..20], 20);
        buf.push(21);
        assert_eq!(parse(&buf), Hello::NotTls);
    }

    #[test]
    fn other_protocols_are_refused_from_the_first_wrong_byte() {
        for text in ["GET / HTTP/1.1\r\n", "SSH-2.0-x\r\n"] {
            for end in 1..=text.len() {
                assert_eq!(parse(&text.as_bytes()[..end]), Hello::NotTls, "{text:?}");
            }
        }
        for (start, answer) in [
            (&[][..], Hello::NeedMore),
            (&[0x80], Hello::NotTls), // an SSL 2 hello
            (&[22], Hello::NeedMore),
            (&[22, 2], Hello::NotTls),
            (&[22, 3, 1, 0, 0], Hello::NotTls),
            (&[22, 3, 1, 0x40, 0x01], Hello::NotTls),
            (&[22, 3, 1, 0, 50, 1], Hello::NeedMore),
            (&[22, 3, 1, 0, 50, 2], Hello::NotTls), // a ServerHello
        ] {
            assert_eq!(parse(start), answer, "{start:?}");
        }
    }

    #[test]
    fn a_length_that_is_off_by_one_is_refused() {
        let good = hello_for(b"a.example");
        let last = good.len() - supported_versions().len();
        for (at, width, value, what) in [
            (3, 2, good.len() - 5, "record"),
            (6, 3, good.len() - 9, "message"),
            (43, 1, 4, "session id"),
            (48, 2, 4, "cipher suites"),
            (54, 1, 1, "compression"),
            (56, 2, good.len() - 58, "extensions"),
            (60, 2, 14, "server_name"),
            (62, 2, 12, "name list"),
            (65, 2, 9, "name"),
            (last + 2, 2, 3, "last extension"),
        ] {
            let field = at..at + width;
            let bytes = |n: usize| n.to_be_bytes()[size_of::<usize>() - width..].to_vec();
            assert_eq!(good[field.clone()], bytes(value), "{what}: wrong offset");
            for wrong in [value - 1, value + 1] {
                let mut bad = good.clone();
                bad[field.clone()].copy_from_slice(&bytes(wrong));
                assert_eq!(parse(&bad), Hello::NotTls, "{what}: {wrong}");
            }
        }
    }

    #[test]
    fn fixed_limits_of_the_first_fields_are_kept() {
        let start = [&[3, 3][..], &[0x5a; RANDOM]].concat();
        let with = |fields: &[&[u8]]| {
            let body = [&start[..], &fields.concat()].concat();
            let header = [CLIENT_HELLO, 0, 0, u8::try_from(body.len()).unwrap()];
            parse(&records(&[&header[..], &body].concat(), MAX_HELLO))
        };
        let (ciphers, compression) = (&[0, 2, 0x13, 1][..], &[1, 0][..]);
        let longest = [&[32][..], &[7; 32]].concat();
        let too_long = [&[33][..], &[7; 33]].concat();
        assert_eq!(with(&[&[0], ciphers, compression]), Hello::NoSni);
        assert_eq!(with(&[&longest, ciphers, compression]), Hello::NoSni);
        assert_eq!(with(&[&too_long, ciphers, compression]), Hello::NotTls);
        assert_eq!(with(&[&[0], &[0, 0], compression]), Hello::NotTls);
        assert_eq!(with(&[&[0], &[0, 3, 1, 1, 1], compression]), Hello::NotTls);
        assert_eq!(with(&[&[0], ciphers, &[0]]), Hello::NotTls);
        assert_eq!(with(&[&[0], ciphers, &[2, 0, 1]]), Hello::NoSni);
        assert_eq!(with(&[&[0], ciphers]), Hello::NotTls);
    }

    #[test]
    fn a_hello_without_a_server_name_has_no_sni() {
        let no_extensions = records(&message_ending(&[]), MAX_HELLO);
        assert_only_whole(&no_extensions, &Hello::NoSni);
        assert_only_whole(&hello(&[]), &Hello::NoSni);
        assert_only_whole(&hello(&[supported_versions()]), &Hello::NoSni);
    }

    #[test]
    fn a_duplicate_extension_is_refused() {
        let name = server_name(&[(HOST_NAME, b"a.example")]);
        let twice = [name.clone(), supported_versions(), name.clone()];
        assert_eq!(parse(&hello(&twice)), Hello::NotTls);
        let twice = [name, supported_versions(), supported_versions()];
        assert_eq!(parse(&hello(&twice)), Hello::NotTls);
        let highest = [extension(0xffff, b""), extension(0xffff, b"")];
        assert_eq!(parse(&hello(&highest)), Hello::NotTls);
    }

    #[test]
    fn the_name_list_holds_exactly_one_host_name() {
        let (a, b) = (&b"a.example"[..], &b"b.example"[..]);
        for entries in [
            &[(HOST_NAME, a), (HOST_NAME, b)][..],
            &[(HOST_NAME, a), (1, b)],
            &[(1, a)],
            &[],
        ] {
            let buf = hello(&[server_name(entries)]);
            assert_eq!(parse(&buf), Hello::NotTls, "{entries:?}");
        }
        let empty = hello(&[extension(SERVER_NAME, b"")]);
        assert_eq!(parse(&empty), Hello::NotTls);
    }

    #[test]
    fn the_name_comes_back_in_lower_case() {
        assert_eq!(parse(&hello_for(b"A.Example")), sni("a.example"));
    }

    #[test]
    fn a_name_that_is_not_a_plain_host_name_is_no_sni() {
        for name in [
            &b"a\0.example"[..],
            b"a.example\0",
            b"1.2.3.4",
            b"localhost",
            b"a.example.",
            b"a\xff.example",
            b"",
        ] {
            assert_only_whole(&hello_for(name), &Hello::NoSni);
        }
    }

    #[test]
    fn encrypted_client_hello_is_ignored() {
        let name = server_name(&[(HOST_NAME, b"a.example")]);
        let buf = hello(&[extension(0xfe0d, &[0; 200]), name]);
        assert_eq!(parse(&buf), sni("a.example"));
    }

    #[test]
    fn a_hello_may_reach_the_limit_but_not_pass_it() {
        for size in [MAX_HELLO, 5000] {
            assert_only_whole(&padded(MAX_HELLO, size), &sni("a.example"));
            let over = padded(MAX_HELLO + 1, size);
            for end in [MAX_HELLO, MAX_HELLO + 1] {
                assert_eq!(parse(&over[..end]), Hello::NotTls, "{size} {end}");
            }
        }
    }

    #[test]
    fn needing_more_at_the_limit_is_refused() {
        // 1-byte records of a message that would fit in one record.
        let message = message(&[extension(21, &[0; 4000])]);
        let buf = records(&message, 1);
        assert!(buf.len() > MAX_HELLO);
        assert_eq!(parse(&buf[..MAX_HELLO]), Hello::NotTls);
        assert_eq!(parse(&buf), Hello::NotTls);
    }

    /// A stable stand-in for `cargo fuzz` (see fuzz/): a good hello with
    /// random bytes changed. It must not panic, a name must be a valid host,
    /// and more bytes must not change an answer.
    #[test]
    fn a_hello_survives_random_changes() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let split = records(&OPENSSL[5..], 40);
        let (mut names, mut refused) = (0, 0);
        for round in 0..20_000 {
            let mut buf = if round % 2 == 0 {
                OPENSSL.to_vec()
            } else {
                split.clone()
            };
            for _ in 0..1 + next() % 4 {
                let at = next() as usize % buf.len();
                buf[at] = next() as u8;
            }
            let answer = parse(&buf);
            match &answer {
                Hello::Sni(name) => {
                    assert_eq!(host::host_name(name.as_bytes()).as_ref(), Some(name));
                    names += 1;
                }
                Hello::NotTls => refused += 1,
                Hello::NeedMore | Hello::NoSni => {}
            }
            let early = parse(&buf[..next() as usize % buf.len()]);
            assert!(early == Hello::NeedMore || early == answer, "{buf:02x?}");
        }
        // The changes reach both the end of the parser and its checks.
        assert!(names > 1000 && refused > 1000, "{names} {refused}");
    }
}

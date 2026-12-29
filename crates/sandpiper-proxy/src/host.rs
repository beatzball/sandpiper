//! The one rule for a host name from a guest. The DNS and TLS parsers both
//! use it, so a name that one accepts, the other accepts too.

const MAX_HOST: usize = 253;
const MAX_LABEL: usize = 63;

/// The name in lower case, or `None` if it is not a plain host name.
///
/// A plain host name is at most 253 bytes, in two labels or more. A label is
/// 1 to 63 ASCII letters, digits and `-`, and does not start or end with `-`.
/// The last label is not all digits, so no IPv4 address is a name. A policy
/// rule cannot name anything else either (§7).
pub fn host_name(raw: &[u8]) -> Option<String> {
    if raw.len() > MAX_HOST {
        return None;
    }
    let labels: Vec<&[u8]> = raw.split(|&b| b == b'.').collect();
    let last = labels.last()?;
    if labels.len() < 2
        || !labels.iter().all(|label| is_label(label))
        || last.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    String::from_utf8(raw.to_ascii_lowercase()).ok()
}

fn is_label(label: &[u8]) -> bool {
    (1..=MAX_LABEL).contains(&label.len())
        && label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        && !label.starts_with(b"-")
        && !label.ends_with(b"-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Option<String> {
        host_name(text.as_bytes())
    }

    fn assert_accepted(text: &str) {
        assert_eq!(name(text).as_deref(), Some(text));
    }

    #[test]
    fn letters_digits_and_hyphens_are_accepted_and_nothing_else() {
        assert_accepted("a-1.example.com");
        assert_accepted("xn--bcher-kva.example");
        for bad in [
            "a_b.com",
            "a b.com",
            "a.com:443",
            "*.a.com",
            "bücher.example",
        ] {
            assert_eq!(name(bad), None, "{bad}");
        }
        assert_eq!(host_name(b"a\xff.com"), None);
    }

    #[test]
    fn the_name_comes_back_in_lower_case() {
        assert_eq!(name("API.Example.COM").as_deref(), Some("api.example.com"));
    }

    #[test]
    fn a_label_is_1_to_63_bytes() {
        assert_accepted("a.b");
        assert_accepted(&format!("{}.com", "a".repeat(63)));
        assert_eq!(name(&format!("{}.com", "a".repeat(64))), None);
        assert_eq!(name("a..com"), None);
        assert_eq!(name(".a.com"), None);
    }

    #[test]
    fn a_label_does_not_start_or_end_with_a_hyphen() {
        assert_accepted("a--b.com");
        for bad in ["-a.com", "a-.com", "a.-com", "a.com-", "-.com"] {
            assert_eq!(name(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_name_is_at_most_253_bytes() {
        // Four labels of 61 bytes, each with its dot, make 248.
        let base = format!("{}.", "a".repeat(61)).repeat(4);
        assert_accepted(&format!("{base}bbbbb"));
        assert_eq!(name(&format!("{base}bbbbbb")), None);
    }

    #[test]
    fn a_name_has_at_least_two_labels() {
        assert_accepted("example.com");
        assert_eq!(name("localhost"), None);
    }

    #[test]
    fn the_last_label_is_not_all_digits() {
        assert_accepted("1.2.3.4a");
        assert_accepted("123.com");
        assert_eq!(name("a.123"), None);
    }

    #[test]
    fn addresses_trailing_dots_nuls_and_empty_names_are_refused() {
        for bad in [
            "1.2.3.4", "::1", "[::1]", "a.com.", "a.com\0", "a\0.com", ".", "",
        ] {
            assert_eq!(name(bad), None, "{bad:?}");
        }
    }
}

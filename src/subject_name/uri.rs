use super::Subtrees;
use super::dns_name::{self, IdRole};
use crate::error::Error;

/// Returns true if the URI `name` is within `constraint`, or an error if it has no host to match.
///
/// [RFC 5280 §4.2.1.10] says:
/// > For URIs, the constraint applies to the host part of the name.  The
/// > constraint MUST be specified as a fully qualified domain name and MAY
/// > specify a host or a domain.  Examples would be "host.example.com" and
/// > ".example.com".  When the constraint begins with a period, it MAY be
/// > expanded with one or more labels.  That is, the constraint
/// > ".example.com" is satisfied by both host.example.com and
/// > my.host.example.com.  However, the constraint ".example.com" is not
/// > satisfied by "example.com".  When the constraint does not begin with
/// > a period, it specifies a host.
///
/// [RFC 5280 §4.2.1.10]: <https://www.rfc-editor.org/info/rfc5280/#section-4.2.1.10>
pub(super) fn presented_id_matches_constraint(
    name: untrusted::Input<'_>,
    constraint: untrusted::Input<'_>,
    subtrees: Subtrees,
) -> Result<bool, Error> {
    let Some(host) = host_of(name) else {
        return Err(Error::NameConstraintViolation);
    };

    Ok(dns_name::presented_id_matches_reference_id(
        host,
        IdRole::NameConstraint(subtrees),
        constraint,
    )? && (host.len() == constraint.len()
        || matches!(constraint.as_slice_less_safe(), [] | [b'.', ..])))
}

/// Returns the host in `uri`'s authority component, parsed as RFC 3986 specifies.
///
/// Returns `None` if there is no authority, it isn't valid, or its host can't be a fully qualified
/// domain name, which RFC 5280 §4.2.1.10 requires.
fn host_of(uri: untrusted::Input<'_>) -> Option<untrusted::Input<'_>> {
    let uri = uri.as_slice_less_safe();

    // RFC 3986: URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ].
    let (scheme, rest) = split_once(uri, |&b| b == b':')?;
    // scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
    let (first, scheme) = scheme.split_first()?;
    if !first.is_ascii_alphabetic()
        || !scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return None;
    }

    // An authority component is only present after a "//" following the scheme delimiter.
    let rest = rest.strip_prefix(b"//")?;

    // authority ends at the first "/", "?", or "#".
    let end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);

    // path-abempty [ "?" query ] [ "#" fragment ] follow, where
    // path-abempty = *( "/" *pchar ), query = fragment = *( pchar / "/" / "?" ),
    // pchar = unreserved / pct-encoded / sub-delims / ":" / "@"
    let (path_query, fragment) = match split_once(rest, |&b| b == b'#') {
        Some((path_query, fragment)) => (path_query, fragment),
        None => (rest, &b""[..]),
    };
    if !is_encoded(path_query, b":@/?") || !is_encoded(fragment, b":@/?") {
        return None;
    }

    // authority = [ userinfo "@" ] host [ ":" port ]
    // userinfo can't contain "@", so it ends at the first one.
    let (userinfo, host_port) = match split_once(authority, |&b| b == b'@') {
        Some((userinfo, host_port)) => (userinfo, host_port),
        None => (&b""[..], authority),
    };
    // userinfo = *( unreserved / pct-encoded / sub-delims / ":" )
    if !is_encoded(userinfo, b":") {
        return None;
    }

    // An IPv6 (or IP-future) literal is bracketed; per RFC 5280 IP hosts are not allowed.
    if host_port.first() == Some(&b'[') {
        return None;
    }

    // Since we've excluded bracketed literals above, the only remaining colon is the port
    // separator.
    let (host, port) = match split_once(host_port, |&b| b == b':') {
        Some((host, port)) => (host, port),
        None => (host_port, &b""[..]),
    };
    // reg-name = *( unreserved / pct-encoded / sub-delims )
    if host.is_empty() || !is_encoded(host, b"") {
        return None;
    }
    // port = *DIGIT
    if !port.iter().all(u8::is_ascii_digit) {
        return None;
    }

    // RFC 5280 requires a fully qualified domain name, so a wildcard can't match.
    if host.contains(&b'*') {
        return None;
    }

    let mut octets = 0;
    for label in host.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 3 || !label.iter().all(u8::is_ascii_digit) {
            octets = 0; // Not an IPv4 literal
            break;
        }
        octets += 1;
    }

    match octets {
        4 => None, // IPv4 literal
        _ => Some(untrusted::Input::from(host)),
    }
}

/// Returns true if `bytes` is made of unreserved characters, sub-delims, percent-encoded octets
/// and `extra`, as RFC 3986 defines them:
///
/// ```text
/// unreserved  = ALPHA / DIGIT / "-" / "." / "_" / "~"
/// sub-delims  = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="
/// pct-encoded = "%" HEXDIG HEXDIG
/// ```
fn is_encoded(bytes: &[u8], extra: &[u8]) -> bool {
    let mut bytes = bytes.iter();
    while let Some(&b) = bytes.next() {
        let valid = match b {
            b'%' => matches!(
                (bytes.next(), bytes.next()),
                (Some(hi), Some(lo)) if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit()
            ),
            _ => b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b) || extra.contains(&b),
        };
        if !valid {
            return false;
        }
    }
    true
}

/// `slice::split_once()` is not stable yet
fn split_once(bytes: &[u8], pred: impl FnMut(&u8) -> bool) -> Option<(&[u8], &[u8])> {
    let index = bytes.iter().position(pred)?;
    Some((&bytes[..index], &bytes[index + 1..]))
}

#[cfg(test)]
mod tests {
    use std::string::String;
    use std::{format, str};

    use iri_string::types::UriStr;
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn simple() {
        assert_eq!(host(b"https://example.com"), Some(&b"example.com"[..]));
        assert_eq!(
            host(b"https://host.example.com/path"),
            Some(&b"host.example.com"[..])
        );
    }

    #[test]
    fn port_userinfo_path_query_fragment() {
        assert_eq!(host(b"https://example.com:8443"), Some(&b"example.com"[..]));
        assert_eq!(
            host(b"https://user@example.com/p"),
            Some(&b"example.com"[..])
        );
        assert_eq!(
            host(b"https://user:pass@example.com:8443/p?q#f"),
            Some(&b"example.com"[..])
        );
        assert_eq!(host(b"https://example.com?q"), Some(&b"example.com"[..]));
        assert_eq!(host(b"https://example.com#f"), Some(&b"example.com"[..]));
    }

    #[test]
    fn no_authority() {
        assert_eq!(host(b"urn:example:animal"), None);
        assert_eq!(host(b"mailto:user@example.com"), None);
        assert_eq!(host(b"example.com"), None);
    }

    #[test]
    fn invalid_scheme() {
        assert_eq!(host(b"evil.com/x://example.com"), None);
        assert_eq!(host(b"1http://example.com"), None);
        assert_eq!(host(b"://example.com"), None);
    }

    #[test]
    fn path_query_fragment() {
        assert_eq!(
            host(b"https://example.com/a:@!$&'()*+,;=%20/?b/?#c/?"),
            Some(&b"example.com"[..])
        );
        assert_eq!(host(b"https://example.com/ x"), None);
        assert_eq!(host(b"https://example.com/%zz"), None);
        assert_eq!(host("https://example.com/\u{e9}".as_bytes()), None);
        assert_eq!(host(b"https://example.com?a\"b"), None);
        assert_eq!(host(b"https://example.com#a#b"), None);
    }

    #[test]
    fn empty_host() {
        assert_eq!(host(b"file:///path"), None);
        assert_eq!(host(b"https://:8443/p"), None);
        assert_eq!(host(b"https://user@/p"), None);
    }

    #[test]
    fn ip_literal_host() {
        assert_eq!(host(b"https://127.0.0.1/p"), None);
        assert_eq!(host(b"https://127.0.0.1:8443"), None);
        assert_eq!(host(b"https://[2001:db8::1]/p"), None);
        assert_eq!(host(b"https://[2001:db8::1]:8443"), None);
    }

    #[test]
    fn not_ip_literal() {
        // Trailing/short label counts that aren't four octets are hostnames.
        assert_eq!(host(b"https://1.2.3"), Some(&b"1.2.3"[..]));
        assert_eq!(host(b"https://1.2.3.4.5"), Some(&b"1.2.3.4.5"[..]));
        assert_eq!(host(b"https://1234.2.3.4"), Some(&b"1234.2.3.4"[..]));
    }

    #[test]
    fn wildcard_host() {
        assert_eq!(host(b"https://*.example.com/"), None);
    }

    fn host(uri: &[u8]) -> Option<&[u8]> {
        host_of(untrusted::Input::from(uri)).map(|h| h.as_slice_less_safe())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        // `host_of` only finds hosts that `iri-string`'s RFC 3986 parser also finds. It rejects
        // more, as RFC 5280 requires a fully qualified domain name.
        #[test]
        fn consistent_with_rfc3986(uri in uri_strategy()) {
            let Some(host) = host(uri.as_bytes()) else {
                return Ok(());
            };
            let parsed = UriStr::new(&uri);
            prop_assert!(parsed.is_ok(), "uri = {:?}: {:?}", uri, parsed);
            prop_assert_eq!(
                parsed.unwrap().authority_components().map(|authority| authority.host()),
                Some(str::from_utf8(host).unwrap()),
                "uri = {:?}",
                uri
            );
        }
    }

    fn uri_strategy() -> impl Strategy<Value = String> {
        let scheme = prop_oneof![
            prop::sample::select(
                &[
                    "http", "https", "ws", "wss", "ftp", "coap", "git", "spiffe", "ldap",
                ][..],
            )
            .prop_map(String::from),
            proptest::string::string_regex("[ -~]{0,8}").unwrap(),
        ];
        let host = prop_oneof![
            4 => domain(),
            1 => reg_name(),
            1 => ipv4_quad(),
            1 => ipv6_literal(),
            1 => junk(),
        ];

        (scheme, userinfo(), host, port(), tail()).prop_map(
            |(scheme, userinfo, host, port, tail)| {
                format!("{scheme}://{userinfo}{host}{port}{tail}")
            },
        )
    }

    fn domain() -> impl Strategy<Value = String> {
        let label = proptest::string::string_regex("[A-Za-z0-9_-]{1,8}").unwrap();
        prop::collection::vec(label, 1..=4).prop_map(|labels| labels.join("."))
    }

    /// Hosts that RFC 3986 allows but are mostly not DNS names.
    fn reg_name() -> impl Strategy<Value = String> {
        proptest::string::string_regex("([A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-F]{2}){0,8}").unwrap()
    }

    fn ipv4_quad() -> impl Strategy<Value = String> {
        let octet = proptest::string::string_regex("[0-9]{1,3}").unwrap();
        prop::collection::vec(octet, 4).prop_map(|octets| octets.join("."))
    }

    fn ipv6_literal() -> impl Strategy<Value = String> {
        proptest::string::string_regex("\\[(2001:db8::1|::1|::|fe80::a:b)\\]").unwrap()
    }

    fn userinfo() -> impl Strategy<Value = String> {
        let userinfo =
            proptest::string::string_regex("([A-Za-z0-9._~!$&'()*+,;=:-]|%[0-9A-F]{2}){0,8}@")
                .unwrap();
        prop_oneof![
            4 => Just(String::new()),
            2 => userinfo,
            1 => junk().prop_map(|junk| format!("{junk}@")),
        ]
    }

    fn port() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => Just(String::new()),
            1 => Just(String::from(":")),
            2 => (0..=0xffffu32).prop_map(|port| format!(":{port}")),
            1 => junk().prop_map(|junk| format!(":{junk}")),
        ]
    }

    /// Up to 8 ASCII characters that may not be valid in an authority, but don't end it.
    fn junk() -> impl Strategy<Value = String> {
        let special =
            prop::sample::select(&['\\', '@', ':', '[', ']', '%', ' ', '"', '*', '.'][..]);
        let any = (0u8..0x80)
            .prop_filter("ends the authority", |b| !matches!(b, b'/' | b'?' | b'#'))
            .prop_map(char::from);
        prop::collection::vec(prop_oneof![special, any], 0..=8).prop_map(String::from_iter)
    }

    fn tail() -> impl Strategy<Value = String> {
        let path = proptest::string::string_regex("(/[A-Za-z0-9._~-]{0,6}){0,3}").unwrap();
        let query = proptest::string::string_regex("(\\?[a-z0-9=&._-]{0,8})?").unwrap();
        let fragment = proptest::string::string_regex("(#[a-z0-9._-]{0,8})?").unwrap();
        prop_oneof![
            (path, query, fragment)
                .prop_map(|(path, query, fragment)| format!("{path}{query}{fragment}")),
            (prop::sample::select(&["/", "?", "#"][..]), tail_junk())
                .prop_map(|(start, junk)| format!("{start}{junk}")),
        ]
    }

    /// Up to 8 characters that may not be valid in a path, query or fragment, mixed with ones that
    /// are.
    fn tail_junk() -> impl Strategy<Value = String> {
        let allowed =
            proptest::string::string_regex("[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-F]{2}").unwrap();
        let special = prop::sample::select(
            &[
                ' ', '"', '<', '>', '\\', '^', '`', '{', '|', '}', '%', '#', 'é',
            ][..],
        )
        .prop_map(String::from);
        let any = (0u8..0x80).prop_map(|b| String::from(char::from(b)));
        prop::collection::vec(prop_oneof![allowed, special, any], 0..=8)
            .prop_map(|parts| parts.concat())
    }
}

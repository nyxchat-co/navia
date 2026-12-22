//! The onion allow-list: which hosts a SOCKS listener may dial.

use std::collections::HashSet;
use std::str::FromStr;

use tor_hscrypto::pk::HsId;

use crate::error::TorError;

/// At most this many hosts (the design bakes in a primary and a cold spare).
pub const MAX_ONION_HOSTS: usize = 8;

/// Validate and normalise the app's onion hosts.
///
/// Each entry must be exactly a v3 `<56 base32 chars>.onion` name: no subdomain, version 3 and a
/// correct checksum (Arti's `HsId` parser checks all of that). Names are lowercased and
/// de-duplicated. An empty list is refused: a session with nothing to dial has no purpose.
pub(crate) fn validate_hosts(hosts: &[String]) -> Result<HashSet<String>, TorError> {
    if hosts.is_empty() || hosts.len() > MAX_ONION_HOSTS {
        return Err(TorError::InvalidOnionHost);
    }
    let mut out = HashSet::new();
    for h in hosts {
        // A v3 name is 56 + 6 characters; check before parsing so that a huge string is never
        // copied and uppercased.
        if h.len() != 62 || !h.is_ascii() {
            return Err(TorError::InvalidOnionHost);
        }
        HsId::from_str(h).map_err(|_| TorError::InvalidOnionHost)?;
        out.insert(h.to_ascii_lowercase());
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Two well-formed v3 names (random keys, checksums computed with SHA3-256).
    pub(crate) const HOST_A: &str =
        "bgnzm73s35ilq7s24fnvynw3vmgctmcl4kd4rdmwnuckxegere2c5tqd.onion";
    pub(crate) const HOST_B: &str =
        "belc6tzjhzgtfh6fbb7jugxri6wwcl4ly4bsyy6knx5fd5k2zlfepwqd.onion";

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn accepts_v3_names_and_lowercases() {
        let upper = HOST_A.to_ascii_uppercase();
        let set = validate_hosts(&v(&[&upper, HOST_B, HOST_A])).unwrap();
        assert_eq!(set.len(), 2);
        assert!(set.contains(HOST_A) && set.contains(HOST_B));
    }

    #[test]
    fn refuses_everything_else() {
        let bad_checksum = {
            // HOST_A starts with "b": one changed character breaks the checksum.
            let mut s = HOST_A.to_string();
            s.replace_range(0..1, "a");
            s
        };
        let cases = [
            "".to_string(),
            "example.com".to_string(),
            "5.6.7.8".to_string(),
            // v2-length name
            "expyuzz4wqqyqhjn.onion".to_string(),
            // subdomain
            format!("www.{HOST_A}"),
            // no suffix
            HOST_A.trim_end_matches(".onion").to_string(),
            // 62 characters but not base32
            format!("{}.onion", "1".repeat(56)),
            bad_checksum,
            // non-ASCII of the right byte length
            format!("{}\u{e9}.onion", "a".repeat(54)),
        ];
        for c in cases {
            assert_eq!(
                validate_hosts(std::slice::from_ref(&c)),
                Err(TorError::InvalidOnionHost),
                "{c}"
            );
        }
        assert_eq!(validate_hosts(&[]), Err(TorError::InvalidOnionHost));
        let too_many: Vec<String> = (0..=MAX_ONION_HOSTS).map(|_| HOST_A.to_string()).collect();
        assert_eq!(validate_hosts(&too_many), Err(TorError::InvalidOnionHost));
    }
}

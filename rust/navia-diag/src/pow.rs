//! The proof of work of a report upload: `pow-v1`, unchanged, with `diag:<id>` in the DID slot.
//!
//! ```text
//! SHA-256( "nyx-pow-1" || nonce || did || n_le64 )
//! ```
//!
//! has at least `bits` leading zero bits, `nonce` being the 16 raw bytes of the mediator's
//! challenge and `did` the string [`did_slot`] returns. This is the algorithm of the mediator's
//! `pow.rs` and of `navia-tor`'s `pow_solve`, which the phones call as it is; this module is the
//! same function for the places that have no `navia-tor`: the web app and the desktop app.
//! `tests/vectors/diag-v1.json` holds the mediator's layout vectors with a `diag:` DID.

use sha2::{Digest, Sha256};

/// The domain tag, the first bytes of every preimage.
pub const DOMAIN: &[u8] = b"nyx-pow-1";
/// The length of the nonce, in bytes.
pub const NONCE_LEN: usize = 16;
/// The most bits the mediator asks of a report.
pub const MAX_BITS: u32 = 28;

/// The string that goes in the DID slot for the report `id`: `diag:<id>`, so a proof for one
/// report proves nothing for another.
#[must_use]
pub fn did_slot(id: &str) -> String {
    format!("diag:{id}")
}

fn prefix(nonce: &[u8; NONCE_LEN], did: &str) -> Sha256 {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(nonce);
    hasher.update(did.as_bytes());
    hasher
}

fn meets_with(prefix: &Sha256, bits: u32, n: u64) -> bool {
    let mut hasher = prefix.clone();
    hasher.update(n.to_le_bytes());
    let digest = hasher.finalize();
    let mut zeros = 0u32;
    for byte in digest {
        if byte == 0 {
            zeros += 8;
        } else {
            zeros += byte.leading_zeros();
            break;
        }
    }
    zeros >= bits
}

/// Whether `n` solves the challenge `nonce` for `did` at `bits`.
#[must_use]
pub fn meets(nonce: &[u8; NONCE_LEN], did: &str, bits: u32, n: u64) -> bool {
    meets_with(&prefix(nonce, did), bits, n)
}

/// The smallest `n` below `limit` that solves the challenge, one thread. `None` for `bits` above
/// [`MAX_BITS`] or when `limit` runs out first. 26 bits take about 67 million hashes on average, so
/// a caller on the web runs it in a worker and in slices.
#[must_use]
pub fn solve(nonce: &[u8; NONCE_LEN], did: &str, bits: u32, limit: u64) -> Option<u64> {
    if bits > MAX_BITS {
        return None;
    }
    let prefix = prefix(nonce, did);
    (0..limit).find(|n| meets_with(&prefix, bits, *n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solve_returns_the_smallest_counter_and_meets_agrees() {
        let nonce = [7u8; NONCE_LEN];
        let did = did_slot("ABCDE12345");
        let n = solve(&nonce, &did, 10, 1 << 20).unwrap();
        assert!(meets(&nonce, &did, 10, n));
        assert!((0..n).all(|m| !meets(&nonce, &did, 10, m)));
        assert_eq!(solve(&nonce, &did, MAX_BITS + 1, 10), None);
        assert_eq!(solve(&nonce, &did, 40, 10), None);
    }
}

//! Proof of work for the whistle-account AUTH, `pow-v1`.
//!
//! The mediator's onion listener sends a challenge `nonce` and a difficulty `bits`; the client
//! answers with a counter `n` such that
//!
//! ```text
//! SHA-256( "nyx-pow-1" || nonce || did || n_le64 )
//! ```
//!
//! has at least `bits` leading zero bits, where
//!
//! - `"nyx-pow-1"` is the 9 ASCII bytes of the domain tag,
//! - `nonce` is the 16 raw bytes of the socket's challenge (the wire form is base64url, the
//!   preimage takes the decoded bytes),
//! - `did` is the socket's DID as UTF-8, with no terminator, and
//! - `n_le64` is `n` as 8 little-endian bytes.
//!
//! The nonce has a fixed length, so the plain concatenation has no ambiguous split. Bits are
//! counted from the high bit of the first digest byte. `tests/vectors/pow-v1.json` pins the
//! layout with vectors computed by an independent Python implementation; the mediator replays the
//! same file.
//!
//! `pow_solve` returns the smallest valid `n`, whatever the thread count.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::error::TorError;

/// Domain-separation tag, first bytes of every preimage.
pub const POW_DOMAIN: &[u8] = b"nyx-pow-1";
/// Length of the challenge nonce in bytes.
pub const POW_NONCE_LEN: usize = 16;
/// Largest `bits` the solver accepts (the server caps its own ladder at 28).
pub const POW_MAX_BITS: u32 = 32;
/// Longest DID, in bytes, the solver accepts.
pub const POW_MAX_DID_LEN: usize = 1024;

/// Counters are claimed in blocks of this many; a thread checks for cancellation once per block.
const BLOCK: u64 = 1 << 14;
const MAX_THREADS: usize = 4;

/// Solver threads that are running right now (observed by the drop test).
static ACTIVE_SOLVERS: AtomicUsize = AtomicUsize::new(0);

fn check_args(nonce: &[u8], did: &str, bits: u32) -> Result<(), TorError> {
    if nonce.len() != POW_NONCE_LEN
        || did.is_empty()
        || did.len() > POW_MAX_DID_LEN
        || bits > POW_MAX_BITS
    {
        return Err(TorError::InvalidPowArgument);
    }
    Ok(())
}

/// The hasher state after the fixed part of the preimage; each trial adds only `n_le64`.
fn prefix_state(nonce: &[u8], did: &str) -> Sha256 {
    let mut h = Sha256::new();
    h.update(POW_DOMAIN);
    h.update(nonce);
    h.update(did.as_bytes());
    h
}

fn meets(prefix: &Sha256, n: u64, bits: u32) -> bool {
    let mut h = prefix.clone();
    h.update(n.to_le_bytes());
    let digest = h.finalize();
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    // bits <= 32, so the first 8 bytes always hold the bits that matter.
    u64::from_be_bytes(head).leading_zeros() >= bits
}

/// Whether `n` is a valid proof for this challenge.
///
/// # Errors
/// `TorError::InvalidPowArgument` for a nonce that is not 16 bytes, an empty or over-long DID,
/// or `bits` above 32.
#[uniffi::export]
pub fn pow_verify(nonce: Vec<u8>, did: String, bits: u32, n: u64) -> Result<bool, TorError> {
    check_args(&nonce, &did, bits)?;
    Ok(meets(&prefix_state(&nonce, &did), n, bits))
}

/// Cancels one `pow_solve` call. Create one per call; a cancelled token stays cancelled.
///
/// `Send + Sync`: the flag is an atomic, so the UI thread may cancel while the solver runs.
#[derive(Debug, Default, uniffi::Object)]
pub struct PowCancel {
    flag: AtomicBool,
}

#[uniffi::export]
impl PowCancel {
    /// A token that is not cancelled. Pass it to `pow_solve` and keep a reference to call
    /// `cancel` on. Never fails and does not block.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Ask the solver to stop. The `pow_solve` call that holds this token returns
    /// `TorError::PowCancelled` within one block of hashes. Safe to call from any thread, any
    /// number of times, and after the solve has finished (then it has no effect).
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
    }

    /// Whether `cancel` was called on this token. Does not block.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

/// Search the smallest valid `n`, on up to four threads, stopping when `stop` or `token` is set.
fn solve_blocking(
    nonce: &[u8],
    did: &str,
    bits: u32,
    token: &PowCancel,
    stop: &AtomicBool,
) -> Result<u64, TorError> {
    let prefix = prefix_state(nonce, did);
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_THREADS);
    let next_block = AtomicU64::new(0);
    // u64::MAX while nothing is found; the smallest hit once something is.
    let best = AtomicU64::new(u64::MAX);
    let cancelled = || token.is_cancelled() || stop.load(Ordering::Acquire);

    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                ACTIVE_SOLVERS.fetch_add(1, Ordering::SeqCst);
                loop {
                    if cancelled() {
                        break;
                    }
                    let block = next_block.fetch_add(1, Ordering::Relaxed);
                    let start = block.saturating_mul(BLOCK);
                    // Blocks are claimed in order, so a block that starts above `best` cannot
                    // hold a smaller proof, and neither can any later one.
                    if start >= best.load(Ordering::Acquire) {
                        break;
                    }
                    let end = start.saturating_add(BLOCK);
                    let mut n = start;
                    while n < end && n < best.load(Ordering::Relaxed) {
                        if meets(&prefix, n, bits) {
                            best.fetch_min(n, Ordering::AcqRel);
                            break;
                        }
                        n += 1;
                    }
                }
                ACTIVE_SOLVERS.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    if cancelled() {
        return Err(TorError::PowCancelled);
    }
    match best.load(Ordering::Acquire) {
        u64::MAX => Err(TorError::Internal),
        n => Ok(n),
    }
}

/// Sets the stop flag when the future is dropped (the foreign caller gave up).
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Find the smallest `n` that satisfies the challenge. Cancel it through `cancel`, or by dropping
/// the future.
///
/// The work runs on its own threads, so the future needs no tokio runtime and the caller's
/// executor stays free. Cost is about `2^bits` hashes: 20 bits is about a million.
///
/// # Errors
/// `TorError::InvalidPowArgument` as for `pow_verify`; `TorError::PowCancelled` when
/// `cancel` was called before a proof was found; `TorError::Internal` when the solver thread
/// could not start.
#[uniffi::export]
pub async fn pow_solve(
    nonce: Vec<u8>,
    did: String,
    bits: u32,
    cancel: Arc<PowCancel>,
) -> Result<u64, TorError> {
    check_args(&nonce, &did, bits)?;
    if cancel.is_cancelled() {
        return Err(TorError::PowCancelled);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let _guard = StopOnDrop(stop.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("navia-tor-pow".into())
        .spawn(move || {
            // The receiver is gone when the caller dropped the future: nothing to deliver.
            let _ = tx.send(solve_blocking(&nonce, &did, bits, &cancel, &stop));
        })
        .map_err(|_| TorError::Internal)?;
    rx.await.map_err(|_| TorError::Internal)?
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Waker};

    use serde_json::Value;

    use super::*;
    use crate::testutil::{block_on, ThreadWaker};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/pow-v1.json")).unwrap()
    }

    fn field<'a>(v: &'a Value, k: &str) -> &'a str {
        v[k].as_str().unwrap()
    }

    #[test]
    fn vector_file_matches_the_documented_layout() {
        let v = vectors();
        assert_eq!(v["version"], 1);
        assert_eq!(v["nonce_len"].as_u64().unwrap() as usize, POW_NONCE_LEN);
        assert_eq!(POW_DOMAIN, b"nyx-pow-1");
    }

    #[test]
    fn verify_replays_every_vector() {
        let v = vectors();
        for c in v["verify"].as_array().unwrap() {
            let nonce = hex::decode(field(c, "nonce_hex")).unwrap();
            let did = field(c, "did").to_string();
            let n = c["n"].as_u64().unwrap();
            let lz = u32::try_from(c["leading_zero_bits"].as_u64().unwrap()).unwrap();
            // The independent digest pins the preimage layout, including the little-endian n.
            let mut pre = POW_DOMAIN.to_vec();
            pre.extend_from_slice(&nonce);
            pre.extend_from_slice(did.as_bytes());
            pre.extend_from_slice(&n.to_le_bytes());
            assert_eq!(hex::encode(Sha256::digest(&pre)), field(c, "digest_hex"));
            // Exactly `lz` leading zero bits: valid at lz, invalid one bit higher.
            assert!(pow_verify(nonce.clone(), did.clone(), lz, n).unwrap());
            assert!(!pow_verify(nonce, did, lz + 1, n).unwrap());
        }
    }

    #[test]
    fn solve_replays_every_vector() {
        let v = vectors();
        for c in v["solve"].as_array().unwrap() {
            let nonce = hex::decode(field(c, "nonce_hex")).unwrap();
            let did = field(c, "did").to_string();
            let bits = u32::try_from(c["bits"].as_u64().unwrap()).unwrap();
            let want = c["n_min"].as_u64().unwrap();
            let got = block_on(pow_solve(
                nonce.clone(),
                did.clone(),
                bits,
                PowCancel::new(),
            ))
            .unwrap();
            assert_eq!(got, want, "smallest n for {bits} bits");
            assert!(pow_verify(nonce.clone(), did.clone(), bits, got).unwrap());
            if want > 0 {
                assert!(!pow_verify(nonce, did, bits, want - 1).unwrap());
            }
        }
    }

    #[test]
    fn solve_finds_the_smallest_n_across_blocks() {
        // 18 bits is about 262k trials: several blocks, so the threads race. A sequential scan is
        // the reference.
        let nonce = vec![7u8; POW_NONCE_LEN];
        let did = "did:peer:2.Ez6LSnyxblocks";
        let prefix = prefix_state(&nonce, did);
        let reference = (0..).find(|n| meets(&prefix, *n, 18)).unwrap();
        assert!(
            reference >= BLOCK,
            "pick a challenge whose proof spans blocks"
        );
        let got = block_on(pow_solve(nonce, did.to_string(), 18, PowCancel::new())).unwrap();
        assert_eq!(got, reference);
    }

    #[test]
    fn bits_zero_accepts_any_counter() {
        let nonce = vec![1u8; POW_NONCE_LEN];
        assert_eq!(
            block_on(pow_solve(nonce.clone(), "d".into(), 0, PowCancel::new())),
            Ok(0)
        );
        assert_eq!(pow_verify(nonce, "d".into(), 0, 123), Ok(true));
    }

    #[test]
    fn arguments_are_checked() {
        let ok = vec![0u8; POW_NONCE_LEN];
        let bad = TorError::InvalidPowArgument;
        assert_eq!(pow_verify(vec![0; 15], "d".into(), 1, 0), Err(bad));
        assert_eq!(pow_verify(vec![0; 17], "d".into(), 1, 0), Err(bad));
        assert_eq!(pow_verify(ok.clone(), String::new(), 1, 0), Err(bad));
        assert_eq!(
            pow_verify(ok.clone(), "d".repeat(POW_MAX_DID_LEN + 1), 1, 0),
            Err(bad)
        );
        assert_eq!(
            pow_verify(ok.clone(), "d".into(), POW_MAX_BITS + 1, 0),
            Err(bad)
        );
        assert_eq!(
            block_on(pow_solve(vec![0; 3], "d".into(), 1, PowCancel::new())),
            Err(bad)
        );
        assert_eq!(
            block_on(pow_solve(
                ok,
                "d".into(),
                POW_MAX_BITS + 1,
                PowCancel::new()
            )),
            Err(bad)
        );
    }

    #[test]
    fn cancel_before_and_during_the_solve() {
        let nonce = vec![9u8; POW_NONCE_LEN];
        let before = PowCancel::new();
        before.cancel();
        assert_eq!(
            block_on(pow_solve(nonce.clone(), "d".into(), 1, before)),
            Err(TorError::PowCancelled)
        );

        // 32 bits is about 4 billion trials: it only ends because of the cancel.
        let token = PowCancel::new();
        let t = token.clone();
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            t.cancel();
        });
        assert_eq!(
            block_on(pow_solve(nonce, "d".into(), POW_MAX_BITS, token)),
            Err(TorError::PowCancelled)
        );
        canceller.join().unwrap();
    }

    #[test]
    fn dropping_the_future_stops_the_threads() {
        let nonce = vec![5u8; POW_NONCE_LEN];
        let mut fut = Box::pin(pow_solve(nonce, "d".into(), POW_MAX_BITS, PowCancel::new()));
        let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        // Wait until a solver thread is really running, then drop the future.
        while ACTIVE_SOLVERS.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        drop(fut);
        // No deadline: a solver that ignores the drop would hang here (the test runner times out).
        while ACTIVE_SOLVERS.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
    }
}

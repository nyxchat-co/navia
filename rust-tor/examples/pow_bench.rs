//! Phone-side PoW cost: `pow_bench [bits...]` (default 12 16 20 22). Prints the solve time per
//! difficulty. Run it on a device build to size the server's ladder.

use std::time::Instant;

use navia_tor::pow::{pow_solve, pow_verify, PowCancel, POW_NONCE_LEN};

#[tokio::main]
async fn main() {
    let bits: Vec<u32> = {
        let given: Vec<u32> = std::env::args()
            .skip(1)
            .filter_map(|a| a.parse().ok())
            .collect();
        if given.is_empty() {
            vec![12, 16, 20, 22]
        } else {
            given
        }
    };
    let nonce = vec![0x5au8; POW_NONCE_LEN];
    let did = "did:peer:2.Ez6LSbench";
    for b in bits {
        let t = Instant::now();
        let n = pow_solve(nonce.clone(), did.to_string(), b, PowCancel::new())
            .await
            .expect("solve");
        println!(
            "BITS={b} N={n} SECONDS={:.3} VALID={}",
            t.elapsed().as_secs_f64(),
            pow_verify(nonce.clone(), did.to_string(), b, n).expect("verify")
        );
    }
}

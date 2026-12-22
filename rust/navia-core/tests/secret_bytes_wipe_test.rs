//! `NaviaSecretBytes` leaves no plaintext behind on the paths UniFFI drives it through.
//!
//! A counting global allocator looks at each block of a marker size just before it is freed and
//! records whether every byte was zero. Each marker size belongs to one test, so the tests can run
//! in parallel.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use navia_core::ffi::types::NaviaSecretBytes;
use navia_core::UniFfiTag;

const WRITE_LEN: usize = 1237;
const LOWER_LEN: usize = 1249;
const LIFT_LEN: usize = 1259;
// Frames a lifted value arrives in: the 4-byte length prefix plus the value.
const LIFT_FRAME_LEN: usize = LIFT_LEN + 4;
// A plain `Vec<u8>`, as the old `custom_type!` converter freed it: proves the spy sees dirty blocks.
const CONTROL_LEN: usize = 1277;

const SIZES: [usize; 5] = [WRITE_LEN, LOWER_LEN, LIFT_LEN, LIFT_FRAME_LEN, CONTROL_LEN];

static ZEROED: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];
static DIRTY: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];

struct Spy;

// SAFETY: every call forwards to `System`; the spy only reads the block before it is freed.
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(slot) = SIZES.iter().position(|size| *size == layout.size()) {
            // SAFETY: the block is live and `layout.size()` bytes long until `System.dealloc`.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            let counter = if block.iter().all(|byte| *byte == 0) {
                &ZEROED[slot]
            } else {
                &DIRTY[slot]
            };
            counter.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static SPY: Spy = Spy;

fn slot(len: usize) -> usize {
    SIZES.iter().position(|size| *size == len).unwrap()
}

fn zeroed(len: usize) -> usize {
    ZEROED[slot(len)].load(Ordering::SeqCst)
}

fn dirty(len: usize) -> usize {
    DIRTY[slot(len)].load(Ordering::SeqCst)
}

#[test]
fn the_spy_sees_a_plain_vec_freed_with_its_bytes() {
    drop(vec![0xA5u8; CONTROL_LEN]);
    assert_eq!(dirty(CONTROL_LEN), 1);
    assert_eq!(zeroed(CONTROL_LEN), 0);
}

#[test]
fn write_wipes_the_original_allocation() {
    let secret = NaviaSecretBytes::new(vec![0xA5u8; WRITE_LEN]);
    let mut buf = Vec::new();
    <NaviaSecretBytes as uniffi::Lower<UniFfiTag>>::write(secret, &mut buf);

    assert_eq!(buf.len(), 4 + WRITE_LEN);
    assert!(buf[4..].iter().all(|byte| *byte == 0xA5));
    assert_eq!(zeroed(WRITE_LEN), 1, "the original block was freed zeroed");
    assert_eq!(dirty(WRITE_LEN), 0, "no plaintext block was freed");
}

#[test]
fn lower_wipes_the_original_allocation() {
    let secret = NaviaSecretBytes::new(vec![0xA5u8; LOWER_LEN]);
    let lowered = <NaviaSecretBytes as uniffi::Lower<UniFfiTag>>::lower(secret);

    assert_eq!(zeroed(LOWER_LEN), 1, "the original block was freed zeroed");
    assert_eq!(dirty(LOWER_LEN), 0, "no plaintext block was freed");
    drop(lowered.destroy_into_vec());
}

#[test]
fn lift_wipes_the_transfer_vector_and_the_lifted_copy() {
    let mut frame = Vec::with_capacity(LIFT_FRAME_LEN);
    frame.extend_from_slice(&(LIFT_LEN as i32).to_be_bytes());
    frame.extend_from_slice(&[0xA5u8; LIFT_LEN]);
    let buffer = uniffi::RustBuffer::from_vec(frame);

    let lifted = <NaviaSecretBytes as uniffi::Lift<UniFfiTag>>::try_lift(buffer).unwrap();
    assert_eq!(&lifted[..], &[0xA5u8; LIFT_LEN][..]);
    assert_eq!(
        zeroed(LIFT_FRAME_LEN),
        1,
        "the transfer vector was freed zeroed"
    );
    assert_eq!(dirty(LIFT_FRAME_LEN), 0);

    drop(lifted);
    assert_eq!(zeroed(LIFT_LEN), 1, "the lifted copy was freed zeroed");
    assert_eq!(dirty(LIFT_LEN), 0);
}

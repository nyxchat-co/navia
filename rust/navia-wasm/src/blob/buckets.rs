//! The size classes of a blob, the rule senders apply before encrypting:
//!
//! ```text
//! padded_size(L) = 65 536                                          for L <= 65 536
//!                = ceil(L / 2^(E-2)) * 2^(E-2),  2^E < L <= 2^(E+1)    otherwise
//!                  (never above 104 857 600)
//! ```
//!
//! It rounds a length up to one of four sizes per octave, 1.25, 1.5, 1.75 and 2 times `2^E`, with
//! a 64 KiB floor: 65 537 → 81 920, 200 000 → 229 376, 10 000 000 → 10 485 760. The padding is at
//! most a quarter of the length (about 11% on average), and the size an observer sees names one of
//! four classes per octave. The 2 MiB of an organisation image and 10 MiB are classes. The
//! mediator grants an upload only at a class (the `ct_size` of one), so a sender that drifts fails
//! at once; receivers accept any `padded_size ≥ size`, so the format does not change.

use super::format::MAX_PADDED_SIZE;

/// The smallest `padded_size`: every length up to it pads to it, one chunk of 64 KiB.
pub const FLOOR: u64 = 65_536;

/// The padded size a sender gives content of `length` bytes.
///
/// `None` for a length above the 100 MiB cap of a descriptor's `padded_size`: no class holds it.
/// The cap is a class of its own and not a multiple of the step of its octave, so a length above
/// 100 663 296 pads to the cap.
#[must_use]
pub const fn padded_size(length: u64) -> Option<u64> {
    if length > MAX_PADDED_SIZE {
        return None;
    }
    if length <= FLOOR {
        return Some(FLOOR);
    }
    // 2^E < length <= 2^(E+1), so E = floor(log2(length - 1)): from 16 to 26.
    let exponent = u64::BITS - 1 - (length - 1).leading_zeros();
    let step = 1u64 << (exponent - 2);
    let padded = length.div_ceil(step) * step;
    if padded > MAX_PADDED_SIZE {
        Some(MAX_PADDED_SIZE)
    } else {
        Some(padded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every class, listed rather than computed from a length: the floor, then four per octave
    /// from 2^16, and the cap.
    fn classes() -> Vec<u64> {
        let mut classes = vec![FLOOR];
        for exponent in 16..=26u32 {
            for quarter in 5..=8u64 {
                classes.push((quarter << exponent) / 4);
            }
        }
        classes.retain(|&class| class <= MAX_PADDED_SIZE);
        classes.push(MAX_PADDED_SIZE);
        classes.dedup();
        classes
    }

    /// The smallest class that holds `length`.
    fn by_listing(length: u64) -> u64 {
        *classes()
            .iter()
            .find(|&&class| class >= length)
            .expect("a class holds it")
    }

    #[test]
    fn it_agrees_with_listing_the_classes_for_every_length_up_to_four_mebibytes() {
        let classes = classes();
        let mut next = 0;
        for length in 0..=4 * 1_048_576u64 {
            while classes[next] < length {
                next += 1;
            }
            assert_eq!(
                padded_size(length),
                Some(classes[next]),
                "padded_size({length})"
            );
        }
    }

    #[test]
    fn it_agrees_with_listing_the_classes_across_the_whole_range() {
        let mut length = 0u64;
        while length <= MAX_PADDED_SIZE {
            assert_eq!(
                padded_size(length),
                Some(by_listing(length)),
                "padded_size({length})"
            );
            length += 997 + length / 1_000;
        }
        // and either side of every class
        for class in classes() {
            for length in [class - 1, class, class + 1] {
                if length <= MAX_PADDED_SIZE {
                    assert_eq!(
                        padded_size(length),
                        Some(by_listing(length)),
                        "padded_size({length})"
                    );
                }
            }
        }
    }

    #[test]
    fn there_are_four_classes_per_octave_above_the_floor() {
        let classes = classes();
        // 64 KiB, then four classes of each octave: 81 920, 98 304, 114 688, 131 072, and so on.
        assert_eq!(classes[0], FLOOR);
        assert_eq!(classes[1], 81_920);
        assert_eq!(classes[4], 131_072);
        assert!(classes.contains(&2_097_152) && classes.contains(&10_485_760));
        assert_eq!(classes.last(), Some(&MAX_PADDED_SIZE));
        for pair in classes.windows(2) {
            assert!(pair[0] < pair[1]);
        }
    }

    #[test]
    fn it_never_shrinks_is_monotonic_and_adds_at_most_a_quarter() {
        let mut previous = 0;
        let mut length = 0u64;
        while length <= MAX_PADDED_SIZE {
            let padded = padded_size(length).expect("fits");
            assert!(padded >= length, "padded_size({length}) = {padded} shrinks");
            assert!(
                padded >= previous,
                "padded_size({length}) = {padded} is not monotonic"
            );
            assert!(padded <= MAX_PADDED_SIZE);
            if length > FLOOR {
                // (padded - length) / length <= 0.25, in integers
                assert!(
                    (padded - length) * 4 <= length,
                    "padded_size({length}) = {padded}"
                );
            }
            previous = padded;
            length += 991 + length / 1_000;
        }
    }

    #[test]
    fn it_is_idempotent_and_every_class_is_its_own_padding() {
        for class in classes() {
            assert_eq!(padded_size(class), Some(class));
        }
        for length in [0, 1, 65_537, 482_113, 10_000_000, 104_857_599] {
            let padded = padded_size(length).expect("fits");
            assert_eq!(padded_size(padded), Some(padded));
        }
    }

    #[test]
    fn a_length_over_the_cap_has_no_class() {
        assert_eq!(padded_size(MAX_PADDED_SIZE + 1), None);
        assert_eq!(padded_size(u64::MAX), None);
        assert_eq!(padded_size(1 << 63), None);
    }
}

//! A systematic Reed-Solomon code over GF(2^8) with the polynomial 0x11D. Chunk `i` of an object
//! is the evaluation at the field element `i` of the polynomial through the data chunks, which
//! sit at the points `0..k`. An object has at most 256 chunks. The data is public, so nothing
//! here is constant time.

use super::{Cursor, CHUNK};

const POLY: u16 = 0x11D;

const fn tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= POLY;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}

const TABLES: ([u8; 512], [u8; 256]) = tables();

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    TABLES.0[usize::from(TABLES.1[usize::from(a)]) + usize::from(TABLES.1[usize::from(b)])]
}

/// The inverse of a non-zero element.
fn inv(a: u8) -> u8 {
    TABLES.0[255 - usize::from(TABLES.1[usize::from(a)])]
}

/// `ℓ_m(x)`: the Lagrange basis polynomial of the data point `m` among the points `0..k`.
fn basis(k: usize, m: u8, x: u8) -> u8 {
    (0..k)
        .map(|t| t as u8)
        .filter(|&t| t != m)
        .fold(1, |acc, t| mul(acc, mul(x ^ t, inv(m ^ t))))
}

/// Chunk `index` of an object whose length is a multiple of [`CHUNK`].
pub(super) fn chunk(object: &[u8], index: u8) -> [u8; CHUNK] {
    let data = object.as_chunks::<CHUNK>().0;
    if let Some(own) = data.get(usize::from(index)) {
        return *own;
    }
    let mut out = [0u8; CHUNK];
    for (m, block) in (0u8..).zip(data) {
        let weight = basis(data.len(), m, index);
        for (o, b) in out.iter_mut().zip(block) {
            *o ^= mul(*b, weight);
        }
    }
    out
}

/// The chunks of one object received so far, by index.
#[derive(Clone)]
pub(super) struct Chunks {
    k: usize,
    have: Vec<(u8, [u8; CHUNK])>,
}

impl Chunks {
    pub(super) fn new(k: usize) -> Self {
        Self {
            k,
            have: Vec::with_capacity(k),
        }
    }

    /// Keeps the first chunk of an index and ignores the rest, and ignores everything once `k`
    /// chunks are held.
    pub(super) fn add(&mut self, index: u8, chunk: &[u8; CHUNK]) {
        if self.have.len() >= self.k {
            return;
        }
        if let Err(at) = self.have.binary_search_by_key(&index, |(i, _)| *i) {
            self.have.insert(at, (index, *chunk));
        }
    }

    /// The object, once `k` chunks are held. Whether it is the right one is for the caller's MAC.
    pub(super) fn object(&self) -> Option<Vec<u8>> {
        if self.have.len() < self.k {
            return None;
        }
        let held = &self.have[..self.k];
        let mut object = vec![0u8; self.k * CHUNK];
        for (m, out) in (0u8..).zip(object.as_chunks_mut::<CHUNK>().0) {
            for (r, (xr, value)) in held.iter().enumerate() {
                let weight = held
                    .iter()
                    .enumerate()
                    .filter(|&(s, _)| s != r)
                    .fold(1, |acc, (_, (xs, _))| mul(acc, mul(m ^ xs, inv(xr ^ xs))));
                for (o, v) in out.iter_mut().zip(value) {
                    *o ^= mul(*v, weight);
                }
            }
        }
        Some(object)
    }

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        out.push(self.have.len() as u8);
        for (index, chunk) in &self.have {
            out.push(*index);
            out.extend_from_slice(chunk);
        }
    }

    /// A set of `k` chunks with at most `bound` held, in strictly rising index order.
    pub(super) fn read(k: usize, bound: usize, cursor: &mut Cursor<'_>) -> Option<Self> {
        let count = usize::from(cursor.u8()?);
        if count > bound {
            return None;
        }
        let mut set = Self::new(k);
        let mut previous = None;
        for _ in 0..count {
            let index = cursor.u8()?;
            if previous.is_some_and(|p| p >= index) {
                return None;
            }
            previous = Some(index);
            set.have.push((index, *cursor.take::<CHUNK>()?));
        }
        Some(set)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn reference_mul(mut a: u16, mut b: u16) -> u8 {
        let mut product = 0u16;
        while b != 0 {
            if b & 1 == 1 {
                product ^= a;
            }
            a <<= 1;
            if a & 0x100 != 0 {
                a ^= POLY;
            }
            b >>= 1;
        }
        product as u8
    }

    #[test]
    fn field_multiplication_matches_the_bitwise_reference() {
        for a in 0..=255u16 {
            for b in 0..=255u16 {
                assert_eq!(
                    mul(a as u8, b as u8),
                    reference_mul(a, b),
                    "{a:#04x} * {b:#04x}"
                );
            }
        }
    }

    #[test]
    fn every_non_zero_element_has_an_inverse() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a:#04x}");
        }
    }

    fn object(k: usize, seed: &[u8]) -> Vec<u8> {
        seed.iter().copied().cycle().take(k * CHUNK).collect()
    }

    fn feed(k: usize, object: &[u8], indexes: &[u8]) -> Chunks {
        let mut held = Chunks::new(k);
        for &i in indexes {
            held.add(i, &chunk(object, i));
        }
        held
    }

    proptest! {
        #[test]
        fn any_k_distinct_chunks_decode(
            k in prop::sample::select(vec![1usize, 5, 35, 38]),
            seed in prop::collection::vec(any::<u8>(), 1..64),
            order in Just((0..=255u8).collect::<Vec<_>>()).prop_shuffle(),
        ) {
            let object = object(k, &seed);
            let held = feed(k, &object, &order[..k]);
            prop_assert_eq!(held.object(), Some(object));
        }

        #[test]
        fn k_minus_one_chunks_do_not_complete(
            k in prop::sample::select(vec![1usize, 5, 35, 38]),
            seed in prop::collection::vec(any::<u8>(), 1..64),
            order in Just((0..=255u8).collect::<Vec<_>>()).prop_shuffle(),
        ) {
            let object = object(k, &seed);
            prop_assert_eq!(feed(k, &object, &order[..k - 1]).object(), None);
        }

        #[test]
        fn the_first_k_chunks_are_the_data(
            k in prop::sample::select(vec![1usize, 5, 35, 38]),
            seed in prop::collection::vec(any::<u8>(), 1..64),
        ) {
            let object = object(k, &seed);
            for i in 0..k {
                prop_assert_eq!(&chunk(&object, i as u8)[..], &object[i * CHUNK..(i + 1) * CHUNK]);
            }
        }

        #[test]
        fn a_repeated_index_changes_nothing(
            k in prop::sample::select(vec![5usize, 35, 38]),
            seed in prop::collection::vec(any::<u8>(), 1..64),
            indexes in prop::collection::vec(any::<u8>(), 1..60),
        ) {
            let object = object(k, &seed);
            let once = feed(k, &object, &indexes);
            let twice = feed(k, &object, &[indexes.clone(), indexes.clone()].concat());
            prop_assert_eq!(once.have, twice.have);
        }

        #[test]
        fn a_wrapped_run_decodes(
            k in prop::sample::select(vec![35usize, 38]),
            seed in prop::collection::vec(any::<u8>(), 1..64),
            start in any::<u8>(),
        ) {
            let object = object(k, &seed);
            let indexes: Vec<u8> = (0..k).map(|i| start.wrapping_add(i as u8)).collect();
            prop_assert_eq!(feed(k, &object, &indexes).object(), Some(object));
        }
    }
}

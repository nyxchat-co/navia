//! Blinding and unblinding of a token batch.
//!
//! A token is `type(2) || nonce(32) || challenge_digest(32) || token_key_id(32) ||
//! authenticator(256)`, 354 bytes. The first 98 bytes are the `token_input` the issuer signs
//! blind. A request is `n` concatenated `TokenRequest`s, `type(2) || truncated_key_id(1) ||
//! blinded_msg(256)`; the response is `n` concatenated 256-byte blind signatures in the same
//! order.
//!
//! The challenge is one value for everybody: type 2, the issuer host, an empty redemption context
//! and empty origin info. Any per-user value in it would split the anonymity set.
//!
//! The state the client keeps between request and response carries the key it blinded for, so
//! finalizing needs no document: the key was verified when the batch was blinded, and a state that
//! someone else rewrote yields tokens the mediator refuses. Per token it needs only the nonce and
//! the blinding secret: the blinded message is not used to unblind, and the token input is rebuilt
//! from the nonce.
//!
//! ```text
//! state = version(1) = 1 || spki_len(2, big endian) || spki || challenge_digest(32)
//!         || n(4, big endian) || n x ( nonce(32) || blinding_secret(256) )
//! ```

use blind_rsa_signatures::reexports::rsa::rand_core::CryptoRng;
use blind_rsa_signatures::{
    BlindMessage, BlindSignature, BlindingResult, DefaultRng, PublicKeySha384PSSDeterministic,
    Secret,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::keys::{is_epoch, verify_keys_document, KeyEntry, MAX_BATCH};
use super::PayError;

type PublicKey = PublicKeySha384PSSDeterministic;

/// `token_type` of the scheme.
const TOKEN_TYPE: u16 = 2;
/// `Nk`: the RSA modulus size, hence the size of a blinded message, a blind signature and an
/// authenticator.
pub const NK: usize = 256;
/// `token_type(2) || truncated_token_key_id(1) || blinded_msg(Nk)`.
pub const REQUEST_LEN: usize = 2 + 1 + NK;
/// `token_type(2) || nonce(32) || challenge_digest(32) || token_key_id(32) || authenticator(Nk)`.
pub const TOKEN_LEN: usize = TOKEN_INPUT_LEN + NK;

const TOKEN_INPUT_LEN: usize = 2 + 32 + 32 + 32;
const STATE_VERSION: u8 = 1;
const STATE_ITEM_LEN: usize = 32 + NK;

/// The result of [`blind_batch`].
pub struct Blinded {
    /// `n` concatenated `TokenRequest`s, to send to the issuer.
    pub request: Vec<u8>,
    /// The blinding state, to store before the request is sent and to pass to
    /// [`finalize_batch`]. It holds secrets.
    pub state: Vec<u8>,
}

/// A key of the keys document with what a token commits to besides the nonce.
pub(super) struct TokenKey {
    public: PublicKey,
    spki: Vec<u8>,
    key_id: [u8; 32],
    challenge_digest: [u8; 32],
}

impl TokenKey {
    /// A usable RSA-2048 PSS key and the digest of the challenge its tokens commit to.
    pub(super) fn new(spki: &[u8], challenge_digest: [u8; 32]) -> Result<Self, PayError> {
        Ok(Self {
            public: public_key(spki)?,
            spki: spki.to_vec(),
            key_id: Sha256::digest(spki).into(),
            challenge_digest,
        })
    }

    /// Reads a key entry of a verified keys document, and refuses one whose parts disagree.
    pub(super) fn from_entry(entry: &KeyEntry) -> Result<Self, PayError> {
        let name = entry.issuer_onion.as_bytes();
        if !is_epoch(&entry.epoch) || name.is_empty() || name.len() > 255 {
            return Err(PayError::InvalidArgument);
        }
        let key = Self::new(&entry.spki, Sha256::digest(challenge(name)).into())?;
        if key.key_id != entry.key_id {
            return Err(PayError::InvalidArgument);
        }
        Ok(key)
    }

    fn token_input(&self, nonce: &[u8; 32]) -> [u8; TOKEN_INPUT_LEN] {
        let mut input = [0u8; TOKEN_INPUT_LEN];
        input[..2].copy_from_slice(&TOKEN_TYPE.to_be_bytes());
        input[2..34].copy_from_slice(nonce);
        input[34..66].copy_from_slice(&self.challenge_digest);
        input[66..].copy_from_slice(&self.key_id);
        input
    }
}

/// Length of the RSASSA-PSS SPKI of a 2048-bit key.
const SPKI_LEN: usize = 342;

/// An RSA-2048 PSS (SHA-384) key from its SPKI, only when the SPKI is exactly the canonical
/// encoding of that key: what is hashed into the key id is then what blinds and verifies. The
/// library admits other modulus sizes than the scheme's 256-byte fields, so the length is pinned.
pub(super) fn public_key(spki: &[u8]) -> Result<PublicKey, PayError> {
    let key = PublicKey::from_spki(spki).map_err(|_| PayError::InvalidArgument)?;
    match key.to_spki() {
        Ok(canonical) if canonical == spki && spki.len() == SPKI_LEN => Ok(key),
        _ => Err(PayError::InvalidArgument),
    }
}

/// The fixed `TokenChallenge`: `type(2) || u16 len || issuer_name || redemption_context<0..32>
/// (one zero byte: empty) || origin_info<0..2^16-1> (two zero bytes: empty)`.
fn challenge(issuer_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 2 + issuer_name.len() + 1 + 2);
    out.extend_from_slice(&TOKEN_TYPE.to_be_bytes());
    out.extend_from_slice(&(issuer_name.len() as u16).to_be_bytes());
    out.extend_from_slice(issuer_name);
    out.push(0);
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

/// Blinds `n` fresh tokens for the key of `epoch` in a keys document.
///
/// The document is verified here, with the same checks as [`verify_keys_document`], and the key
/// is taken out of it: a caller cannot hand in a key that never went through the directory
/// signature, which is what keeps a tagging key out. `n` should be the document's `batch`, so that
/// every client asks for the same number.
///
/// The returned state holds the blinding secrets: store it before the request leaves the device,
/// so a crash between send and receive loses nothing.
///
/// # Errors
///
/// - Everything [`verify_keys_document`] returns
/// - `UnknownEpoch`: the document has no key for `epoch`
/// - `InvalidArgument`: `n` is zero or above [`MAX_BATCH`]
/// - `Internal`: a blinded message cannot be formed
pub fn blind_batch(
    json: &str,
    directory_public_key: &[u8],
    min_version: u64,
    now: i64,
    epoch: &str,
    n: u32,
) -> Result<Blinded, PayError> {
    let document = verify_keys_document(json, directory_public_key, min_version, now)?;
    let entry = document
        .keys
        .iter()
        .find(|key| key.epoch == epoch)
        .ok_or(PayError::UnknownEpoch)?;
    blind_items(&TokenKey::from_entry(entry)?, n, &mut DefaultRng)
}

pub(super) fn blind_items<R: CryptoRng + ?Sized>(
    key: &TokenKey,
    n: u32,
    rng: &mut R,
) -> Result<Blinded, PayError> {
    if n == 0 || n > MAX_BATCH {
        return Err(PayError::InvalidArgument);
    }
    let count = n as usize;
    let mut request = Vec::with_capacity(count * REQUEST_LEN);
    let mut state = Zeroizing::new(Vec::with_capacity(
        1 + 2 + key.spki.len() + 32 + 4 + count * STATE_ITEM_LEN,
    ));
    state.push(STATE_VERSION);
    state.extend_from_slice(&(key.spki.len() as u16).to_be_bytes());
    state.extend_from_slice(&key.spki);
    state.extend_from_slice(&key.challenge_digest);
    state.extend_from_slice(&n.to_be_bytes());

    for _ in 0..count {
        let mut nonce = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *nonce);
        let input = key.token_input(&nonce);
        let mut blinded = key
            .public
            .blind(rng, input)
            .map_err(|_| PayError::Internal)?;
        let secret = Zeroizing::new(std::mem::take(&mut blinded.secret.0));
        // The library signs with the key it was given, so a key of another size shows only here.
        if blinded.blind_message.len() != NK || secret.len() != NK {
            return Err(PayError::InvalidArgument);
        }
        request.extend_from_slice(&TOKEN_TYPE.to_be_bytes());
        request.push(key.key_id[31]);
        request.extend_from_slice(&blinded.blind_message);
        state.extend_from_slice(&*nonce);
        state.extend_from_slice(&secret);
    }
    Ok(Blinded {
        request,
        state: std::mem::take(&mut *state),
    })
}

/// Unblinds the issuer's `response` into `n` tokens, each 354 bytes, in request order.
///
/// The key comes from `state`. Every signature is verified under it; if any one is wrong no token
/// is returned, so a partly signed batch is never half used.
///
/// # Errors
///
/// - `BadState`: `state` is not what [`blind_batch`] returned
/// - `BadResponse`: `response` is not `n` signatures long, or a signature does not verify
pub fn finalize_batch(state: &[u8], response: &[u8]) -> Result<Vec<Vec<u8>>, PayError> {
    finalize_items(state, response)
}

/// The key, the count and the items of a stored state.
fn parse_state(state: &[u8]) -> Result<(TokenKey, usize, &[u8]), PayError> {
    let bad = PayError::BadState;
    let (&version, rest) = state.split_first().ok_or(bad)?;
    let (spki_len, rest) = rest.split_at_checked(2).ok_or(bad)?;
    let spki_len = usize::from(u16::from_be_bytes([spki_len[0], spki_len[1]]));
    let (spki, rest) = rest.split_at_checked(spki_len).ok_or(bad)?;
    let (digest, rest) = rest.split_at_checked(32).ok_or(bad)?;
    let (count, items) = rest.split_at_checked(4).ok_or(bad)?;
    let count = u32::from_be_bytes([count[0], count[1], count[2], count[3]]);
    if version != STATE_VERSION
        || count == 0
        || count > MAX_BATCH
        || items.len() != count as usize * STATE_ITEM_LEN
    {
        return Err(bad);
    }
    let digest: [u8; 32] = digest.try_into().map_err(|_| bad)?;
    let key = TokenKey::new(spki, digest).map_err(|_| bad)?;
    Ok((key, count as usize, items))
}

pub(super) fn finalize_items(state: &[u8], response: &[u8]) -> Result<Vec<Vec<u8>>, PayError> {
    let (key, count, items) = parse_state(state)?;
    if response.len() != count * NK {
        return Err(PayError::BadResponse);
    }

    let mut tokens = Vec::with_capacity(count);
    // Both lengths were checked above, so the chunks leave no remainder.
    let items = items.as_chunks::<STATE_ITEM_LEN>().0;
    let signatures = response.as_chunks::<NK>().0;
    for (item, signature) in items.iter().zip(signatures) {
        let (nonce, secret) = item.split_at(32);
        let input = key.token_input(nonce.try_into().map_err(|_| PayError::BadState)?);
        let unblind = BlindingResult {
            blind_message: BlindMessage(Vec::new()),
            secret: Secret(secret.to_vec()),
            msg_randomizer: None,
        };
        let finalized = key
            .public
            .finalize(&BlindSignature(signature.to_vec()), &unblind, input);
        let mut unblind = unblind;
        unblind.secret.0.zeroize();
        let authenticator = finalized.map_err(|_| PayError::BadResponse)?;
        let mut token = Vec::with_capacity(TOKEN_LEN);
        token.extend_from_slice(&input);
        token.extend_from_slice(authenticator.as_ref());
        tokens.push(token);
    }
    Ok(tokens)
}

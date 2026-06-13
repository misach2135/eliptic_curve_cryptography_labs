//! Cross-cutting primitives shared by ECDH, ECIES and ECDSA: a CSPRNG-backed
//! scalar generator, the key-derivation function, and the byte/integer
//! conversions the protocols agree on.

use crypto_bigint::{RandomMod, U256};
use sha2::Digest;
use sha3::Sha3_256;

use crate::ec::{Curve, P224};

/// Bytes needed to hold a field element / scalar: `ceil(bitlen(p) / 8) = 28`
/// for P-224. We serialise to exactly this many big-endian bytes everywhere a
/// fixed-width encoding is required (KDF input, RFC 6979 octet strings).
pub const FIELD_BYTES: usize = 28;

pub trait PKCClient {
    type Error;
    type Message;
    type Ciphertext;

    fn encrypt(&self, message: Self::Message) -> Result<Self::Ciphertext, Self::Error>;
    fn decrypt(&self, ciphertext: Self::Ciphertext) -> Result<Self::Message, Self::Error>;
}

pub trait Signer {
    type Error;
    type Signature;
    type Message;

    fn sign(&self, message: Self::Message) -> Result<Self::Signature, Self::Error>;
    fn verify(
        &self,
        signature: Self::Signature,
        message: Self::Message,
    ) -> Result<bool, Self::Error>;
}

/// Uniformly random scalar in `[1, n-1]` drawn from the OS CSPRNG.
///
/// `random_mod_vartime` rejection-samples in `[0, n)`; we resample the (astronomically
/// unlikely) zero so the result is a valid private key / nonce.
pub fn random_scalar() -> U256 {
    let mut rng = rand::rng();
    loop {
        let k = U256::random_mod_vartime(&mut rng, &P224::N);
        if k != U256::ZERO {
            return k;
        }
    }
}

/// Big-endian integer from up to 32 bytes, left-padding with zeros.
pub fn u256_from_be(bytes: &[u8]) -> U256 {
    assert!(bytes.len() <= 32, "more than 256 bits of input");
    let mut buf = [0u8; 32];
    buf[32 - bytes.len()..].copy_from_slice(bytes);
    U256::from_be_slice(&buf)
}

/// Fixed-width big-endian encoding of a scalar to `FIELD_BYTES` bytes
/// (RFC 6979 `int2octets`). The value must fit in 224 bits.
pub fn int2octets(x: &U256) -> [u8; FIELD_BYTES] {
    let full = x.to_be_bytes(); // 32 bytes, big-endian
    let mut out = [0u8; FIELD_BYTES];
    out.copy_from_slice(&full.as_ref()[32 - FIELD_BYTES..]);
    out
}

/// RFC 6979 / FIPS 186 `bits2int`: interpret `data` as a big-endian integer and
/// keep its leftmost `bitlen(n)` bits. For SHA-256 (256 bits) over P-224 this
/// always discards the low 32 bits — without it ECDSA on P-224 is incompatible.
pub fn bits2int(data: &[u8]) -> U256 {
    let x = u256_from_be(data);
    let blen = 8 * data.len() as u32;
    let qlen = P224::N.bits_vartime();
    if blen > qlen {
        x.shr_vartime(blen - qlen)
    } else {
        x
    }
}

/// RFC 6979 `bits2octets`: `bits2int(data)` reduced mod `n`, re-encoded to
/// `FIELD_BYTES` big-endian bytes.
pub fn bits2octets(data: &[u8]) -> [u8; FIELD_BYTES] {
    let z = bits2int(data).rem(&P224::N);
    int2octets(&z)
}

/// Derives a fixed-length symmetric key from an ECDH shared secret.
///
/// The shared secret is the x-coordinate `S_x` of the shared point; a raw field
/// element is the wrong shape for a symmetric key, so we hash its canonical
/// `FIELD_BYTES` big-endian encoding with SHA3-256 (§3.4 of the brief).
pub fn kdf(shared_x: &U256) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(int2octets(shared_x));
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

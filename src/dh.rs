//! The three classical elliptic-curve protocols on P-224, built on top of the
//! curve layer in [`crate::ec`] and the shared primitives in [`crate::common`]:
//!
//! * **ECDH** — [`SecureCryptographicModule::key_agreement`];
//! * **ECIES** — [`ecies_encrypt`] / [`SecureCryptographicModule::decrypt`];
//! * **ECDSA** — [`SecureCryptographicModule::sign`] / [`ecdsa_verify`].
//!
//! The private-key operations live behind [`SecureCryptographicModule`] so the
//! secret scalar never leaves the module. Operations that only need a public
//! key (encrypting to a recipient, verifying a signature) are free functions.

use crypto_bigint::U256;
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::common::{FIELD_BYTES, bits2int, bits2octets, int2octets, kdf, random_scalar};
use crate::ec::{Curve, CurvePoint, P224, Point};

pub type P224Point = CurvePoint<'static, P224, U256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Scalar is zero or `>= n` (out of the valid private-key range `[1, n-1]`).
    InvalidPrivateKey,
    /// Received point fails the curve equation or has an out-of-field
    /// coordinate. Rejecting these is what prevents invalid-curve attacks.
    PointNotOnCurve,
    /// Point at infinity where an affine point is required.
    InfinityPoint,
    InvalidCiphertext,
    InvalidSignature,
}

/// ECIES envelope: the ephemeral public point, the XOR-wrapped message key and
/// the encrypted payload. Variable-length messages are supported.
#[derive(Clone)]
pub struct EciesCiphertext {
    pub ephemeral_public: P224Point,
    pub wrapped_key: [u8; 32],
    pub ciphertext: Vec<u8>,
}

/// Contains operations that need access to the user's private key.
/// The private key never crosses this boundary.
pub trait SecureCryptographicModule {
    type PublicKey;
    type SharedSecret;
    type Ciphertext;
    type Signature;
    type Error;

    fn export_public_key(&self) -> Result<Self::PublicKey, Self::Error>;

    /// ECDH: combines our private key with their public point.
    /// Output is a raw shared secret — run it through a KDF before
    /// using it as a symmetric key.
    fn key_agreement(
        &self,
        their_public: &Self::PublicKey,
    ) -> Result<Self::SharedSecret, Self::Error>;

    fn decrypt(&self, c: &Self::Ciphertext) -> Result<Vec<u8>, Self::Error>;

    fn sign(&self, m: &[u8]) -> Result<Self::Signature, Self::Error>;
}

pub struct ECCryptographicModule {
    // TODO: more sophisticated key store (keyring crate)
    private_key: Zeroizing<[u8; 32]>,
}

impl ECCryptographicModule {
    pub fn new(private_key: [u8; 32]) -> Result<Self, CryptoError> {
        let d = U256::from_be_slice(&private_key);
        if d == U256::ZERO || d >= *P224::N {
            return Err(CryptoError::InvalidPrivateKey);
        }

        Ok(Self {
            private_key: Zeroizing::new(private_key),
        })
    }

    /// The private scalar `d` as an integer. Kept private to the module.
    fn scalar(&self) -> U256 {
        U256::from_be_slice(self.private_key.as_slice())
    }
}

/// Validates an externally received point before doing arithmetic with it
/// (§3.3): coordinates must be reduced field elements, the point must satisfy
/// `y^2 == x^3 + a*x + b (mod p)`, and it must not be the point at infinity.
/// On P-224 the cofactor is 1, so being on the curve already implies membership
/// in the prime-order subgroup.
fn validate_point(point: &P224Point) -> Result<(), CryptoError> {
    match &**point {
        Point::Infinity => Err(CryptoError::InfinityPoint),
        Point::Affine { x, y } => {
            let p = &P224::P;
            if *x >= *P224::P || *y >= *P224::P {
                return Err(CryptoError::PointNotOnCurve);
            }
            let lhs = y.square_mod(p);
            let rhs = x
                .square_mod(p)
                .mul_mod(x, p)
                .add_mod(&x.mul_mod(&P224::A, p), p)
                .add_mod(&P224::B, p);
            if lhs == rhs {
                Ok(())
            } else {
                Err(CryptoError::PointNotOnCurve)
            }
        }
    }
}

impl SecureCryptographicModule for ECCryptographicModule {
    type PublicKey = P224Point;
    /// x-coordinate of the shared point (feed into a KDF).
    type SharedSecret = Zeroizing<U256>;
    type Ciphertext = EciesCiphertext;
    type Signature = (U256, U256);
    type Error = CryptoError;

    fn export_public_key(&self) -> Result<Self::PublicKey, Self::Error> {
        // Q = d * G
        let d = self.scalar();
        Ok(P224Point::generator(P224::instance()).scalar_mul(&d))
    }

    fn key_agreement(
        &self,
        their_public: &Self::PublicKey,
    ) -> Result<Self::SharedSecret, Self::Error> {
        validate_point(their_public)?;

        let d = self.scalar();
        let shared = their_public.scalar_mul(&d);
        match &*shared {
            Point::Affine { x, .. } => Ok(Zeroizing::new(*x)),
            Point::Infinity => Err(CryptoError::InfinityPoint),
        }
    }

    /// ECIES decryption (Bob, holding `d_B`). Recovers the ephemeral DH secret,
    /// unwraps the message key and XOR-decrypts the payload.
    fn decrypt(&self, c: &Self::Ciphertext) -> Result<Vec<u8>, Self::Error> {
        validate_point(&c.ephemeral_public)?;

        let d = self.scalar();
        let shared = c.ephemeral_public.scalar_mul(&d);
        let s_x = shared.x().ok_or(CryptoError::InfinityPoint)?;
        let kek = kdf(&s_x);

        let mut message_key = [0u8; 32];
        for i in 0..32 {
            message_key[i] = c.wrapped_key[i] ^ kek[i];
        }
        Ok(xor_stream(&c.ciphertext, &message_key))
    }

    /// ECDSA signing with an RFC 6979 deterministic nonce over SHA-256.
    fn sign(&self, m: &[u8]) -> Result<Self::Signature, Self::Error> {
        let d = self.scalar();
        let h1 = sha256(m);
        Ok(ecdsa_sign_rfc6979(&d, &h1))
    }
}

/// ECIES encryption (Alice, holding the recipient's public key `Q_B`).
/// Generates a fresh ephemeral key pair, derives the KEK from the ephemeral
/// shared secret, wraps a random message key and XOR-encrypts the message.
pub fn ecies_encrypt(
    message: &[u8],
    recipient_public: &P224Point,
) -> Result<EciesCiphertext, CryptoError> {
    validate_point(recipient_public)?;

    let e = random_scalar();
    let ephemeral_public = P224Point::generator(P224::instance()).scalar_mul(&e);
    let shared = recipient_public.scalar_mul(&e);
    let s_x = shared.x().ok_or(CryptoError::InfinityPoint)?;
    let kek = kdf(&s_x);

    let mut message_key = [0u8; 32];
    rand::rng().fill(&mut message_key);
    let ciphertext = xor_stream(message, &message_key);

    let mut wrapped_key = [0u8; 32];
    for i in 0..32 {
        wrapped_key[i] = message_key[i] ^ kek[i];
    }

    Ok(EciesCiphertext {
        ephemeral_public,
        wrapped_key,
        ciphertext,
    })
}

/// ECDSA verification. Returns `Ok(false)` for a well-formed but wrong
/// signature; `Err` only if the public key itself is invalid.
pub fn ecdsa_verify(
    m: &[u8],
    signature: &(U256, U256),
    signer_public: &P224Point,
) -> Result<bool, CryptoError> {
    let (r, s) = signature;
    let n = P224::N;
    if *r == U256::ZERO || *r >= *n || *s == U256::ZERO || *s >= *n {
        return Ok(false);
    }
    validate_point(signer_public)?;

    let z = bits2int(&sha256(m)).rem(&n);
    let w = s
        .invert_mod(&n)
        .expect("s in [1, n-1] is invertible modulo the prime order n");
    let u1 = z.mul_mod(&w, &n);
    let u2 = r.mul_mod(&w, &n);

    let g = P224Point::generator(P224::instance());
    let point = g.scalar_mul(&u1) + signer_public.scalar_mul(&u2);
    match point.x() {
        None => Ok(false), // u1*G + u2*Q == O
        Some(x) => Ok(x.rem(&n) == *r),
    }
}

/// SHA-256 of `m` as a fixed 32-byte array.
fn sha256(m: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(m);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// HMAC-SHA256, the PRF used by RFC 6979 nonce derivation.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts a key of any length");
    mac.update(data);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    out
}

/// Deterministic ECDSA over P-224 / SHA-256 with the RFC 6979 §3.2 nonce.
///
/// Determinism removes the catastrophic dependence on a unique random `k` and
/// lets the implementation be checked against the published RFC 6979 vectors.
fn ecdsa_sign_rfc6979(d: &U256, h1: &[u8; 32]) -> (U256, U256) {
    let n = P224::N;
    let z = bits2int(h1).rem(&n);

    let x_oct = int2octets(d); // FIELD_BYTES
    let h_oct = bits2octets(h1); // FIELD_BYTES

    // RFC 6979 step b/c/d/e/f: seed the HMAC_DRBG state from x and h1.
    let mut v = [0x01u8; 32];
    let mut k = [0x00u8; 32];

    let mut seed = Vec::with_capacity(32 + 1 + FIELD_BYTES + FIELD_BYTES);
    seed.extend_from_slice(&v);
    seed.push(0x00);
    seed.extend_from_slice(&x_oct);
    seed.extend_from_slice(&h_oct);
    k = hmac_sha256(&k, &seed);
    v = hmac_sha256(&k, &v);

    seed.clear();
    seed.extend_from_slice(&v);
    seed.push(0x01);
    seed.extend_from_slice(&x_oct);
    seed.extend_from_slice(&h_oct);
    k = hmac_sha256(&k, &seed);
    v = hmac_sha256(&k, &v);

    let g = P224Point::generator(P224::instance());
    loop {
        // RFC 6979 step h.1/h.2: build T until it holds at least qlen bits.
        let mut t = Vec::with_capacity(32);
        while t.len() < FIELD_BYTES {
            v = hmac_sha256(&k, &v);
            t.extend_from_slice(&v);
        }

        let candidate = bits2int(&t);
        if candidate != U256::ZERO && candidate < *n {
            let point = g.scalar_mul(&candidate);
            if let Some(x1) = point.x() {
                let r = x1.rem(&n);
                if r != U256::ZERO {
                    let k_inv = candidate
                        .invert_mod(&n)
                        .expect("nonce in [1, n-1] is invertible modulo prime n");
                    let rd = r.mul_mod(d, &n);
                    let z_plus_rd = z.add_mod(&rd, &n);
                    let s = k_inv.mul_mod(&z_plus_rd, &n);
                    if s != U256::ZERO {
                        return (r, s);
                    }
                }
            }
        }

        // Candidate rejected (r == 0, s == 0 or out of range): reseed and retry.
        let mut reseed = Vec::with_capacity(33);
        reseed.extend_from_slice(&v);
        reseed.push(0x00);
        k = hmac_sha256(&k, &reseed);
        v = hmac_sha256(&k, &v);
    }
}

/// XOR stream cipher keyed by `key`: the keystream is `SHA3-256(key || ctr)`
/// for an incrementing 32-bit big-endian counter. This is a demonstration
/// cipher (no authentication) but, unlike a single repeated XOR block, it does
/// not reuse keystream across blocks and handles messages of any length.
fn xor_stream(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (counter, chunk) in data.chunks(32).enumerate() {
        let mut hasher = Sha3_256::new();
        hasher.update(key);
        hasher.update((counter as u32).to_be_bytes());
        let block = hasher.finalize();
        for (b, ks) in chunk.iter().zip(block.iter()) {
            out.push(b ^ ks);
        }
    }
    out
}

pub struct DiffieHellmanClient<CM> {
    cm: CM,
}

impl<CM: SecureCryptographicModule> DiffieHellmanClient<CM> {
    pub fn new(cm: CM) -> Self {
        Self { cm }
    }

    pub fn public_key(&self) -> Result<CM::PublicKey, CM::Error> {
        self.cm.export_public_key()
    }

    pub fn shared_secret(
        &self,
        their_public: &CM::PublicKey,
    ) -> Result<CM::SharedSecret, CM::Error> {
        self.cm.key_agreement(their_public)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{bits2int, kdf};

    // P-224 generator coordinates (for building deliberately invalid points).
    const GX: &str = "B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21";
    const GY: &str = "BD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34";

    /// Parse a (possibly short) big-endian hex string into a U256.
    fn u256(hex: &str) -> U256 {
        U256::from_be_hex(&format!("{hex:0>64}"))
    }

    fn key_bytes(d: U256) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(d.to_be_bytes().as_ref());
        out
    }

    fn module(d: U256) -> ECCryptographicModule {
        ECCryptographicModule::new(key_bytes(d)).expect("valid scalar")
    }

    fn random_module() -> ECCryptographicModule {
        ECCryptographicModule::new(key_bytes(random_scalar())).expect("valid scalar")
    }

    fn point(x: &str, y: &str) -> P224Point {
        P224Point::affine(P224::instance(), u256(x), u256(y))
    }

    // --- §3 common primitives -------------------------------------------------

    #[test]
    fn bits2int_truncates_sha256_to_224_bits() {
        // 2^224 - 1: the top 224 bits of an all-ones 256-bit string.
        let expected = U256::ONE.shl_vartime(224).wrapping_sub(&U256::ONE);
        // 32-byte (SHA-256-sized) input is right-shifted by 32 bits.
        assert_eq!(bits2int(&[0xFFu8; 32]), expected);
        // 28-byte (qlen-sized) input is taken as-is.
        assert_eq!(bits2int(&[0xFFu8; 28]), expected);
    }

    #[test]
    fn kdf_is_deterministic_and_separates_inputs() {
        let a = u256("0102030405060708090A0B0C0D0E0F10111213141516171819");
        let b = u256("1102030405060708090A0B0C0D0E0F10111213141516171819");
        assert_eq!(kdf(&a), kdf(&a));
        assert_ne!(kdf(&a), kdf(&b));
    }

    #[test]
    fn rejects_invalid_private_keys() {
        assert!(matches!(
            ECCryptographicModule::new(key_bytes(U256::ZERO)),
            Err(CryptoError::InvalidPrivateKey)
        ));
        assert!(matches!(
            ECCryptographicModule::new(key_bytes(*P224::N)),
            Err(CryptoError::InvalidPrivateKey)
        ));
    }

    // --- §4 ECDH --------------------------------------------------------------

    #[test]
    fn ecdh_shared_secrets_agree() {
        for _ in 0..50 {
            let alice = random_module();
            let bob = random_module();
            let qa = alice.export_public_key().unwrap();
            let qb = bob.export_public_key().unwrap();
            let sa = alice.key_agreement(&qb).unwrap();
            let sb = bob.key_agreement(&qa).unwrap();
            assert_eq!(*sa, *sb);
        }
    }

    #[test]
    fn ecdh_rejects_invalid_points() {
        let m = random_module();

        // Point at infinity.
        let inf = P224Point::point_on_infinity(P224::instance());
        assert!(matches!(
            m.key_agreement(&inf),
            Err(CryptoError::InfinityPoint)
        ));

        // Off-curve point (generator with y tampered).
        let off = P224Point::affine(
            P224::instance(),
            u256(GX),
            u256(GY).wrapping_add(&U256::ONE),
        );
        assert!(matches!(
            m.key_agreement(&off),
            Err(CryptoError::PointNotOnCurve)
        ));

        // Coordinate not reduced mod p.
        let unreduced = P224Point::affine(P224::instance(), *P224::P, U256::ONE);
        assert!(matches!(
            m.key_agreement(&unreduced),
            Err(CryptoError::PointNotOnCurve)
        ));
    }

    // --- §5 ECIES -------------------------------------------------------------

    #[test]
    fn ecies_round_trip_various_lengths() {
        let bob = random_module();
        let qb = bob.export_public_key().unwrap();
        for len in [0usize, 1, 16, 31, 32, 33, 64, 100] {
            let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let env = ecies_encrypt(&msg, &qb).unwrap();
            assert_eq!(bob.decrypt(&env).unwrap(), msg, "len = {len}");
        }
    }

    #[test]
    fn ecies_fresh_ephemeral_key_each_time() {
        let bob = random_module();
        let qb = bob.export_public_key().unwrap();
        let e1 = ecies_encrypt(b"same message", &qb).unwrap();
        let e2 = ecies_encrypt(b"same message", &qb).unwrap();
        // Different ephemeral key => different envelope, same plaintext.
        assert_ne!(e1.ciphertext, e2.ciphertext);
        assert_eq!(bob.decrypt(&e1).unwrap(), bob.decrypt(&e2).unwrap());
    }

    #[test]
    fn ecies_tampering_corrupts_plaintext() {
        let bob = random_module();
        let qb = bob.export_public_key().unwrap();
        let msg = b"attack at dawn".to_vec();
        let mut env = ecies_encrypt(&msg, &qb).unwrap();
        env.ciphertext[0] ^= 0x01;
        // Unauthenticated XOR stream: tampering changes the decrypted text
        // rather than raising an error (negative test for §7.5).
        assert_ne!(bob.decrypt(&env).unwrap(), msg);
    }

    #[test]
    fn ecies_rejects_invalid_recipient() {
        let off = P224Point::affine(
            P224::instance(),
            u256(GX),
            u256(GY).wrapping_add(&U256::ONE),
        );
        assert!(matches!(
            ecies_encrypt(b"x", &off),
            Err(CryptoError::PointNotOnCurve)
        ));
    }

    // --- §6 ECDSA -------------------------------------------------------------

    // RFC 6979 Appendix A.2.4, curve NIST P-224, hash SHA-256.
    const RFC_X: &str = "F220266E1105BFE3083E03EC7A3A654651F45E37167E88600BF257C1";
    const RFC_UX: &str = "00CF08DA5AD719E42707FA431292DEA11244D64FC51610D94B130D6C";
    const RFC_UY: &str = "EEAB6F3DEBE455E3DBF85416F7030CBD94F34F2D6F232C69F3C1385A";

    #[test]
    fn ecdsa_public_key_matches_rfc6979_vector() {
        let signer = module(u256(RFC_X));
        assert_eq!(signer.export_public_key().unwrap(), point(RFC_UX, RFC_UY));
    }

    #[test]
    fn ecdsa_matches_rfc6979_known_answer_vectors() {
        let signer = module(u256(RFC_X));

        // message = "sample"
        assert_eq!(
            signer.sign(b"sample").unwrap(),
            (
                u256("61AA3DA010E8E8406C656BC477A7A7189895E7E840CDFE8FF42307BA"),
                u256("BC814050DAB5D23770879494F9E0A680DC1AF7161991BDE692B10101"),
            )
        );

        // message = "test"
        assert_eq!(
            signer.sign(b"test").unwrap(),
            (
                u256("AD04DDE87B84747A243A631EA47A1BA6D1FAA059149AD2440DE6FBA6"),
                u256("178D49B1AE90E3D8B629BE3DB5683915F4E8C99FDF6E666CF37ADCFD"),
            )
        );
    }

    #[test]
    fn ecdsa_is_deterministic() {
        let signer = module(u256(RFC_X));
        assert_eq!(
            signer.sign(b"sample").unwrap(),
            signer.sign(b"sample").unwrap()
        );
    }

    #[test]
    fn ecdsa_round_trip_property() {
        for i in 0..30u64 {
            let signer = random_module();
            let q = signer.export_public_key().unwrap();
            let msg = key_bytes(random_scalar());
            let sig = signer.sign(&msg).unwrap();
            assert!(ecdsa_verify(&msg, &sig, &q).unwrap(), "iteration {i}");
        }
    }

    #[test]
    fn ecdsa_verify_rejects_tampering() {
        let signer = module(u256(RFC_X));
        let q = signer.export_public_key().unwrap();
        let sig @ (r, s) = signer.sign(b"sample").unwrap();

        // valid baseline
        assert!(ecdsa_verify(b"sample", &sig, &q).unwrap());

        // tampered message
        assert!(!ecdsa_verify(b"sampleX", &sig, &q).unwrap());
        // tampered r / s
        assert!(!ecdsa_verify(b"sample", &(r.wrapping_add(&U256::ONE), s), &q).unwrap());
        assert!(!ecdsa_verify(b"sample", &(r, s.wrapping_add(&U256::ONE)), &q).unwrap());

        // foreign public key
        let q2 = random_module().export_public_key().unwrap();
        assert!(!ecdsa_verify(b"sample", &sig, &q2).unwrap());

        // out-of-range r, s (0 and n are both invalid)
        assert!(!ecdsa_verify(b"sample", &(U256::ZERO, s), &q).unwrap());
        assert!(!ecdsa_verify(b"sample", &(r, U256::ZERO), &q).unwrap());
        assert!(!ecdsa_verify(b"sample", &(*P224::N, s), &q).unwrap());
        assert!(!ecdsa_verify(b"sample", &(r, *P224::N), &q).unwrap());
    }

    #[test]
    fn ecdsa_verify_rejects_off_curve_key() {
        let signer = module(u256(RFC_X));
        let sig = signer.sign(b"sample").unwrap();
        let off = P224Point::affine(
            P224::instance(),
            u256(GX),
            u256(GY).wrapping_add(&U256::ONE),
        );
        assert!(matches!(
            ecdsa_verify(b"sample", &sig, &off),
            Err(CryptoError::PointNotOnCurve)
        ));
    }

    /// Demonstrates why a reused nonce is catastrophic: two signatures sharing
    /// the same `k` (hence the same `r`) leak the private key. Our signer uses
    /// RFC 6979, so it never does this — the test forges the situation manually
    /// with the same field arithmetic.
    #[test]
    fn reused_nonce_leaks_private_key() {
        let n = P224::N;
        let d = u256(RFC_X);
        let k = u256("00000000000000000000000000000000000000000000000000ABCDEF");
        let g = P224Point::generator(P224::instance());
        let r = g.scalar_mul(&k).x().unwrap().rem(&n);

        let z1 = U256::from_u64(12_345);
        let z2 = U256::from_u64(67_890);
        let k_inv = k.invert_mod(&n).unwrap();
        let rd = r.mul_mod(&d, &n);
        let s1 = k_inv.mul_mod(&z1.add_mod(&rd, &n), &n);
        let s2 = k_inv.mul_mod(&z2.add_mod(&rd, &n), &n);

        // Attacker, knowing only (r, s1, z1), (r, s2, z2):
        // k = (z1 - z2) / (s1 - s2);  d = (s1*k - z1) / r.
        let k_rec = z1
            .sub_mod(&z2, &n)
            .mul_mod(&s1.sub_mod(&s2, &n).invert_mod(&n).unwrap(), &n);
        let d_rec = s1
            .mul_mod(&k_rec, &n)
            .sub_mod(&z1, &n)
            .mul_mod(&r.invert_mod(&n).unwrap(), &n);

        assert_eq!(k_rec, k);
        assert_eq!(d_rec, d);
    }
}

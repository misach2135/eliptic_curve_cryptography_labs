//! Elliptic-Curve Digital Signature Algorithm (ECDSA).
//!
//! Alice signs a message with her private key `d_A`; anyone holding her public
//! key `Q_A = d_A * P` can verify the signature. All scalar arithmetic happens
//! modulo the generator order `n`, which is why this module ships its own
//! modular inverse based on the extended Euclidean algorithm.

use crypto_bigint::{NonZero, U256};
use sha2::{Digest, Sha256};

use crate::ec::{AffinityPoint, WeierstrassCurve, WeierstrassCurvePoint, random_scalar};

/// A public key is a point on the working curve `C`.
pub type PublicKey<C> = WeierstrassCurvePoint<U256, C>;

/// An ECDSA signature pair `(r, s)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
}

/// Computes `a^{-1} mod m` with the extended Euclidean algorithm.
///
/// Returns `None` when the inverse does not exist (i.e. `gcd(a, m) != 1`) or
/// when `m == 0`. Intermediate Bézout coefficients are kept reduced in
/// `[0, m)` via modular subtraction, which sidesteps signed arithmetic on the
/// unsigned `U256` type.
pub fn mod_inverse(a: U256, m: U256) -> Option<U256> {
    let m_nz = NonZero::new(m).into_option()?;

    // (t, r) track the Bézout coefficient and remainder for the modulus,
    // (new_t, new_r) for the current working value.
    let mut t = U256::ZERO;
    let mut new_t = U256::ONE;
    let mut r = m;
    let mut new_r = a.rem(&m_nz);

    while new_r != U256::ZERO {
        let new_r_nz = NonZero::new(new_r).into_option()?;
        let (q, rem) = r.div_rem(&new_r_nz);

        // (r, new_r) <- (new_r, r mod new_r)
        r = new_r;
        new_r = rem;

        // (t, new_t) <- (new_t, t - q*new_t) reduced modulo m
        let q_new_t = q.mul_mod(&new_t, &m_nz);
        let next_t = t.sub_mod(&q_new_t, &m_nz);
        t = new_t;
        new_t = next_t;
    }

    // gcd(a, m) lives in `r`; an inverse exists only when it equals 1.
    if r != U256::ONE {
        return None;
    }
    Some(t)
}

/// Hashes `message` with SHA-256 and reduces the digest modulo `n`.
fn hash_to_scalar<C: WeierstrassCurve<U256>>(message: &[u8]) -> U256 {
    let digest = Sha256::digest(message);
    let h = U256::from_be_slice(digest.as_slice());
    h.rem(&C::N)
}

/// Signs `message` with `private_key`, producing `(r, s)`.
///
/// Follows the textbook ECDSA procedure, retrying with a fresh nonce `k`
/// whenever a degenerate `r == 0` or `s == 0` arises.
pub fn sign<C: WeierstrassCurve<U256>>(message: &[u8], private_key: &U256) -> Signature {
    let n = C::N;
    let h = hash_to_scalar::<C>(message);

    loop {
        // k <- {2, ..., n-1}
        let k = random_scalar::<C>();

        // (x1, y1) = k*P
        let x1 = match PublicKey::<C>::generator().scalar_mul(&k).to_affine() {
            AffinityPoint::Point { x, .. } => x,
            AffinityPoint::Infinity => continue,
        };

        // r = x1 mod n
        let r = x1.rem(&n);
        if r == U256::ZERO {
            continue;
        }

        // k^{-1} mod n
        let k_inv = match mod_inverse(k, n.get_copy()) {
            Some(v) => v,
            None => continue,
        };

        // s = k^{-1} * (h + d*r) mod n
        let dr = private_key.mul_mod(&r, &n);
        let h_dr = h.add_mod(&dr, &n);
        let s = k_inv.mul_mod(&h_dr, &n);
        if s == U256::ZERO {
            continue;
        }

        return Signature { r, s };
    }
}

/// Verifies that `signature` over `message` was produced by the holder of the
/// private key matching `public_key`.
pub fn verify<C: WeierstrassCurve<U256>>(
    message: &[u8],
    signature: &Signature,
    public_key: &PublicKey<C>,
) -> bool {
    let n = C::N;
    let n_val = n.get_copy();

    // Reject out-of-range components: 1 <= r, s < n.
    if signature.r == U256::ZERO || signature.r >= n_val {
        return false;
    }
    if signature.s == U256::ZERO || signature.s >= n_val {
        return false;
    }

    let h = hash_to_scalar::<C>(message);

    // w = s^{-1} mod n
    let w = match mod_inverse(signature.s, n_val) {
        Some(v) => v,
        None => return false,
    };

    // u1 = h*w mod n,  u2 = r*w mod n
    let u1 = h.mul_mod(&w, &n);
    let u2 = signature.r.mul_mod(&w, &n);

    // C = u1*P + u2*Q_A
    let c = PublicKey::<C>::generator()
        .scalar_mul(&u1)
        .add(&public_key.scalar_mul(&u2));

    let x0 = match c.to_affine() {
        AffinityPoint::Point { x, .. } => x,
        // Point at infinity => invalid signature.
        AffinityPoint::Infinity => return false,
    };

    // Valid iff v == r, where v = x0 mod n.
    x0.rem(&n) == signature.r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::NistP256;

    type Point = WeierstrassCurvePoint<U256, NistP256>;

    /// Convenience: generate an ECDSA key pair `(d, Q = d*P)`.
    fn keypair() -> (U256, Point) {
        let d = random_scalar::<NistP256>();
        let q = Point::generator().scalar_mul(&d);
        (d, q)
    }

    #[test]
    fn mod_inverse_basic() {
        // 3 * 4 = 12 ≡ 1 (mod 11)  =>  3^{-1} ≡ 4 (mod 11)
        let inv = mod_inverse(U256::from_u8(3), U256::from_u8(11)).unwrap();
        assert_eq!(inv, U256::from_u8(4));
    }

    #[test]
    fn mod_inverse_roundtrip_mod_n() {
        let n = NistP256::N.get_copy();
        let a = random_scalar::<NistP256>();
        let a_inv = mod_inverse(a, n).unwrap();
        // a * a^{-1} ≡ 1 (mod n)
        assert_eq!(a.mul_mod(&a_inv, &NistP256::N), U256::ONE);
    }

    #[test]
    fn mod_inverse_none_when_not_coprime() {
        // gcd(4, 8) = 4 != 1, so no inverse exists.
        assert!(mod_inverse(U256::from_u8(4), U256::from_u8(8)).is_none());
    }

    #[test]
    fn test_ecdsa_sign_verify_valid() {
        let (d, q) = keypair();
        let message = b"Attack at dawn";

        let signature = sign::<NistP256>(message, &d);
        assert!(verify::<NistP256>(message, &signature, &q));
    }

    #[test]
    fn test_ecdsa_verify_invalid_signature() {
        let (d, q) = keypair();
        let message = b"Transfer 100 coins to Alice";

        let signature = sign::<NistP256>(message, &d);

        // A tampered message must not verify.
        let tampered = b"Transfer 999 coins to Alice";
        assert!(!verify::<NistP256>(tampered, &signature, &q));

        // A mangled signature component must not verify.
        let forged = Signature {
            r: signature.r,
            s: signature.s.wrapping_add(&U256::ONE),
        };
        assert!(!verify::<NistP256>(message, &forged, &q));

        // The right signature under the wrong public key must not verify.
        let (_other_d, other_q) = keypair();
        assert!(!verify::<NistP256>(message, &signature, &other_q));
    }

    #[test]
    fn signatures_use_fresh_randomness() {
        let (d, q) = keypair();
        let message = b"randomized ecdsa";

        let sig1 = sign::<NistP256>(message, &d);
        let sig2 = sign::<NistP256>(message, &d);

        // Distinct nonces yield distinct signatures, yet both verify.
        assert_ne!(sig1, sig2);
        assert!(verify::<NistP256>(message, &sig1, &q));
        assert!(verify::<NistP256>(message, &sig2, &q));
    }
}

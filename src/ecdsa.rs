//! Elliptic-Curve Digital Signature Algorithm (ECDSA).
//!
//! Alice signs a message with her private key `d_A`; anyone holding her public
//! key `Q_A = d_A * P` can verify the signature. All scalar arithmetic happens
//! modulo the generator order `n`;

use crypto_bigint::U256;
use sha2::{Digest, Sha256};

use crate::ec::{
    curve::{WeierstrassCurve, random_scalar},
    point::{AffinityPoint, WeierstrassCurvePoint},
};

/// A public key is a point on the working curve `C`.
pub type PublicKey<C> = WeierstrassCurvePoint<U256, C>;

/// An ECDSA signature pair `(r, s)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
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
        let k_inv = match k.invert_mod(&n).into_option() {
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
    let w = match signature.s.invert_mod(&n).into_option() {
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

    use crate::{ec::curve::P224, point_type};

    use super::*;

    type Point = point_type!(U256, P224);

    /// Convenience: generate an ECDSA key pair `(d, Q = d*P)`.
    fn keypair() -> (U256, Point) {
        let d = random_scalar::<P224>();
        let q = Point::generator().scalar_mul(&d);
        (d, q)
    }

    #[test]
    fn test_ecdsa_sign_verify_valid() {
        let (d, q) = keypair();
        let message = b"Attack at dawn";

        let signature = sign::<P224>(message, &d);
        assert!(verify::<P224>(message, &signature, &q));
    }

    #[test]
    fn test_ecdsa_verify_invalid_signature() {
        let (d, q) = keypair();
        let message = b"Transfer 100 coins to Alice";

        let signature = sign::<P224>(message, &d);

        // A tampered message must not verify.
        let tampered = b"Transfer 999 coins to Alice";
        assert!(!verify::<P224>(tampered, &signature, &q));

        // A mangled signature component must not verify.
        let forged = Signature {
            r: signature.r,
            s: signature.s.wrapping_add(&U256::ONE),
        };
        assert!(!verify::<P224>(message, &forged, &q));

        // The right signature under the wrong public key must not verify.
        let (_other_d, other_q) = keypair();
        assert!(!verify::<P224>(message, &signature, &other_q));
    }

    #[test]
    fn signatures_use_fresh_randomness() {
        let (d, q) = keypair();
        let message = b"randomized ecdsa";

        let sig1 = sign::<P224>(message, &d);
        let sig2 = sign::<P224>(message, &d);

        // Distinct nonces yield distinct signatures, yet both verify.
        assert_ne!(sig1, sig2);
        assert!(verify::<P224>(message, &sig1, &q));
        assert!(verify::<P224>(message, &sig2, &q));
    }
}

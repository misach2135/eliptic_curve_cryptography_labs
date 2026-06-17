//! Elliptic-Curve Diffie-Hellman (ECDH) key agreement.
//!
//! Both parties generate a key pair `(d, Q = d*P)`. After exchanging their
//! public points, each computes the shared point `S = d_self * Q_other`. By the
//! commutativity of scalar multiplication both arrive at the same point, whose
//! `x`-coordinate serves as the shared secret.

use crypto_bigint::U256;

use crate::ec::{
    curve::{WeierstrassCurve, random_scalar},
    point::{AffinityPoint, WeierstrassCurvePoint},
};

/// A point on the working curve `C`, used here as a public key.
pub type PublicKey<C> = WeierstrassCurvePoint<U256, C>;

/// One participant's ECDH state: a private scalar and the matching public point.
pub struct Ecdh<C: WeierstrassCurve<U256>> {
    private_key: U256,
    public_key: PublicKey<C>,
}

impl<C: WeierstrassCurve<U256>> Ecdh<C> {
    /// Generates a fresh key pair: `d <- {2, ..., n-1}` and `Q = d*P`.
    pub fn generate() -> Self {
        let private_key = random_scalar::<C>();
        let public_key = PublicKey::<C>::generator().scalar_mul(&private_key);
        Self {
            private_key,
            public_key,
        }
    }

    /// The public key `Q = d*P` to be shared with the other party.
    pub fn public_key(&self) -> PublicKey<C> {
        self.public_key
    }

    /// Computes the shared secret `S_x` from the other party's public key.
    ///
    /// Returns the `x`-coordinate of `S = d_self * Q_other`. Returns `None` only
    /// in the degenerate case where the result is the point at infinity (e.g. a
    /// malicious/invalid peer key).
    pub fn compute_shared_secret(&self, other_public_key: &PublicKey<C>) -> Option<U256> {
        let shared = other_public_key.scalar_mul(&self.private_key);
        match shared.to_affine() {
            AffinityPoint::Point { x, .. } => Some(x),
            AffinityPoint::Infinity => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::curve::P224;

    #[test]
    fn test_ecdh_key_exchange() {
        let alice = Ecdh::<P224>::generate();
        let bob = Ecdh::<P224>::generate();

        let secret_a = alice
            .compute_shared_secret(&bob.public_key())
            .expect("shared secret should be finite");
        let secret_b = bob
            .compute_shared_secret(&alice.public_key())
            .expect("shared secret should be finite");

        // Both sides must derive the very same secret.
        assert_eq!(secret_a, secret_b);
    }

    #[test]
    fn distinct_pairs_yield_distinct_secrets() {
        let alice = Ecdh::<P224>::generate();
        let bob = Ecdh::<P224>::generate();
        let eve = Ecdh::<P224>::generate();

        let with_bob = alice.compute_shared_secret(&bob.public_key()).unwrap();
        let with_eve = alice.compute_shared_secret(&eve.public_key()).unwrap();

        // Overwhelmingly likely to differ; a collision would signal a bug.
        assert_ne!(with_bob, with_eve);
    }

    #[test]
    fn public_keys_are_on_curve() {
        let alice = Ecdh::<P224>::generate();
        assert!(alice.public_key().is_on_curve());
        assert!(!alice.public_key().is_infinity());
    }
}

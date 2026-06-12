use crypto_bigint::U256;
use zeroize::Zeroizing;

use crate::ec::{Curve, CurvePoint, P224, Point};

pub type P224Point = CurvePoint<'static, P224, U256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Scalar is zero or >= group order N.
    InvalidPrivateKey,
    /// Received point does not satisfy the curve equation
    /// (rejecting these prevents invalid-curve attacks).
    PointNotOnCurve,
    /// Point at infinity where an affine point is required.
    InfinityPoint,
    InvalidCiphertext,
    InvalidSignature,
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
        // TODO: fix
        {
            let private_key = U256::from_be_slice(&private_key);
            if private_key == U256::ZERO || private_key >= *P224::N {
                return Err(CryptoError::InvalidPrivateKey);
            }
        }

        Ok(Self {
            private_key: Zeroizing::new(private_key),
        })
    }

    /// Checks y^2 == x^3 + a*x + b (mod p). Call on every externally
    /// received point before doing arithmetic with it.
    fn validate_point(point: &P224Point) -> Result<(), CryptoError> {
        match &**point {
            Point::Infinity => Err(CryptoError::InfinityPoint),
            Point::Affine { x, y } => {
                let p = &P224::P;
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
}

impl SecureCryptographicModule for ECCryptographicModule {
    type PublicKey = P224Point;
    /// x-coordinate of the shared point (feed into a KDF).
    type SharedSecret = Zeroizing<U256>;
    type Ciphertext = (P224Point, P224Point, U256);
    type Signature = (Scalar, Scalar);
    type Error = CryptoError;

    fn export_public_key(&self) -> Result<Self::PublicKey, Self::Error> {
        // Q = d * G
        Ok(P224Point::g(&P224).scalar_mul(&self.private_key))
    }

    fn key_agreement(
        &self,
        their_public: &Self::PublicKey,
    ) -> Result<Self::SharedSecret, Self::Error> {
        Self::validate_point(their_public)?;

        let shared = their_public.clone().scalar_mul(&self.private_key);
        match &*shared {
            Point::Affine { x, .. } => Ok(Zeroizing::new(*x)),
            Point::Infinity => Err(CryptoError::InfinityPoint),
        }
    }

    fn decrypt(&self, _c: &Self::Ciphertext) -> Result<Vec<u8>, Self::Error> {
        todo!()
    }

    fn sign(&self, _m: &[u8]) -> Result<Self::Signature, Self::Error> {
        todo!()
    }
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

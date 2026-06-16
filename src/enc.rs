//! Directed encryption on elliptic curves (a simplified ECIES).
//!
//! Alice encrypts a message for Bob knowing only his public key `Q_B`:
//!
//! 1. draw a random symmetric key `k` and encrypt the message with AES-256-GCM;
//! 2. draw an ephemeral key pair `(e_A, Q_A = e_A*P)`;
//! 3. derive a key-encryption key `KEK = SHA256(S_x)` from the shared point
//!    `S = e_A*Q_B` and wrap `k` as `C_k = k XOR KEK`.
//!
//! The envelope `(Q_A, C_k, nonce, C_M)` is sent to Bob, who recovers the shared
//! point as `S = d_B*Q_A`, unwraps `k`, and decrypts the message.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use crypto_bigint::U256;
use rand::RngExt;
use sha2::{Digest, Sha256};

use crate::ec::{AffinityPoint, WeierstrassCurve, WeierstrassCurvePoint, random_scalar};

/// A public key is a point on the working curve `C`.
pub type PublicKey<C> = WeierstrassCurvePoint<U256, C>;

/// AES-256 key length in bytes; also the SHA-256 output length, so the XOR
/// key-wrap operates over equal-length buffers.
const SYM_KEY_LEN: usize = 32;
/// Standard AES-GCM nonce length in bytes.
const NONCE_LEN: usize = 12;

/// The ciphertext envelope `Env = (Q_A, C_k, nonce, C_M)`.
pub struct Envelope<C: WeierstrassCurve<U256>> {
    /// Alice's ephemeral public key `Q_A = e_A*P`.
    pub ephemeral_public_key: PublicKey<C>,
    /// Wrapped symmetric key `C_k = k XOR SHA256(S_x)`.
    pub wrapped_key: [u8; SYM_KEY_LEN],
    /// AES-GCM nonce used to encrypt the message.
    pub nonce: [u8; NONCE_LEN],
    /// AES-256-GCM ciphertext (with authentication tag appended).
    pub ciphertext: Vec<u8>,
}

/// Failure modes of the directed-encryption scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectedError {
    /// The shared secret degenerated to the point at infinity (invalid peer key).
    InvalidPublicKey,
    /// AES-GCM authenticated encryption/decryption failed (e.g. wrong key/tag).
    Aead,
}

/// Derives `KEK = SHA256(S_x)` from a shared point, or `None` if it is infinity.
fn derive_kek<C: WeierstrassCurve<U256>>(shared: &PublicKey<C>) -> Option<[u8; SYM_KEY_LEN]> {
    match shared.to_affine() {
        AffinityPoint::Point { x, .. } => {
            let digest = Sha256::digest(x.to_be_bytes().as_ref());
            let mut kek = [0u8; SYM_KEY_LEN];
            kek.copy_from_slice(digest.as_slice());
            Some(kek)
        }
        AffinityPoint::Infinity => None,
    }
}

/// XORs two equal-length 32-byte buffers.
fn xor_wrap(a: &[u8; SYM_KEY_LEN], b: &[u8; SYM_KEY_LEN]) -> [u8; SYM_KEY_LEN] {
    let mut out = [0u8; SYM_KEY_LEN];
    for i in 0..SYM_KEY_LEN {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Encrypts `message` for the holder of `bob_public_key`.
pub fn encrypt_directed<C: WeierstrassCurve<U256>>(
    message: &[u8],
    bob_public_key: &PublicKey<C>,
) -> Result<Envelope<C>, DirectedError> {
    let mut rng = rand::rng();

    // 1. Fresh symmetric key `k` and AES-GCM nonce.
    let mut sym_key = [0u8; SYM_KEY_LEN];
    rng.fill(&mut sym_key);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes);

    // 2. Encrypt the message with AES-256-GCM under `k`.
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&sym_key));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), message)
        .map_err(|_| DirectedError::Aead)?;

    // 3. Ephemeral key pair `(e_A, Q_A = e_A*P)`.
    let ephemeral_secret = random_scalar::<C>();
    let ephemeral_public_key = PublicKey::<C>::generator().scalar_mul(&ephemeral_secret);

    // 4-6. Shared point `S = e_A*Q_B`, then wrap `k` with `KEK = SHA256(S_x)`.
    let shared = bob_public_key.scalar_mul(&ephemeral_secret);
    let kek = derive_kek(&shared).ok_or(DirectedError::InvalidPublicKey)?;
    let wrapped_key = xor_wrap(&sym_key, &kek);

    Ok(Envelope {
        ephemeral_public_key,
        wrapped_key,
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypts an `envelope` using Bob's `bob_private_key`.
pub fn decrypt_directed<C: WeierstrassCurve<U256>>(
    envelope: &Envelope<C>,
    bob_private_key: &U256,
) -> Result<Vec<u8>, DirectedError> {
    // 2. Recover the shared point `S = d_B*Q_A` and `KEK = SHA256(S_x)`.
    let shared = envelope.ephemeral_public_key.scalar_mul(bob_private_key);
    let kek = derive_kek(&shared).ok_or(DirectedError::InvalidPublicKey)?;

    // 3. Unwrap the symmetric key `k = C_k XOR KEK`.
    let sym_key = xor_wrap(&envelope.wrapped_key, &kek);

    // 4. Decrypt the message with AES-256-GCM.
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&sym_key));
    cipher
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            envelope.ciphertext.as_ref(),
        )
        .map_err(|_| DirectedError::Aead)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::NistP256;

    /// Generates a `(private, public)` key pair on the working curve.
    fn keypair() -> (U256, PublicKey<NistP256>) {
        let d = random_scalar::<NistP256>();
        let q = PublicKey::<NistP256>::generator().scalar_mul(&d);
        (d, q)
    }

    #[test]
    fn test_directed_encryption_decryption() {
        let (bob_priv, bob_pub) = keypair();
        let message = b"Meet me at the docks at midnight.";

        let envelope = encrypt_directed::<NistP256>(message, &bob_pub).unwrap();
        let recovered = decrypt_directed::<NistP256>(&envelope, &bob_priv).unwrap();

        assert_eq!(recovered, message);
    }

    #[test]
    fn empty_message_roundtrips() {
        let (bob_priv, bob_pub) = keypair();
        let envelope = encrypt_directed::<NistP256>(b"", &bob_pub).unwrap();
        let recovered = decrypt_directed::<NistP256>(&envelope, &bob_priv).unwrap();
        assert!(recovered.is_empty());
    }

    #[test]
    fn wrong_private_key_fails() {
        let (_bob_priv, bob_pub) = keypair();
        let (eve_priv, _eve_pub) = keypair();

        let envelope = encrypt_directed::<NistP256>(b"secret", &bob_pub).unwrap();
        // Eve's key yields a different shared secret => GCM tag check fails.
        let result = decrypt_directed::<NistP256>(&envelope, &eve_priv);
        assert_eq!(result, Err(DirectedError::Aead));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let (bob_priv, bob_pub) = keypair();
        let mut envelope = encrypt_directed::<NistP256>(b"integrity", &bob_pub).unwrap();

        // Flip a bit in the ciphertext; GCM authentication must reject it.
        envelope.ciphertext[0] ^= 0x01;
        let result = decrypt_directed::<NistP256>(&envelope, &bob_priv);
        assert_eq!(result, Err(DirectedError::Aead));
    }
}

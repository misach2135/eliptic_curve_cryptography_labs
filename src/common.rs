use crypto_bigint::{Uint, nlimbs};

pub const LIMBS_IN_U224: usize = nlimbs(224);
pub type U224 = Uint<LIMBS_IN_U224>;

pub trait GroupOperations: Clone {
    type Scalar;

    fn identity() -> Self;
    fn add(&self, rhs: &Self) -> Self;
    fn neg(&self) -> Self;
    fn scalar_mul(&self, k: &Self::Scalar) -> Self;
}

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

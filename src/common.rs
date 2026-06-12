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

use std::{
    fmt,
    marker::PhantomData,
    ops::{Mul, Neg},
};

use crypto_bigint::{ConstOne, ConstZero, NonZero, RandomMod, U256};

// /// NIST P-256 (`secp256r1`): `y^2 = x^3 - 3x + b` over `F_p`,
// /// `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
// ///
// /// Used as the default working curve for the ECDH, directed-encryption and
// /// ECDSA primitives in the sibling modules.
// pub struct NistP256;

// impl WeierstrassCurve<U256> for NistP256 {
//     const P: NonZero<U256> = NonZero::<U256>::from_be_hex(
//         "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
//     );
//     const A: U256 =
//         U256::from_be_hex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc");
//     const B: NonZero<U256> = NonZero::<U256>::from_be_hex(
//         "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
//     );
//     const G: ProjectivePoint<U256> = ProjectivePoint {
//         x: U256::from_be_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
//         y: U256::from_be_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
//         z: U256::ONE,
//     };
//     const N: NonZero<U256> = NonZero::<U256>::from_be_hex(
//         "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
//     );
// }

/// Draws a cryptographically secure random scalar `d` uniformly from
/// `{2, ..., n-1}`, where `n` is the order of the curve generator.
///
/// This is the building block for every private-key / ephemeral-key generation
/// in the cryptographic schemes built on top of this module.

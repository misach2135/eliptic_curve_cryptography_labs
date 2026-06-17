use crypto_bigint::{NonZero, RandomMod as _, U256};

use crate::ec::point::ProjectivePoint;

/// Represents an elliptic curve defined by the Weierstrass equation
/// `y^2 = x^3 + a*x + b (mod P)` over a prime field.
pub trait WeierstrassCurve<T> {
    /// Prime field modulus.
    const P: NonZero<T>;
    /// Curve coefficient `a`.
    const A: T;
    /// Curve coefficient `b`.
    const B: NonZero<T>;
    /// Generator point (base point) in projective coordinates.
    const G: ProjectivePoint<T>;
    /// Order of the generator `G`.
    const N: NonZero<T>;
}

/// NIST P-224 (`secp224r1`): `y^2 = x^3 - 3x + b` over `F_p`,
/// `p = 2^224 - 2^96 + 1`.
pub struct P224;

pub struct P256;

impl WeierstrassCurve<U256> for P224 {
    const P: NonZero<U256> = NonZero::<U256>::from_be_hex(
        "00000000ffffffffffffffffffffffffffffffff000000000000000000000001",
    );
    const A: U256 =
        U256::from_be_hex("00000000fffffffffffffffffffffffffffffffefffffffffffffffffffffffe");
    const B: NonZero<U256> = NonZero::<U256>::from_be_hex(
        "00000000b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
    );
    const G: ProjectivePoint<U256> = ProjectivePoint {
        x: U256::from_be_hex("00000000b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21"),
        y: U256::from_be_hex("00000000bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34"),
        z: U256::ONE,
    };
    const N: NonZero<U256> = NonZero::<U256>::from_be_hex(
        "00000000ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
    );
}

impl WeierstrassCurve<U256> for P256 {
    const P: NonZero<U256> = NonZero::<U256>::from_be_hex(
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    );
    const A: U256 =
        U256::from_be_hex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc");
    const B: NonZero<U256> = NonZero::<U256>::from_be_hex(
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    );
    const G: ProjectivePoint<U256> = ProjectivePoint {
        x: U256::from_be_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
        y: U256::from_be_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        z: U256::ONE,
    };
    const N: NonZero<U256> = NonZero::<U256>::from_be_hex(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    );
}

pub fn random_scalar<C: WeierstrassCurve<U256>>() -> U256 {
    let mut rng = rand::rng();
    loop {
        let d = U256::random_mod_vartime(&mut rng, &C::N);
        if d > U256::ONE {
            return d;
        }
    }
}

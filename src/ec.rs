use std::{
    fmt,
    marker::PhantomData,
    ops::{Mul, Neg},
};

use crypto_bigint::{ConstOne, ConstZero, NonZero, RandomMod, U256};

// Point in affine form
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AffinityPoint<T> {
    Infinity,
    Point { x: T, y: T },
}

/// Point in projective form.
///
/// Each `(X, Y, Z)` with `Z != 0` corresponds to the affine point
/// `(X / Z, Y / Z)`. The point at infinity is `(0, 1, 0)`.
#[derive(Debug, Clone, Copy)]
pub struct ProjectivePoint<T> {
    pub x: T,
    pub y: T,
    pub z: T,
}

impl<T> PartialEq for ProjectivePoint<T>
where
    T: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.x == other.x && self.y == other.y && self.z == other.z
    }
}

impl<T> Neg for ProjectivePoint<T>
where
    T: Neg<Output = T>,
{
    type Output = ProjectivePoint<T>;

    fn neg(self) -> Self::Output {
        Self {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
        }
    }
}

/// A point bound (via `PhantomData`) to a concrete [`WeierstrassCurve`].
///
/// All arithmetic is performed in projective coordinates modulo the curve's
/// prime `P`, which keeps every modular inversion out of the hot path.
pub struct WeierstrassCurvePoint<T, C> {
    inner: ProjectivePoint<T>,
    _curve: PhantomData<C>,
}

// Manual `Clone`/`Copy`/`Debug` so the curve marker `C` is not forced to
// implement those traits itself (`PhantomData<C>` is always `Copy`).
impl<T: Clone, C> Clone for WeierstrassCurvePoint<T, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _curve: PhantomData,
        }
    }
}

impl<T: Copy, C> Copy for WeierstrassCurvePoint<T, C> {}

impl<T: fmt::Debug, C> fmt::Debug for WeierstrassCurvePoint<T, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeierstrassCurvePoint")
            .field("x", &self.inner.x)
            .field("y", &self.inner.y)
            .field("z", &self.inner.z)
            .finish()
    }
}

impl<T, C> WeierstrassCurvePoint<T, C>
where
    T: ConstZero + ConstOne,
{
    pub const fn from_affine_coords(x: T, y: T) -> Self {
        let z = T::ONE;
        Self {
            inner: ProjectivePoint { x, y, z },
            _curve: PhantomData,
        }
    }

    pub const fn point_on_infinity() -> Self {
        Self {
            inner: ProjectivePoint {
                x: T::ZERO,
                y: T::ONE,
                z: T::ZERO,
            },
            _curve: PhantomData,
        }
    }
}

// Small integer literals reused by the projective formulas.
const TWO: U256 = U256::from_u8(2);
const THREE: U256 = U256::from_u8(3);
const FOUR: U256 = U256::from_u8(4);
const EIGHT: U256 = U256::from_u8(8);

impl<C> WeierstrassCurvePoint<U256, C>
where
    C: WeierstrassCurve<U256>,
{
    /// The curve generator `G` as a curve-bound point.
    pub const fn generator() -> Self {
        Self {
            inner: C::G,
            _curve: PhantomData,
        }
    }

    // --- modular arithmetic helpers, all reduced into `[0, P)` ---

    #[inline]
    fn add_m(a: U256, b: U256) -> U256 {
        a.add_mod(&b, &C::P)
    }

    #[inline]
    fn sub_m(a: U256, b: U256) -> U256 {
        a.sub_mod(&b, &C::P)
    }

    #[inline]
    fn mul_m(a: U256, b: U256) -> U256 {
        a.mul_mod(&b, &C::P)
    }

    #[inline]
    fn sqr_m(a: U256) -> U256 {
        a.square_mod(&C::P)
    }

    /// `true` if this is the point at infinity `O_E` (i.e. `Z == 0`).
    pub fn is_infinity(&self) -> bool {
        self.inner.z == U256::ZERO
    }

    /// Checks that the point satisfies `Y^2 Z = X^3 + a X Z^2 + b Z^3 (mod P)`.
    pub fn is_on_curve(&self) -> bool {
        if self.is_infinity() {
            return true;
        }
        let ProjectivePoint { x, y, z } = self.inner;

        // LHS = Y^2 * Z
        let lhs = Self::mul_m(Self::sqr_m(y), z);

        // RHS = X^3 + a*X*Z^2 + b*Z^3
        let x3 = Self::mul_m(Self::sqr_m(x), x);
        let axz2 = Self::mul_m(C::A, Self::mul_m(x, Self::sqr_m(z)));
        let bz3 = Self::mul_m(C::B.get_copy(), Self::mul_m(Self::sqr_m(z), z));
        let rhs = Self::add_m(Self::add_m(x3, axz2), bz3);

        lhs == rhs
    }

    /// Doubles the point in projective coordinates.
    pub fn double(&self) -> Self {
        let ProjectivePoint { x, y, z } = self.inner;

        // Doubling O_E or a point of order two yields O_E.
        if z == U256::ZERO || y == U256::ZERO {
            return Self::point_on_infinity();
        }

        // W = a*Z^2 + 3*X^2
        let w = Self::add_m(
            Self::mul_m(C::A, Self::sqr_m(z)),
            Self::mul_m(THREE, Self::sqr_m(x)),
        );
        // S = Y*Z
        let s = Self::mul_m(y, z);
        // B = X*Y*S
        let b = Self::mul_m(Self::mul_m(x, y), s);
        // H = W^2 - 8*B
        let h = Self::sub_m(Self::sqr_m(w), Self::mul_m(EIGHT, b));

        // X' = 2*H*S
        let xp = Self::mul_m(Self::mul_m(TWO, h), s);
        // Y' = W*(4*B - H) - 8*Y^2*S^2
        let yp = Self::sub_m(
            Self::mul_m(w, Self::sub_m(Self::mul_m(FOUR, b), h)),
            Self::mul_m(EIGHT, Self::mul_m(Self::sqr_m(y), Self::sqr_m(s))),
        );
        // Z' = 8*S^3
        let zp = Self::mul_m(EIGHT, Self::mul_m(Self::sqr_m(s), s));

        Self {
            inner: ProjectivePoint {
                x: xp,
                y: yp,
                z: zp,
            },
            _curve: PhantomData,
        }
    }

    /// Adds two points in projective coordinates.
    pub fn add(&self, other: &Self) -> Self {
        // Handle the points at infinity.
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }

        let ProjectivePoint {
            x: x1,
            y: y1,
            z: z1,
        } = self.inner;
        let ProjectivePoint {
            x: x2,
            y: y2,
            z: z2,
        } = other.inner;

        let u1 = Self::mul_m(y2, z1);
        let u2 = Self::mul_m(y1, z2);
        let v1 = Self::mul_m(x2, z1);
        let v2 = Self::mul_m(x1, z2);

        if v1 == v2 {
            if u1 != u2 {
                // Mutually inverse points: P + (-P) = O_E.
                return Self::point_on_infinity();
            }
            // Identical points: fall back to doubling.
            return self.double();
        }

        let u = Self::sub_m(u1, u2);
        let v = Self::sub_m(v1, v2);
        let w = Self::mul_m(z1, z2);

        let v_sq = Self::sqr_m(v);
        let v_cube = Self::mul_m(v_sq, v);

        // A = U^2*W - V^3 - 2*V^2*V2
        let a = Self::sub_m(
            Self::sub_m(Self::mul_m(Self::sqr_m(u), w), v_cube),
            Self::mul_m(TWO, Self::mul_m(v_sq, v2)),
        );

        // X3 = V*A
        let x3 = Self::mul_m(v, a);
        // Y3 = U*(V^2*V2 - A) - V^3*U2
        let y3 = Self::sub_m(
            Self::mul_m(u, Self::sub_m(Self::mul_m(v_sq, v2), a)),
            Self::mul_m(v_cube, u2),
        );
        // Z3 = V^3*W
        let z3 = Self::mul_m(v_cube, w);

        Self {
            inner: ProjectivePoint {
                x: x3,
                y: y3,
                z: z3,
            },
            _curve: PhantomData,
        }
    }

    /// Negates the point: `(X, Y, Z) -> (X, P - Y, Z)`.
    pub fn negate(&self) -> Self {
        let ProjectivePoint { x, y, z } = self.inner;
        let neg_y = if y == U256::ZERO {
            y
        } else {
            Self::sub_m(*C::P.as_ref(), y)
        };
        Self {
            inner: ProjectivePoint { x, y: neg_y, z },
            _curve: PhantomData,
        }
    }

    /// Scalar multiplication `k * P` via the classic double-and-add algorithm.
    pub fn scalar_mul(&self, k: &U256) -> Self {
        let mut res = Self::point_on_infinity();
        let mut temp = *self;

        let bits = k.bits_vartime();
        let mut i = 0;
        while i < bits {
            if k.bit_vartime(i) {
                res = res.add(&temp);
            }
            temp = temp.double();
            i += 1;
        }
        res
    }

    /// Scalar multiplication via the (uniform) Montgomery ladder.
    pub fn scalar_mul_montgomery(&self, k: &U256) -> Self {
        let mut r0 = Self::point_on_infinity();
        let mut r1 = *self;

        let bits = k.bits_vartime();
        let mut i = bits;
        while i > 0 {
            i -= 1;
            if k.bit_vartime(i) {
                r0 = r0.add(&r1);
                r1 = r1.double();
            } else {
                r1 = r0.add(&r1);
                r0 = r0.double();
            }
        }
        r0
    }

    /// Converts the point back to affine coordinates.
    ///
    /// Computes `x = X * Z^-1` and `y = Y * Z^-1 (mod P)`, where the inverse of
    /// `Z` is obtained with the extended Euclidean algorithm.
    pub fn to_affine(&self) -> AffinityPoint<U256> {
        if self.is_infinity() {
            return AffinityPoint::Infinity;
        }
        let ProjectivePoint { x, y, z } = self.inner;
        let z_inv = z
            .invert_mod(&C::P)
            .into_option()
            .expect("Z is non-zero and coprime to the prime modulus");

        AffinityPoint::Point {
            x: Self::mul_m(x, z_inv),
            y: Self::mul_m(y, z_inv),
        }
    }
}

/// Two projective points are equal iff they map to the same affine point.
impl<C> PartialEq for WeierstrassCurvePoint<U256, C>
where
    C: WeierstrassCurve<U256>,
{
    fn eq(&self, other: &Self) -> bool {
        match (self.is_infinity(), other.is_infinity()) {
            (true, true) => true,
            (true, false) | (false, true) => false,
            (false, false) => {
                // Compare via cross-multiplication to avoid inversions:
                // X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1 (mod P).
                let a = &self.inner;
                let b = &other.inner;
                Self::mul_m(a.x, b.z) == Self::mul_m(b.x, a.z)
                    && Self::mul_m(a.y, b.z) == Self::mul_m(b.y, a.z)
            }
        }
    }
}

impl<C> Mul<U256> for WeierstrassCurvePoint<U256, C>
where
    C: WeierstrassCurve<U256>,
{
    type Output = Self;

    fn mul(self, k: U256) -> Self::Output {
        self.scalar_mul(&k)
    }
}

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

/// NIST P-256 (`secp256r1`): `y^2 = x^3 - 3x + b` over `F_p`,
/// `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
///
/// Used as the default working curve for the ECDH, directed-encryption and
/// ECDSA primitives in the sibling modules.
pub struct NistP256;

impl WeierstrassCurve<U256> for NistP256 {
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

/// Draws a cryptographically secure random scalar `d` uniformly from
/// `{2, ..., n-1}`, where `n` is the order of the curve generator.
///
/// This is the building block for every private-key / ephemeral-key generation
/// in the cryptographic schemes built on top of this module.
pub fn random_scalar<C: WeierstrassCurve<U256>>() -> U256 {
    let mut rng = rand::rng();
    loop {
        // `random_mod_vartime` returns a value in `[0, n)`; reject `0` and `1`
        // so the result lands in `{2, ..., n-1}`.
        let d = U256::random_mod_vartime(&mut rng, &C::N);
        if d > U256::ONE {
            return d;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NIST P-224 (`secp224r1`): `y^2 = x^3 - 3x + b` over `F_p`,
    /// `p = 2^224 - 2^96 + 1`.
    struct P224;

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
            x: U256::from_be_hex(
                "00000000b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
            ),
            y: U256::from_be_hex(
                "00000000bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
            ),
            z: U256::ONE,
        };
        const N: NonZero<U256> = NonZero::<U256>::from_be_hex(
            "00000000ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
        );
    }

    type Point = WeierstrassCurvePoint<U256, P224>;

    #[test]
    fn generator_is_on_curve() {
        assert!(Point::generator().is_on_curve());
    }

    #[test]
    fn infinity_is_on_curve() {
        assert!(Point::point_on_infinity().is_on_curve());
        assert!(Point::point_on_infinity().is_infinity());
    }

    #[test]
    fn adding_infinity_is_identity() {
        let g = Point::generator();
        let o = Point::point_on_infinity();
        assert_eq!(g.add(&o), g);
        assert_eq!(o.add(&g), g);
    }

    #[test]
    fn double_matches_self_addition() {
        let g = Point::generator();
        let doubled = g.double();
        assert_eq!(doubled, g.add(&g));
        assert!(doubled.is_on_curve());
    }

    #[test]
    fn point_plus_its_negation_is_infinity() {
        let g = Point::generator();
        let sum = g.add(&g.negate());
        assert!(sum.is_infinity());
    }

    #[test]
    fn scalar_mul_small_values() {
        let g = Point::generator();

        // 1*G == G
        assert_eq!(g.scalar_mul(&U256::ONE), g);
        // 2*G == G + G
        assert_eq!(g.scalar_mul(&TWO), g.add(&g));
        // 3*G == 2G + G
        assert_eq!(g.scalar_mul(&THREE), g.double().add(&g));

        // every multiple stays on the curve
        for k in 1u8..=16 {
            let p = g.scalar_mul(&U256::from_u8(k));
            assert!(p.is_on_curve(), "k = {k} left the curve");
        }
    }

    #[test]
    fn scalar_mul_is_distributive() {
        let g = Point::generator();
        // (a + b)*G == a*G + b*G
        let a = U256::from_u32(12345);
        let b = U256::from_u32(67890);
        let sum = a.add_mod(&b, &P224::P);
        assert_eq!(g.scalar_mul(&sum), g.scalar_mul(&a).add(&g.scalar_mul(&b)));
    }

    #[test]
    fn montgomery_ladder_matches_double_and_add() {
        let g = Point::generator();
        for k in [1u32, 2, 7, 255, 1024, 1_000_003] {
            let k = U256::from_u32(k);
            assert_eq!(g.scalar_mul(&k), g.scalar_mul_montgomery(&k));
        }
    }

    #[test]
    fn affine_round_trip() {
        let g = Point::generator();
        let p = g.scalar_mul(&U256::from_u32(424242));
        match p.to_affine() {
            AffinityPoint::Point { x, y } => {
                // Rebuilding from the affine coords must yield the same point.
                let rebuilt = Point::from_affine_coords(x, y);
                assert!(rebuilt.is_on_curve());
                assert_eq!(rebuilt, p);
            }
            AffinityPoint::Infinity => panic!("expected a finite point"),
        }
    }

    /// The crucial property: `N * G == O_E`.
    #[test]
    fn order_times_generator_is_infinity() {
        let g = Point::generator();
        let result = g.scalar_mul(&P224::N.get_copy());
        assert!(result.is_infinity(), "N*G must be the point at infinity");
        assert_eq!(result, Point::point_on_infinity());
    }

    #[test]
    fn n_plus_one_times_generator_is_generator() {
        let g = Point::generator();
        // (N + 1)*G == G  (since N*G == O_E)
        let n_plus_1 = P224::N.get_copy().add_mod(&U256::ONE, &P224::P);
        assert_eq!(g.scalar_mul(&n_plus_1), g);
    }
}

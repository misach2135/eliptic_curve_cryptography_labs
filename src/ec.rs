use crypto_bigint::{NonZero, U256};
use std::ops::{Add, Deref, DerefMut, Mul, Neg};

pub trait Curve {
    type FieldElementType: crypto_bigint::Zero;

    const P: NonZero<Self::FieldElementType>;
    const A: Self::FieldElementType;
    const B: Self::FieldElementType;
    const G: (Self::FieldElementType, Self::FieldElementType);
    const N: NonZero<Self::FieldElementType>;

    /// Needed so no-argument constructors (`identity`) can obtain a `&C`.
    fn instance() -> &'static Self;

    fn point_on_infinity() -> Point<Self::FieldElementType> {
        Point::Infinity
    }
}

#[derive(Clone)]
pub struct P224;

impl Curve for P224 {
    type FieldElementType = U256;

    const P: NonZero<U256> = NonZero::<U256>::new_unwrap(U256::from_be_hex(
        "00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001",
    ));
    const A: U256 =
        U256::from_be_hex("00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE");
    const B: U256 =
        U256::from_be_hex("00000000B4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4");
    const G: (U256, U256) = (
        U256::from_be_hex("00000000B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21"),
        U256::from_be_hex("00000000BD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34"),
    );
    const N: NonZero<U256> = NonZero::<U256>::new_unwrap(U256::from_be_hex(
        "00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D",
    ));

    fn instance() -> &'static Self {
        &P224
    }
}

#[derive(Clone, Debug)]
pub enum Point<T> {
    Infinity,
    Affine { x: T, y: T },
}

impl<T> PartialEq for Point<T>
where
    T: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Affine { x: l_x, y: l_y }, Self::Affine { x: r_x, y: r_y }) => {
                l_x.eq(r_x) && l_y.eq(r_y)
            }
            (Self::Infinity, Self::Infinity) => true,
            _ => false,
        }
    }
}

pub struct CurvePoint<'a, C, T> {
    point: Point<T>,
    curve: &'a C,
}

impl<'a, C, T> std::fmt::Debug for CurvePoint<'a, C, T>
where
    T: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.point.fmt(f)
    }
}

impl<'a, C, T> CurvePoint<'a, C, T> {
    pub fn point_on_infinity(curve: &'a C) -> Self {
        Self {
            point: Point::Infinity,
            curve,
        }
    }
}

impl<'a, C> CurvePoint<'a, C, U256>
where
    C: Curve<FieldElementType = U256>,
{
    /// The curve generator `G` as a point bound to `curve`.
    pub fn generator(curve: &'a C) -> Self {
        Self {
            point: Point::Affine {
                x: C::G.0,
                y: C::G.1,
            },
            curve,
        }
    }

    /// Builds an affine point from raw coordinates. The caller is responsible
    /// for validating it (see the protocol layer's `validate_point`) before
    /// trusting a point that came from outside.
    pub fn affine(curve: &'a C, x: U256, y: U256) -> Self {
        Self {
            point: Point::Affine { x, y },
            curve,
        }
    }

    /// x-coordinate of an affine point, or `None` for the point at infinity.
    pub fn x(&self) -> Option<U256> {
        match self.point {
            Point::Affine { x, .. } => Some(x),
            Point::Infinity => None,
        }
    }

    pub fn scalar_mul(&self, k: &U256) -> Self {
        // right-to-left double-and-add (variable time!)
        let mut result = Self::point_on_infinity(self.curve);
        let mut addend = self.clone();

        for i in 0..U256::BITS {
            if k.bit_vartime(i) {
                result = result + addend.clone();
            }
            addend = addend.clone() + addend;
        }

        result
    }
}

impl<'a, C, T> Clone for CurvePoint<'a, C, T>
where
    T: Clone,
{
    fn clone(&self) -> Self {
        Self {
            point: self.point.clone(),
            curve: self.curve, // shared references are Copy
        }
    }
}

impl<'a, C, T> DerefMut for CurvePoint<'a, C, T>
where
    C: Curve,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.point
    }
}

impl<'a, C, T> Deref for CurvePoint<'a, C, T>
where
    C: Curve,
{
    type Target = Point<T>;

    fn deref(&self) -> &Self::Target {
        &self.point
    }
}

impl<'a, C, T> PartialEq for CurvePoint<'a, C, T>
where
    C: Curve,
    T: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.point == other.point
    }
}

impl<'a, C> Add for CurvePoint<'a, C, U256>
where
    C: Curve<FieldElementType = U256>,
{
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        match (self.deref(), rhs.deref()) {
            (Point::Affine { .. }, Point::Infinity) => self.clone(),
            (Point::Infinity, Point::Affine { .. }) => rhs.clone(),
            (Point::Infinity, Point::Infinity) => Self::point_on_infinity(self.curve),
            (Point::Affine { x: x_1, y: y_1 }, Point::Affine { x: x_2, y: y_2 }) => {
                let p = &C::P;

                // P + (-P) = O; also covers doubling a point with y == 0
                // (vertical tangent).
                if x_1 == x_2 && (y_1 != y_2 || *y_1 == U256::ZERO) {
                    return Self::point_on_infinity(self.curve);
                }

                // slope: tangent for doubling, chord otherwise
                let lambda = if x_1 == x_2 {
                    // (3 * x_1^2 + a) / (2 * y_1)
                    let num = x_1
                        .square_mod(p)
                        .mul_mod(&U256::from(3u8), p)
                        .add_mod(&C::A, p);
                    let den = y_1.add_mod(y_1, p);
                    num.mul_mod(&den.invert_mod(p).expect("2*y != 0 here"), p)
                } else {
                    // (y_2 - y_1) / (x_2 - x_1)
                    let num = y_2.sub_mod(y_1, p);
                    let den = x_2.sub_mod(x_1, p);
                    num.mul_mod(&den.invert_mod(p).expect("x_1 != x_2 here"), p)
                };

                let x = lambda.square_mod(p).sub_mod(x_1, p).sub_mod(x_2, p);
                let y = lambda.mul_mod(&x_1.sub_mod(&x, p), p).sub_mod(y_1, p);

                Self {
                    point: Point::Affine { x, y },
                    curve: self.curve,
                }
            }
        }
    }
}

impl<'a, C> Mul<U256> for CurvePoint<'a, C, U256>
where
    C: Curve<FieldElementType = U256> + 'static,
{
    type Output = Self;

    fn mul(self, k: U256) -> Self::Output {
        self.scalar_mul(&k)
    }
}

impl<'a, C> Neg for CurvePoint<'a, C, U256>
where
    C: Curve<FieldElementType = U256> + 'static,
{
    type Output = Self;

    fn neg(self) -> Self::Output {
        match self.deref() {
            Point::Infinity => Self::point_on_infinity(self.curve),
            Point::Affine { x, y } => Self {
                point: Point::Affine {
                    x: *x,
                    y: y.neg_mod(&C::P),
                },
                curve: self.curve,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type P224Point = CurvePoint<'static, P224, U256>;

    /// Reference vectors for k*G on P-224, computed with an independent
    /// implementation and cross-checked against the NIST/SECG point
    /// multiplication test vectors.
    const TWO_G: (&str, &str) = (
        "00000000706A46DC76DCB76798E60E6D89474788D16DC18032D268FD1A704FA6",
        "000000001C2B76A7BC25E7702A704FA986892849FCA629487ACF3709D2E4E8BB",
    );
    const THREE_G: (&str, &str) = (
        "00000000DF1B1D66A551D0D31EFF822558B9D2CC75C2180279FE0D08FD896D04",
        "00000000A3F7F03CADD0BE444C0AA56830130DDF77D317344E1AF3591981A925",
    );
    const FIVE_G: (&str, &str) = (
        "0000000031C49AE75BCE7807CDFF22055D94EE9021FEDBB5AB51C57526F011AA",
        "0000000027E8BFF1745635EC5BA0C9F1C2EDE15414C6507D29FFE37E790A079B",
    );
    const BIG_K: u64 = 112233445566778899;
    const BIG_K_G: (&str, &str) = (
        "0000000061F077C6F62ED802DAD7C2F38F5C67F2CC453601E61BD076BB46179E",
        "000000002272F9E9F5933E70388EE652513443B5E289DD135DCC0D0299B225E4",
    );

    fn g() -> P224Point {
        CurvePoint {
            point: Point::Affine {
                x: P224::G.0,
                y: P224::G.1,
            },
            curve: P224::instance(),
        }
    }

    fn o() -> P224Point {
        CurvePoint::point_on_infinity(P224::instance())
    }

    fn affine(x: &str, y: &str) -> P224Point {
        CurvePoint {
            point: Point::Affine {
                x: U256::from_be_hex(x),
                y: U256::from_be_hex(y),
            },
            curve: P224::instance(),
        }
    }

    /// y^2 == x^3 + a*x + b (mod p); the point at infinity is on the curve.
    fn is_on_curve(pt: &P224Point) -> bool {
        match pt.deref() {
            Point::Infinity => true,
            Point::Affine { x, y } => {
                let p = &P224::P;
                let lhs = y.square_mod(p);
                let rhs = x
                    .square_mod(p)
                    .mul_mod(x, p)
                    .add_mod(&P224::A.mul_mod(x, p), p)
                    .add_mod(&P224::B, p);
                lhs == rhs
            }
        }
    }

    #[test]
    fn curve_constants_are_consistent() {
        // a == -3 mod p, as specified for the NIST curves
        assert!(P224::A == U256::from(3u8).neg_mod(&P224::P));
        assert!(is_on_curve(&g()), "generator must satisfy curve equation");
    }

    /// `base^exp mod modulus`, used by the Miller-Rabin self-test below.
    fn modpow(base: U256, exp: &U256, modulus: U256) -> U256 {
        use crypto_bigint::Odd;
        use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
        let params = FixedMontyParams::new(Odd::new(modulus).expect("odd modulus"));
        FixedMontyForm::new(&base, &params).pow(exp).retrieve()
    }

    /// Deterministic Miller-Rabin with the first twelve primes as witnesses —
    /// enough to flag a one-character transcription error that turned a prime
    /// constant into a composite.
    fn is_probable_prime(n: U256) -> bool {
        let two = U256::from_u64(2);
        if n == two {
            return true;
        }
        if !n.bit_vartime(0) {
            return false; // even
        }
        let one = U256::ONE;
        let n_minus_1 = n.wrapping_sub(&one);
        let s = n_minus_1.trailing_zeros();
        let d = n_minus_1.shr_vartime(s);

        for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
            let a = U256::from_u64(a);
            if a >= n {
                continue;
            }
            let mut x = modpow(a, &d, n);
            if x == one || x == n_minus_1 {
                continue;
            }
            let mut witnessed_composite = true;
            for _ in 0..s.saturating_sub(1) {
                x = modpow(x, &two, n);
                if x == n_minus_1 {
                    witnessed_composite = false;
                    break;
                }
            }
            if witnessed_composite {
                return false;
            }
        }
        true
    }

    #[test]
    fn p224_constants_pass_self_test() {
        // p = 2^224 - 2^96 + 1, computed independently of the hard-coded hex.
        let two_224 = U256::ONE.shl_vartime(224);
        let two_96 = U256::ONE.shl_vartime(96);
        let p_formula = two_224.wrapping_sub(&two_96).wrapping_add(&U256::ONE);
        assert!(p_formula == *P224::P, "p != 2^224 - 2^96 + 1");

        // a = p - 3.
        assert!(P224::A == P224::P.wrapping_sub(&U256::from_u64(3)));

        // bitlen(p) == bitlen(n) == 224.
        assert_eq!(P224::P.bits_vartime(), 224);
        assert_eq!(P224::N.bits_vartime(), 224);

        // Nonsingular curve: discriminant 4a^3 + 27b^2 != 0 (mod p).
        let p = &P224::P;
        let a3 = P224::A.square_mod(p).mul_mod(&P224::A, p);
        let four_a3 = a3.mul_mod(&U256::from_u64(4), p);
        let b2 = P224::B.square_mod(p);
        let twentyseven_b2 = b2.mul_mod(&U256::from_u64(27), p);
        let disc = four_a3.add_mod(&twentyseven_b2, p);
        assert!(disc != U256::ZERO, "curve is singular");

        // p and n are prime.
        assert!(is_probable_prime(*P224::P), "p must be prime");
        assert!(is_probable_prime(*P224::N), "n must be prime");

        // G on the curve and of order n.
        assert!(is_on_curve(&g()));
        assert!(g() * *P224::N == o(), "n*G must be the identity");
    }

    #[test]
    fn identity_is_additive_neutral() {
        assert!(g() + o() == g());
        assert!(o() + g() == g());
        assert!(o() + o() == o());
    }

    #[test]
    fn adding_inverse_gives_identity() {
        assert!(g() + (-g()) == o());
        let q = g() * U256::from_u64(5);
        assert!(q.clone() + (-q) == o());
    }

    #[test]
    fn negation_mirrors_y_and_is_involutive() {
        let minus_g = -g();
        // -G = (G.x, p - G.y)
        assert!(
            minus_g
                == affine(
                    "00000000B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21",
                    "0000000042C89C774A08DC04B3DD201932BC8A5EA5F8B89BBB2A7E667AFF81CD",
                )
        );
        assert!(is_on_curve(&minus_g));
        assert!(-(-g()) == g());
        assert!(-o() == o());
    }

    #[test]
    fn doubling_matches_reference_vector() {
        let double = g() + g();
        assert!(is_on_curve(&double));
        assert!(double == affine(TWO_G.0, TWO_G.1));
    }

    #[test]
    fn chord_addition_matches_reference_vector() {
        let triple = affine(TWO_G.0, TWO_G.1) + g();
        assert!(is_on_curve(&triple));
        assert!(triple == affine(THREE_G.0, THREE_G.1));
    }

    #[test]
    fn addition_is_commutative() {
        let q = affine(TWO_G.0, TWO_G.1);
        assert!(g() + q.clone() == q + g());
        assert!(g() + o() == o() + g());
    }

    #[test]
    fn addition_is_associative() {
        let p = g();
        let q = affine(TWO_G.0, TWO_G.1);
        let r = affine(FIVE_G.0, FIVE_G.1);
        let lhs = (p.clone() + q.clone()) + r.clone();
        let rhs = p + (q + r);
        assert!(lhs == rhs);
    }

    #[test]
    fn addition_results_stay_on_curve() {
        // closure: 2G, 3G, ..., 20G are all on the curve
        let mut acc = g();
        for _ in 0..19 {
            acc = acc + g();
            assert!(is_on_curve(&acc));
            assert!(acc != o(), "kG must not hit infinity for k < n");
        }
    }

    #[test]
    fn scalar_mul_by_zero_gives_identity() {
        assert!(g() * U256::ZERO == o());
    }

    #[test]
    fn scalar_mul_by_one_gives_generator() {
        assert!(g() * U256::ONE == g());
    }

    #[test]
    fn scalar_mul_of_identity_is_identity() {
        assert!(o() * U256::from_u64(7) == o());
        assert!(o() * *P224::N == o());
    }

    #[test]
    fn scalar_mul_matches_reference_vectors() {
        for (k, expected) in [(2u64, TWO_G), (3, THREE_G), (5, FIVE_G), (BIG_K, BIG_K_G)] {
            let result = g() * U256::from_u64(k);
            assert!(is_on_curve(&result));
            assert!(result == affine(expected.0, expected.1), "k = {k}");
        }
    }

    #[test]
    fn scalar_mul_matches_repeated_addition() {
        let by_addition = g() + g() + g() + g() + g();
        assert!(g() * U256::from_u64(5) == by_addition);
    }

    #[test]
    fn group_order_annihilates_generator() {
        assert!(g() * *P224::N == o());
    }

    #[test]
    fn order_minus_one_gives_negated_generator() {
        let n_minus_1 = P224::N.wrapping_sub(&U256::ONE);
        assert!(g() * n_minus_1 == -g());
    }

    #[test]
    fn scalar_mul_is_distributive_over_scalar_addition() {
        // (a + b)G == aG + bG (a + b < n, so no reduction is involved)
        let a = U256::from_u64(BIG_K);
        let b = U256::from_u64(5);
        let lhs = g() * a.add_mod(&b, &P224::N);
        let rhs = g() * a + g() * b;
        assert!(lhs == rhs);
    }

    #[test]
    fn scalar_mul_is_compatible_with_scalar_product() {
        // k*(l*G) == (k*l mod n)*G
        let k = U256::from_u64(BIG_K);
        let l = U256::from_u64(3);
        let lhs = (g() * l) * k;
        let rhs = g() * k.mul_mod(&l, &P224::N);
        assert!(lhs == rhs);
        assert!((g() * U256::from_u64(5)) * U256::from_u64(3) == g() * U256::from_u64(15));
    }

    #[test]
    fn scalar_wraps_modulo_group_order() {
        // kG == (k mod n)G even when k >= n
        let n_plus_1 = P224::N.wrapping_add(&U256::ONE);
        assert!(g() * n_plus_1 == g());
        let n_plus_5 = P224::N.wrapping_add(&U256::from_u64(5));
        assert!(g() * n_plus_5 == affine(FIVE_G.0, FIVE_G.1));
    }
}

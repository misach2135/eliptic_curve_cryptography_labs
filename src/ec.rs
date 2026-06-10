use crate::common::{GroupOperations, U224};
use std::marker::PhantomData;

pub trait CurveParams {
    type FieldElement;
    const P: Self::FieldElement;
    const A: Self::FieldElement;
    const B: Self::FieldElement;
    const G: (Self::FieldElement, Self::FieldElement);
    const N: Self::FieldElement;
}

#[derive(Clone)]
pub struct P224Params;

impl CurveParams for P224Params {
    type FieldElement = U224;

    const P: U224 = U224::from_be_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001");
    const A: U224 = U224::from_be_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE");
    const B: U224 = U224::from_be_hex("B4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4");
    const G: (U224, U224) = (
        U224::from_be_hex("B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21"),
        U224::from_be_hex("BD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34"),
    );
    const N: U224 = U224::from_be_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D");
}

// #[derive(Clone)]
// pub struct WeierstrassEllipticCurve<C: CurveParams> {
//     _curve_params_marker: std::marker::PhantomData<C>,
// }

#[derive(Clone)]
pub enum Point<T> {
    Infinity,
    Affine { x: T, y: T },
}

#[derive(Clone)]
pub struct CurvePoint<C: CurveParams> {
    point: Point<C::FieldElement>,
    _marker: PhantomData<C>,
}

impl GroupOperations for CurvePoint<P224Params> {
    fn neutral_element() -> Self {
        Self::Infinity
    }

    fn add(&self, b: &Self) -> Self {
        match b {
            Point::Infinity => self.clone(),
            Point::NonInfinity(x) => todo!(),
            Point::_Marker(_) => unreachable!("utility type for holding information about curve"),
        }
    }

    fn multiply(&self, b: &Self) -> Self {
        todo!()
    }
}

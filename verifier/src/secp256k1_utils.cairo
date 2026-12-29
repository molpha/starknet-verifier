//! Thin wrappers over StarkNet's native secp256k1 syscalls, plus the helpers
//! the EVM contract implements by hand in `LibSecp256k1.sol`
//! (the Ethereum-address derivation used for the Schnorr commitment and as a node
//! identity).

use core::integer::u128_byte_reverse;
use core::keccak::keccak_u256s_be_inputs;
use starknet::SyscallResultTrait;
use starknet::secp256_trait::{Secp256PointTrait, Secp256Trait};
use starknet::secp256k1::Secp256k1Point;
use crate::constants::{ADDRESS_MASK, FIELD_P};

/// Constructs a curve point from affine coordinates; `None` if not on-curve.
///
/// The syscall fails, and with it the whole transaction, on a coordinate that is not a field
/// element, so those are refused here. `(0, 0)` is the point at infinity.
pub fn new_point(x: u256, y: u256) -> Option<Secp256k1Point> {
    if x >= FIELD_P() || y >= FIELD_P() {
        return Option::None;
    }
    Secp256Trait::<Secp256k1Point>::secp256_ec_new_syscall(x, y).unwrap_syscall()
}

/// The secp256k1 generator point G.
pub fn generator() -> Secp256k1Point {
    Secp256Trait::<Secp256k1Point>::get_generator_point()
}

/// Affine coordinates `(x, y)` of a point.
pub fn coords(p: Secp256k1Point) -> (u256, u256) {
    p.get_coordinates().unwrap_syscall()
}

/// EC point addition `a + b`.
pub fn add(a: Secp256k1Point, b: Secp256k1Point) -> Secp256k1Point {
    a.add(b).unwrap_syscall()
}

/// EC scalar multiplication `scalar · p`.
pub fn mul(p: Secp256k1Point, scalar: u256) -> Secp256k1Point {
    p.mul(scalar).unwrap_syscall()
}

/// Ethereum address of a public key: low 160 bits of
/// `keccak256(x_be32 ‖ y_be32)`. Matches `LibSecp256k1.toAddress`.
///
/// The two words are hashed as big-endian u256 inputs directly, rather than through a
/// `ByteArray`; the digest comes back little-endian and is byte-reversed like `keccak_bytes`.
pub fn point_eth_address(x: u256, y: u256) -> felt252 {
    let le = keccak_u256s_be_inputs(array![x, y].span());
    let digest = u256 { high: u128_byte_reverse(le.low), low: u128_byte_reverse(le.high) };
    let masked = digest & ADDRESS_MASK();
    masked.try_into().unwrap()
}

/// Ethereum address of a point.
pub fn eth_address(p: Secp256k1Point) -> felt252 {
    let (x, y) = coords(p);
    point_eth_address(x, y)
}

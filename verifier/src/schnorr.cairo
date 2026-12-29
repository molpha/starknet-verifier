//! Schnorr signature verification — a faithful port of `LibSchnorr.sol`.
//!
//! The EVM library verifies a Schnorr signature `(s, R)` for public key `P`
//! using the `ecrecover` trick from Chronicle/Scribe:
//!
//!   challenge e = keccak256(Pₓ ‖ Pₚ ‖ message ‖ commitment) mod Q
//!   ecrecover(−s·Pₓ, Pₚ+27, Pₓ, −e·Pₓ)  ==  s·G − e·P  (as an address)
//!   accept iff that recovered address equals `commitment` ( == address(R) ).
//!
//! StarkNet has native secp256k1, so instead of abusing `ecrecover` we compute
//! `T = s·G − e·P` directly and compare `ethAddress(T)` to `commitment`. This
//! is mathematically identical: the EVM `ecrecover` recovers exactly that point.

use starknet::secp256k1::Secp256k1Point;
use crate::byte_utils::{append_address_be, append_u256_be, keccak_bytes};
use crate::constants::CURVE_ORDER_Q;
use crate::secp256k1_utils as ec;

/// challenge = keccak256(Pₓ ‖ Pₚ ‖ message ‖ commitment) mod Q
///
/// 85-byte preimage. `commitment` must already be address-sized; see
/// `byte_utils::is_address_sized`.
pub fn challenge(px: u256, parity: u8, message: u256, commitment: felt252) -> u256 {
    let mut buf: ByteArray = "";
    append_u256_be(ref buf, px);
    buf.append_byte(parity);
    append_u256_be(ref buf, message);
    append_address_be(ref buf, commitment);
    keccak_bytes(@buf) % CURVE_ORDER_Q()
}

/// Verifies a Schnorr signature for the public key `p`, without range guards. Equivalent to
/// `LibSchnorr.verifySignatureTrusted`. Caller must ensure that `0 < signature < Q` and that
/// `commitment` is non-zero and address-sized.
///
/// Computes `T = s·G − e·P` as `s·G + (Q − e)·P`. Folding the negation into the
/// scalar lets us reuse `p` directly for the scalar-mul and skips a point
/// negation (a `get_coordinates` + `secp256_ec_new` syscall pair).
pub fn verify_trusted_point(
    p: Secp256k1Point, message: u256, signature: u256, commitment: felt252,
) -> bool {
    let (px, py) = ec::coords(p);
    let parity: u8 = (py.low % 2).try_into().unwrap();
    let e = challenge(px, parity, message, commitment);

    let s_g = ec::mul(ec::generator(), signature);
    let neg_e_p = ec::mul(p, CURVE_ORDER_Q() - e);
    let t = ec::add(s_g, neg_e_p);

    ec::eth_address(t) == commitment
}

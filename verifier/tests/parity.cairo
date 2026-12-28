//! Byte-level parity with the other verifiers.
//!
//! The attestations of the EVM verifier's `attestation.json`, which the TypeScript SDK runs too,
//! must hash to the digests listed there and verify here as they are.

use verifier::byte_utils::{
    append_u256_be, append_u32_be, append_u64_be, append_u8_be, keccak_bytes, read_be, read_u256_be,
};
use verifier::constants::{MESSAGE_PREFIX, PROVIDER_LOG_PREFIX, REGISTRY_ROOT_PREFIX};
use verifier::interface::Attestation;
use super::data::{Golden, load};
use super::support::{assert_code, config, deploy_as, message};

fn golden() -> Golden {
    load("tests/data/golden.txt")
}

fn hash(text: ByteArray) -> u256 {
    keccak_bytes(@text)
}

/// Starknet's keccak is little-endian; everything else in this repo rests on this conversion.
#[test]
fn keccak_is_evm_compatible() {
    assert(
        hash(
            "",
        ) == u256 {
            high: 0xc5d2460186f7233c927e7db2dcc703c0, low: 0xe500b653ca82273b7bfad8045d85a470,
        },
        'keccak of nothing',
    );
}

#[test]
fn domain_separators_are_the_hashes_of_their_names() {
    assert(hash("MOLPHA_MESSAGE_V2") == MESSAGE_PREFIX(), 'message');
    assert(hash("MOLPHA_REGISTRY_ROOT_V1") == REGISTRY_ROOT_PREFIX(), 'registry root');
    assert(hash("MOLPHA_PROVIDER_LOG_V1") == PROVIDER_LOG_PREFIX(), 'provider log');
}

#[test]
fn golden_messages_and_signatures() {
    let g = golden();
    let mirror = deploy_as(config(), @g.registry, @g.entries);
    assert(g.cases.len() == 2, 'two cases');
    for c in g.cases.span() {
        let att = *c.attestation;
        let digest = message(att.payload, att.signature.node_bitmap, att.signature.provider_key_id);
        assert(digest == *c.message_hash, 'message hash');
        assert_code(mirror, att, *c.code, 'code');
    }
}

/// The narrow widths and the order are the easiest thing to get wrong in a port. A wrong one still
/// makes a well-formed digest, one that nobody signs.
#[test]
fn the_message_depends_on_widths_and_order() {
    let att: Attestation = *golden().cases.at(0).attestation;
    let p = att.payload;
    let canonical = message(p, att.signature.node_bitmap, att.signature.provider_key_id);
    let build = |wide_required: bool, wide_bitmap: bool, swapped: bool| -> u256 {
        let mut buf: ByteArray = "";
        append_u256_be(ref buf, MESSAGE_PREFIX());
        let (first, second) = if swapped {
            (p.source_id, p.value)
        } else {
            (p.value, p.source_id)
        };
        append_u256_be(ref buf, first);
        append_u256_be(ref buf, second);
        append_u32_be(ref buf, p.registry_version);
        if wide_required {
            append_u32_be(ref buf, p.signatures_required.into());
        } else {
            append_u8_be(ref buf, p.signatures_required);
        }
        append_u64_be(ref buf, p.timestamp);
        if wide_bitmap {
            append_u256_be(ref buf, att.signature.node_bitmap.into());
        } else {
            append_u64_be(ref buf, att.signature.node_bitmap);
        }
        append_u32_be(ref buf, att.signature.provider_key_id);
        keccak_bytes(@buf)
    };
    assert(build(false, false, false) == canonical, 'canonical');
    assert(build(true, false, false) != canonical, 'signatures_required');
    assert(build(false, true, false) != canonical, 'node_bitmap');
    assert(build(false, false, true) != canonical, 'order');
}

#[test]
fn bytes_read_back_as_written() {
    let word = u256 {
        high: 0x0102030405060708090a0b0c0d0e0f10, low: 0xf1f2f3f4f5f6f7f8f9fafbfcfdfeff00,
    };
    let mut buf: ByteArray = "";
    append_u8_be(ref buf, 0xab);
    append_u256_be(ref buf, word);
    append_u32_be(ref buf, 0xffffffff);
    append_u64_be(ref buf, 0x8000000000000001);
    assert(read_be(@buf, 0, 1) == 0xab, 'u8');
    assert(read_u256_be(@buf, 1) == word, 'u256');
    assert(read_be(@buf, 33, 4) == 0xffffffff, 'u32');
    assert(read_be(@buf, 37, 8) == 0x8000000000000001, 'u64');
}

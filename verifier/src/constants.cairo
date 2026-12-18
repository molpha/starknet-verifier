//! secp256k1 curve constants and Molpha domain separators.
//!
//! The domain separators are `keccak256` of their ASCII labels, matching the
//! values in `Verifier.sol`:
//!   MESSAGE_PREFIX = keccak256("MOLPHA_MESSAGE_V1")
//!   POP_DOMAIN     = keccak256("MOLPHA_VERIFIER_V1")
//!   PROVIDER_POP_DOMAIN = keccak256("MOLPHA_PROVIDER_POP_V1")

/// Field modulus P of secp256k1.
pub fn FIELD_P() -> u256 {
    u256 { high: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF, low: 0xFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F }
}

/// Group order Q of secp256k1.
pub fn CURVE_ORDER_Q() -> u256 {
    u256 { high: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE, low: 0xBAAEDCE6AF48A03BBFD25E8CD0364141 }
}

/// Mask selecting the low 160 bits — the Ethereum address of a public key.
pub fn ADDRESS_MASK() -> u256 {
    u256 { high: 0xffffffff, low: 0xffffffffffffffffffffffffffffffff }
}

/// keccak256("MOLPHA_MESSAGE_V1")
pub fn MESSAGE_PREFIX() -> u256 {
    u256 { high: 0xa75523a2ab7b718d9cffd2fa97ed069f, low: 0xc12184eabee7d507854d0922f70e7fe7 }
}

/// keccak256("MOLPHA_VERIFIER_V1")
pub fn POP_DOMAIN() -> u256 {
    u256 { high: 0x789b999d1d38ea94308dd6904bfa70cf, low: 0x9ee14dd2b978fb6d2c894c9c84150a04 }
}

/// keccak256("MOLPHA_PROVIDER_POP_V1"): the provider registration domain, so a node's
/// proof never registers a provider and a provider's never registers a node.
pub fn PROVIDER_POP_DOMAIN() -> u256 {
    u256 { high: 0x8968694d94f36ebc23e143fbc9421a93, low: 0x911da53af357158d6a097171823bcae5 }
}

/// Milliseconds per second. `timestamp` is unix milliseconds; `max_age` and registry
/// activation are in seconds.
pub const MILLIS_PER_SECOND: u64 = 1000;

/// Key slots in one registry version: one per bit of the 256-bit signers bitmap.
pub const MAX_SLOTS: u32 = 256;

/// Bits `0..63` of the signers bitmap are node slots, so at most 64 nodes.
pub const NODE_SLOTS: u32 = 64;

/// Provider slots `0..191` are bits `64..255`. Slot 0 (bit 64) is reserved for the Molpha
/// signer; `add_provider` takes slots `1..191`.
pub const PROVIDER_SLOTS: u32 = 192;

/// `2^64`: dividing the low limb of the bitmap by it drops the node bits.
pub const TWO_POW_64: u128 = 0x10000000000000000;

/// How long a superseded registry version keeps verifying after its successor
/// activates, in seconds. Matches `PREVIOUS_GRACE` in `Verifier.sol`.
///
/// Historical *rounds* stay verifiable forever; historical *versions* stop
/// being usable. Without this, threshold-many keys from any version that ever
/// existed could mint a fresh-timestamped update indefinitely, making the
/// effective trust set the union of every node set in history.
pub const PREVIOUS_GRACE: u64 = 60;

/// Node lifecycle. An address that has been registered is never reusable:
/// removal moves it to `RETIRED` and nothing moves it back. Each address's
/// membership is then a single contiguous version interval.
pub const NODE_NEVER: u8 = 0;
pub const NODE_ACTIVE: u8 = 1;
pub const NODE_RETIRED: u8 = 2;

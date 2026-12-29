//! secp256k1 curve constants, Molpha domain separators and protocol constants.

/// Field modulus P of secp256k1.
pub fn FIELD_P() -> u256 {
    u256 { high: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF, low: 0xFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F }
}

/// Group order Q of secp256k1.
pub fn CURVE_ORDER_Q() -> u256 {
    u256 { high: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE, low: 0xBAAEDCE6AF48A03BBFD25E8CD0364141 }
}

/// Mask selecting the low 160 bits, the Ethereum address of a public key.
pub fn ADDRESS_MASK() -> u256 {
    u256 { high: 0xffffffff, low: 0xffffffffffffffffffffffffffffffff }
}

/// keccak256("MOLPHA_MESSAGE_V2")
pub fn MESSAGE_PREFIX() -> u256 {
    u256 { high: 0x213152507e897725c92623f6dce814e8, low: 0x1ee7cdbd3a460c68d687de9936c3ab19 }
}

/// keccak256("MOLPHA_REGISTRY_ROOT_V1")
pub fn REGISTRY_ROOT_PREFIX() -> u256 {
    u256 { high: 0x2a4ad488c80784b312b89e976167353f, low: 0x7f769b5560d20917b5fdc438f20616ad }
}

/// keccak256("MOLPHA_PROVIDER_LOG_V1")
pub fn PROVIDER_LOG_PREFIX() -> u256 {
    u256 { high: 0x738b39a4516873e0b113ed42acb80996, low: 0x1de7ab2308e995579774eb10791cb013 }
}

/// Milliseconds per second. `timestamp` is unix milliseconds; `max_age` and every registry and
/// provider-key time are in seconds.
pub const MILLIS_PER_SECOND: u64 = 1000;

/// Node slots in a registry version: one per bit of `node_bitmap`.
pub const NODE_SLOTS: u32 = 64;

/// Seconds a registry version keeps accepting rounds after its successor was published. A protocol
/// constant, the same on every chain.
///
/// Historical *rounds* stay verifiable; historical *versions* stop taking new ones. Otherwise
/// threshold-many keys of any version that ever existed could sign fresh rounds forever.
pub const REGISTRY_GRACE_SECONDS: u64 = 600;

/// The lowest `min_signatures` a version may carry, and the fewest live nodes that can sign a
/// batch.
pub const MIN_SIGNATURES_FLOOR: u8 = 3;

/// Member 0 of the Solana registry.
pub const MOLPHA_SIGNER_ID: u32 = 0;

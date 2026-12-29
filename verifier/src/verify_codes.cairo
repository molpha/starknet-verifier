//! Result codes returned by `Verifier.verify` — a faithful port of
//! `VerifyCodes.sol`.
//!
//! Codes 0–10 are shared by the EVM, Solana and StarkNet verifiers: the same
//! payload must produce the same code on every chain. **Never renumber them.**
//! Two codes belong to mechanisms this implementation does not have; they are
//! kept so the numbering can never shift under them.

pub const R_OK: u8 = 0;
/// Reserved. Never returned by this implementation; kept so codes are never renumbered.
pub const R_FEED_WITNESS: u8 = 1;
pub const R_BAD_REGISTRY_VERSION: u8 = 2;
pub const R_MALFORMED: u8 = 3;
pub const R_NOT_YET_ACTIVE: u8 = 4;
pub const R_VERSION_EXPIRED: u8 = 5;
/// Reserved. Never returned by this implementation; kept so codes are never renumbered.
pub const R_COMPROMISED_QUORUM: u8 = 6;
/// A node bit without a live node, a provider key that is unknown or not active at the
/// attestation's time, or `signatures_required` below the version's `min_signatures`.
pub const R_BAD_QUORUM: u8 = 7;
pub const R_BAD_AGGREGATE: u8 = 8;
pub const R_BAD_SIGNATURE: u8 = 9;
pub const R_STALE: u8 = 10;

/// Returned only by `verify_provenance`, never by `verify`: the attestation verified, but its
/// provider key is not the required provider's. Outside the shared `0..10` range on purpose,
/// and equal to `MolphaLib.L_PROVIDER_ABSENT` on the EVM.
pub const R_PROVIDER_ABSENT: u8 = 0xF4;

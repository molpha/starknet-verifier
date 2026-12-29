//! Molpha StarkNet Verifier — a faithful Cairo port of the Molpha EVM
//! `Verifier.sol` contract.
//!
//! The protocol signs each oracle result once with a Molpha PoP-Schnorr
//! aggregate signature over secp256k1. The signed message deliberately omits
//! `chainId`, so the same `(AttestationPayload, SchnorrSignature)` payload is
//! valid on every chain. This crate reproduces the EVM verification logic
//! bit-for-bit:
//!
//!   message    = keccak256("MOLPHA_MESSAGE_V2" hash ‖ value ‖ sourceId ‖
//!                          u32(registryVersion) ‖ u8(signaturesRequired) ‖
//!                          u64(timestamp, unix ms) ‖ u64(nodeBitmap) ‖
//!                          u32(providerKeyId))
//!   challenge  = keccak256(Pₓ ‖ Pₚ ‖ message ‖ commitment) mod Q
//!   accept iff  ethAddress(s·G − challenge·P) == commitment
//!
//! where `P` is the plain EC sum of the signers' public keys: the nodes of the bitmap and,
//! when a provider key is named, that key. Any quorum of live nodes may sign; the verifier does
//! not check committee selection. The message preimage is 121 bytes; the field order and the
//! narrow widths are load bearing and shared with `VerifierLib.constructMessage` (EVM),
//! `compute_message_hash` (Rust) and the Go node client. Never reorder or widen a field
//! without a coordinated cross-VM release.
//!
//! The registry the keys come from is a mirror of the one on Solana. The contract keeps it by
//! itself: anybody may send it the next versions together with an attestation of their root
//! (`registry_sync` and `docs/registry-sync.md` of molpha-verifier).
//!
//! `verify` returns `(bool, u8)` and **never panics**, on any calldata — the
//! same total-function guarantee the EVM contract makes. A consumer calls it
//! through a contract syscall, so a panic would abort the caller's transaction
//! over conditions (a registry mirror lagging by one version, say) that are
//! transient and expected.

pub mod bitmap;
pub mod byte_utils;
pub mod constants;
pub mod interface;
pub mod registry_sync;
pub mod schnorr;
pub mod secp256k1_utils;
pub mod verifier;
pub mod verify_codes;

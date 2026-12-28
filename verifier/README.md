# Molpha StarkNet Verifier

A faithful Cairo port of the Molpha EVM `Verifier.sol`. It verifies the **same**
Molpha PoP-Schnorr aggregate signatures over secp256k1, so a payload signed once
by the Molpha node network verifies on both EVM and StarkNet.

The Molpha signed message deliberately omits `chainId`, which is what makes one
signature valid on every chain. This contract reproduces the EVM verification
pipeline exactly:

```
message         = keccak256("MOLPHA_MESSAGE_V2" ‖ value ‖ sourceId ‖ u32(registryVersion)
                            ‖ u8(signaturesRequired) ‖ u64(timestamp, unix ms)
                            ‖ u64(nodeBitmap) ‖ u32(providerKeyId))            121 bytes
X_coalition     = Σ Xᵢ   for each node i in nodeBitmap, plus the provider key  (plain EC sum)
challenge e     = keccak256(Pₓ ‖ Pₚ ‖ message ‖ commitment) mod Q               85 bytes
accept iff        ethAddress(s·G − e·X_coalition) == commitment
```

The message field order and the narrow widths (`u32` / `u8` / `u64`, not padded
words) are load bearing. They are shared with `VerifierLib.constructMessage`,
the Rust verifier's `compute_message_hash` and the Go node client's
`buildMessage`; changing any of them breaks every chain at once.

The EVM library implements the final check with the Chronicle/Scribe
`ecrecover` trick (which recovers exactly the point `s·G − e·P`). StarkNet has
native secp256k1 syscalls, so this port computes `s·G − e·P` directly and
compares its Ethereum address to the commitment — mathematically identical, no
`ecrecover` needed.

## Source mapping

| EVM (`evm-verifier/src`) | Cairo (`src`) |
|---|---|
| `Verifier.sol` | `verifier.cairo` (the `Verifier` contract) |
| `libs/VerifyCodes.sol` | `verify_codes.cairo` |
| `interfaces/IVerifier.sol`, `interfaces/IRegistryMirror.sol` | `interface.cairo` |
| `libs/RegistrySyncLib.sol` | `registry_sync.cairo` |
| `libs/ProviderRecordLib.sol` | `ProviderRecord` in `verifier.cairo` |
| `libs/LibSchnorr.sol` | `schnorr.cairo` |
| `libs/LibSecp256k1.sol` | `secp256k1_utils.cairo` (native syscalls + helpers) |
| `libs/BitmapLib.sol` | `bitmap.cairo` |
| SSTORE2 node table, one per version | `node_heads`, `node_previous`, `node_keys` in `verifier.cairo` |
| `abi.encodePacked` + `keccak256` | `byte_utils.cairo` |

### Storage model

The EVM contract keeps one immutable blob with all 64 node slots per registry version. Copying
64 keys would be expensive here, so a version stores only the slots it changed:
`node_heads[slot]` is the version that last changed the slot, `node_keys[(version, slot)]` is the
key it got, and `node_previous[(version, slot)]` is the version that changed it before. Reading a
slot at version `v` starts at the head and walks back to the last change at or before `v`. The
newest version never walks. History is never overwritten, so old rounds stay verifiable.

Each version has one packed `RegistryEntry` (publish time, minimum signatures, slot and live-node
counts, whether it is the newest) and its root. Each provider key has one packed `ProviderRecord`
(member id, active from, revoked at) and its key, by key id. Neither is ever deleted.

### Sync

`sync_nodes` and `sync_providers` are the only calls that write, and anybody may send them; the
repo README has the rules. The order inside them is a security property: the aggregate signature is
checked with the keys the mirror already has before a single key is read from the batch. The
aggregate key is a plain sum, so a key that has proved no possession could be chosen to cancel the
honest ones (`a_rogue_node_key_in_the_batch_cannot_sign_for_it`).

Where two rules refuse the same batch, this contract and the Rust reference may name different
ones: the reference checks the batch first. The accepted and refused sets are the same.

### `verify` never reverts

`verify(attestation, max_age) -> (bool, u8)` is a total function; every failure
is a code, not a panic. This matters because consumers call it through a
contract syscall, where a panic aborts the caller's whole transaction — over
conditions like a registry mirror lagging one version, which are transient and
expected. The codes are shared with the EVM and Solana verifiers and are
append-only.

Keeping it total is a real constraint on the implementation: `new_point` refuses
coordinates that would make the syscall revert, oversized commitments are
rejected before they reach `append_word`, and the aggregate-at-infinity case is a returned code. The
`curve_assumptions.cairo` tests pin the StarkNet syscall behaviour that makes
the last one possible without a pre-check.

## Cross-chain parity tests

`tests/data` holds the vectors, **generated** by `../scripts/gen_fixtures.mjs` from the EVM
verifier's `test/fixtures`, which in turn are the Rust reference's. Regenerate from the repo root
with `node scripts/gen_fixtures.mjs <path to evm-verifier>`; `tests/data.cairo` has the types.

- `registry_vectors.cairo`: roots, log roots, malformed preimages and entries, whole sync batches
  with real signatures, version windows, the signer floor, and a mirror of the real devnet registry.
- `provider_vectors.cairo`: `verify` and `verify_provenance` over provider rounds.
- `parity.cairo`: keccak and message encoding, and the attestations the TypeScript SDK runs too.
- `curve_assumptions.cairo`: the secp256k1 syscall behaviour that `verify`'s totality depends on.
- `verify.cairo`, `sync.cairo`: this contract's own behaviour, rule by rule.

## Build & test

```bash
scarb build      # compiles the Verifier contract class
snforge test     # all tests, benchmarks included
scarb run bench  # gas benchmarks (see tests/benchmarks.cairo)
```

### Gas benchmarks

`tests/benchmarks.cairo` measures L2 gas per contract selector using snforge's
`--gas-report`. Each test makes one measured call, so its row is that call:

```bash
scarb run bench
# one scenario:
snforge test bench_verify_5_signers --gas-report
```

Current numbers live in the repo README, so there is one place to update when they move.

Requires Scarb 2.18 and `snforge` 0.64 (the README figures were taken with 0.65, which reads about 0.6% higher). Stay on Scarb 2.18 (Sierra 1.8.0) for
deploys: Sepolia RPC nodes currently fail fee estimation for Sierra 1.10.0
classes (Scarb 2.22) with JSON-RPC `-32603 Internal error`.

Molpha Starknet Verifier

Verify threshold-signed external data on Starknet using the same payload accepted by Molpha’s EVM and Solana verifiers.

The Molpha Starknet Verifier is the Cairo implementation of Molpha’s verification library. It allows Starknet applications to verify external data that has been independently fetched and threshold-signed by the Molpha network—without bridges, relayers, or Starknet-specific oracle infrastructure.

One signature. Every chain.

⸻

Status

Dzembronia (A4) testnet

This repository is under active development. The current testnet release is Dzembronia (A4), live since
2026-11-30.

	
Network	Starknet Sepolia
Audit	Not yet audited
Production Ready	No
Compatibility	EVM • Solana • Starknet

⸻

Why Molpha?

Most oracle networks operate separate infrastructure for every blockchain they support.

Molpha takes a different approach.

Data is fetched once by independent verifier nodes, threshold-signed into a common payload, and then verified natively on every supported virtual machine.

The Starknet verifier is one piece of that architecture.

                HTTP / API
                    │
                    ▼
         Molpha Verifier Network
      (independent verification)
                    │
                    ▼
       Threshold-signed payload
            ┌────────┼────────┐
            ▼        ▼        ▼
          EVM     Solana   Starknet

⸻

Features

* Native Cairo implementation
* Cross-chain compatible payload format
* Threshold Schnorr signature verification
* Historical registry versioning
* Stable registry slots (a removed node leaves a hole; nobody else moves)
* Aggregate public key reconstruction
* A registry mirrored from Solana, kept up to date by attestations: no owner, no admin
* Stateless verification API

⸻

Design goals

The verifier is designed around a small set of principles:

* Cross-chain consistency — identical verification logic across supported VMs.
* Deterministic execution — identical payloads produce identical results everywhere.
* Historical correctness — previously signed payloads remain verifiable forever.
* Minimal integration surface — applications only need to verify a signed payload.
* No bridge assumptions — verification happens entirely on Starknet.

⸻

Verification flow

1. Molpha verifier nodes independently fetch external data.
2. A threshold of nodes signs the canonical payload.
3. The payload is submitted to Starknet.
4. The verifier reconstructs the aggregate public key.
5. The Schnorr signature is verified.
6. Consumer contracts trust the payload if verification succeeds.

⸻

Signed payload

Every verifier reconstructs the same keccak256 preimage from the same calldata.
The field order and the narrow integer widths are load bearing — a `u32`
`signaturesRequired`, or `value` in any position but the first, produces a
perfectly well-formed digest that simply never matches the one the nodes signed.

message = keccak256(
    keccak256("MOLPHA_MESSAGE_V2")   32 bytes
    value                            32
    sourceId                         32
    registryVersion       uint32 BE   4
    signaturesRequired    uint8        1
    timestamp             uint64 BE    8   (unix MILLISECONDS)
    nodeBitmap            uint64 BE    8
    providerKeyId         uint32 BE    4   (0 = no provider)
)                                   = 121 bytes

`chainId` is deliberately absent: one signing ceremony produces one payload that
verifies everywhere. Bit `i` of `nodeBitmap` is node slot `i` of that registry
version. `providerKeyId` names the data provider's key that signed too; it counts
toward `signaturesRequired` as one signer, like a node, and at least one node must
sign. Provider keys are not part of a registry version: each has its own active
time. `verify` counts any provider's key on any source, so a consumer that needs one
provider pins it with `verify_provenance(attestation, max_age, provider_id)`
(`R_PROVIDER_ABSENT`, `0xF4`, otherwise).

⸻

Verification result

verify(attestation, max_age) -> (success, code)

`verify` is a total function. It never reverts, for any calldata, so a consumer
batching several payloads cannot lose all of them to one malformed input, and a
registry mirror that lags by a version reports that fact instead of aborting the
caller's transaction. The codes are shared with the EVM and Solana verifiers and
are append-only — never renumber them.

Code	Meaning
0	OK
2	Unknown registry version
3	Malformed input
4	Registry version not yet active at this timestamp
5	Registry version expired (more than 600 s after the next version was published)
7	A signer bit names no live node, the provider key is unknown or not active at the timestamp, or `signaturesRequired` is below the version's minimum
8	Aggregate public key is the point at infinity
9	Schnorr signature invalid
10	Payload older than the caller's `max_age` (seconds, compared on `timestamp / 1000`)

Codes 1 and 6 are reserved for mechanisms this implementation does not have; they
exist so the numbering can never shift under them.

`max_age` of `0` disables the freshness check entirely. That is not a neutral
default: a stateless verifier accepts a correctly signed payload forever, so
replay and ordering policy belong to the consuming contract.

⸻

Cross-chain compatibility

Unlike traditional oracle deployments, Molpha does not require a separate oracle network for every execution environment.

The same threshold-signed payload verifies natively across every supported verifier implementation.

Chain	Status
Starknet	✅
EVM	✅
Solana	✅

This enables developers to reuse the same verification model regardless of execution environment.

⸻

Registry mirror

Solana holds the only registry. This contract holds a copy of it, in two parts that
advance on their own: the node versions and the provider key log. Each part is a chain
of hashes, and each has a source whose Molpha rounds report its newest hash.

* `sync_nodes(attestation, preimages)` takes every version after the mirror's own, and an
  attestation of the last one's root.
* `sync_providers(attestation, entries)` takes every provider log entry after the mirror's
  last one, and an attestation of the resulting log root.

Anybody may call them. A batch is accepted when the attestation is from the pinned source,
is younger than the mirror's `max_age`, and is signed by the Molpha signer and at least
`2f + 1` nodes (between 3 and 18, `f = (n - 1) / 3` of the `n` live nodes). The signature is
checked only with keys the mirror held before the batch, and a node whose key the batch
changes may not sign it. A refused batch changes nothing.

The formats and rules are `docs/registry-sync.md` in molpha-verifier, shared byte for byte
with the EVM verifier.

Two things to know when you run a mirror:

* Nobody can repair one. If a single registry version removes or replaces so many nodes that
  the rest are fewer than the mirror's floor, that mirror can never take it: deploy a new one,
  or change the registry in smaller steps.
* A mirror that nobody syncs stays at its version. Rounds of newer versions get code 2 until
  someone sends the batch.

⸻

Historical registry versioning

Node membership changes never invalidate existing signatures.

Every version stays in storage with the keys it had. A version stops accepting new rounds
600 seconds after its successor was published, but a round dated inside its window verifies
forever.

⸻

Running locally

Build the contracts:

scarb build

Run the test suite:

snforge test

⸻

Test coverage

The repository includes tests for:

* Threshold signature verification
* Registry versioning, activation and expiry
* Registry sync: the Rust reference's 63 whole batches and 34 malformed preimages and entries
* Attacks on a sync: rogue keys in the batch, changed signers, wrong source, replays
* A mirror built from the real devnet registry, compared with Solana's own roots
* Aggregate public key reconstruction
* Payload tampering
* Message encoding, including field width and order sensitivity
* Reason-code parity with the EVM verifier
* Totality: `verify` returns a code rather than panicking, on any calldata
* Cross-chain parity against the EVM golden vectors

The vectors in `verifier/tests/data` are the Rust reference's and the EVM verifier's own,
written by `scripts/gen_fixtures.mjs` from the EVM repo's `test/fixtures`, so all three
verifiers run the same signatures, batches and outcomes. Regenerate with:

node scripts/gen_fixtures.mjs ../evm-verifier

⸻

Benchmarks

L2 gas of the one call, measured with snforge 0.65 on Scarb 2.18. Compare figures only
within one snforge version.

verify (18 live nodes)	L2 gas
3 nodes	20,312,656
5 nodes	20,813,812
5 nodes + provider	21,057,072
9 nodes	21,815,854
18 nodes	24,070,651

sync (5 node signers + the Molpha signer, unless noted)	L2 gas
sync_nodes: new node among 8	49,282,074
sync_nodes: new node among 63 (18 signers)	52,677,972
sync_nodes: new minimum only	40,204,641
sync_providers: new key	25,323,265
sync_providers: revocation	23,063,928

A version stores only the slots it changed. The newest version is read directly; a round at an
older one walks back one step for each later change of a signer's slot (5 of 8 nodes, one slot
changed three times since: 20,966,902). A node sync reads and hashes all 64 slots, which is most
of its cost.

Re-run from `verifier/`:

scarb run bench

⸻

Deployment

A verifier starts as a copy of the Solana registry. Write that copy to a file (this only reads
Solana):

SOLANA_RPC_URL=... node scripts/mirror-state.mjs --program <program id> \
  --registry-source <0x..> --provider-log-source <0x..> --max-age <seconds> \
  --out mirror-state.json

The two source ids and `--max-age` are fixed for the contract's life.

Deploy to Starknet Sepolia:

export STARKNET_RPC_URL=...
./scripts/deploy_testnet.sh

The deploying account comes from your sncast configuration (`snfoundry.toml`), not from
environment variables, and gets no rights over the contract. The script reads both roots back and
fails if they are not Solana's.

Deployed verifiers:

| Network | Address | Source |
|---------|---------|--------|
| Starknet Sepolia | `0x0134f5bf69aac953b62b3589f87f771c723f310c3c367af7cf1c86b048b764b4` | commit `2fd38d6`, the stable-slots verifier of Dzembronia (A4). Message V1: it does not verify V2 rounds |
| Starknet Sepolia | `0x032b9f47f12189668b94a5d62fb7d60f968ed0dbaf22090649d1d7a91d79cc38` | earlier verifier, replaced; do not use |

No V2 verifier is deployed yet.

⸻

Security

This implementation has not been independently audited.

It is intended for development, testing, and evaluation on testnets.

Please report security vulnerabilities privately before public disclosure. See SECURITY.md.

⸻

Related repositories

* Molpha Protocol
* Molpha EVM Verifier
* Molpha Solana Verifier
* Molpha SDK

⸻

License

Apache License 2.0

#!/usr/bin/env node
// Writes `verifier/tests/data/*.txt`, the vectors the Cairo tests run, from the EVM verifier's
// `test/fixtures/*.json`. Those hold the Rust reference's vectors as they are, so all three verifiers
// are held to the same signatures, batches and outcomes. No dependencies.
//
//   node scripts/gen_fixtures.mjs [path/to/evm-verifier]
//
// Each file is one value in Cairo's `Serde` form, one felt per line; the matching types are in
// `verifier/tests/data.cairo`.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { bytes, constructorCalldata, felt, list, nodeTable, u256 } from "./serde.mjs";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const evm = process.argv[2] ?? resolve(repo, "..", "evm-verifier");
const load = (name) => JSON.parse(readFileSync(join(evm, "test", "fixtures", name), "utf8"));

/** A short string; what does not fit in one felt is cut. */
const text = (s) => ["0x" + Buffer.from(s.slice(0, 31), "ascii").toString("hex")];
const attestation = ({ payload: p, signature: s }) => [
  ...u256(p.value), ...u256(p.sourceId), ...felt(p.registryVersion), ...felt(p.signaturesRequired), ...felt(p.timestamp),
  ...u256(s.signature), ...felt(s.commitment), ...felt(s.nodeBitmap), ...felt(s.providerKeyId),
];
/** The rule's name as the contract panics with it. */
const reason = (r) => text(r.replace(/^Attestation\./, ""));

function save(name, felts) {
  writeFileSync(join(repo, "verifier", "tests", "data", `${name}.txt`), felts.join("\n") + "\n");
  console.log(`${name}: ${felts.length} felts`);
}
mkdirSync(join(repo, "verifier", "tests", "data"), { recursive: true });

const sync = load("registry_sync.json");
save("config", [...u256(sync.programId), ...u256(sync.registrySourceId), ...u256(sync.providerLogSourceId), ...felt(3600)]);
save("versions", list(sync.versions, (v) => [
  ...felt(v.version), ...felt(v.publishedAt), ...felt(v.minSignatures), ...u256(v.previousRoot), ...u256(v.nodeKeysHash),
  ...u256(v.root), ...bytes(v.preimage), ...nodeTable(v.nodeKeys),
]));
save("log", list(sync.log, (l) => [...bytes(l.entry), ...u256(l.root)]));
save("rejects", list(sync.rejects, (r) => [...text(r.name), ...felt(r.version), ...bytes(r.preimage), ...reason(r.reason)]));
save("log_rejects", list(sync.logRejects, (r) => [...text(r.name), ...felt(r.logEntries), ...bytes(r.entry), ...reason(r.reason)]));
for (const [name, batches] of [["syncs", sync.syncs], ["psyncs", sync.psyncs]]) {
  save(name, list(batches, (b) => [
    ...text(b.name), ...felt(b.version), ...felt(b.successorPublishedAt), ...felt(b.logEntries), ...felt(b.clock),
    ...felt(b.maxAge), ...attestation(b.attestation), ...reason(b.outcome), ...list(b.items, bytes),
  ]));
}
save("windows", list(sync.windows, (w) => [
  ...text(w.name), ...felt(w.timestamp), ...felt(w.publishedAt), ...felt(w.successorPublishedAt), ...felt(w.accepted ? 1 : 0),
]));
save("floors", list(sync.floors, felt));

const provider = load("provider_keys.json");
save("provider_keys", list(provider.keys, (k) => [
  ...felt(k.keyId), ...felt(k.memberId), ...u256(k.x), ...u256(k.y), ...felt(k.activeFrom), ...felt(k.revokedAt),
]));
save("provider_registries", list(provider.registries, (r) => [...felt(r.version), ...felt(r.slotCount), ...nodeTable(r.nodeKeys)]));
save("provider_cases", list(provider.cases, (c) => [
  ...text(c.name), ...felt(c.registry),
  ...attestation({
    payload: {
      value: provider.value, sourceId: provider.sourceId, registryVersion: provider.registries[c.registry].version,
      signaturesRequired: c.required, timestamp: c.timestamp,
    },
    signature: { signature: c.s, commitment: c.commitment, nodeBitmap: c.nodeBitmap, providerKeyId: c.providerKeyId },
  }),
  ...felt(c.providerId), ...reason(c.verify), ...reason(c.provenance),
]));

const golden = load("attestation.json");
const { registry } = golden;
save("golden", [
  ...felt(registry.version), ...u256(4), ...felt(registry.publishedAt), ...felt(registry.minSignatures), ...nodeTable(registry.nodeKeys),
  ...list(registry.providerLog, bytes),
  ...list(golden.cases, (c) => [...attestation(c.attestation), ...u256(c.expected.messageHash), ...felt(c.expected.verifyCode)]),
]);

// What `scripts/mirror-state.mjs` read from Solana devnet as `deploy_testnet.sh` passes it, and the roots
// Solana stores.
const state = load("mirror-state.json");
save("devnet", [...constructorCalldata(state), ...u256(state.solana.root), ...u256(state.solana.providerLogRoot)]);

#!/usr/bin/env node
// Reads the Molpha registry on Solana and writes the state a new mirror is deployed with: the
// constructor arguments of the EVM and Starknet verifiers. No dependencies, sends nothing.
//
//   SOLANA_RPC_URL=<rpc> node scripts/mirror-state.mjs \
//     --program <program id> --registry-source <0x..32> --provider-log-source <0x..32> \
//     --max-age <seconds> [--out mirror-state.json]
//
// The two source ids are what the mirror pins for its life: REGISTRY_SOURCE and PROVIDER_LOG_SOURCE.
// `solana.root` and `solana.providerLogRoot` in the output are Solana's own hashes. The verifier works
// both out from the data, so a deployment that shows the same two values holds Solana's data.
//
// The account layouts are section 6 of `docs/registry-sync.md` in molpha-verifier. This file is the
// same in molpha/evm-verifier and molpha/starknet-verifier: change both.
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const NODE_SLOTS = 64;
/** The most accounts one `getMultipleAccounts` returns. */
const MAX_ACCOUNTS = 100;

function base58Decode(text) {
  let n = 0n;
  for (const c of text) {
    const digit = ALPHABET.indexOf(c);
    if (digit < 0) throw new Error(`not base58: ${text}`);
    n = n * 58n + BigInt(digit);
  }
  const bytes = Buffer.from(n.toString(16).padStart(64, "0"), "hex");
  if (bytes.length !== 32 || base58Encode(bytes) !== text) throw new Error(`not a 32-byte address: ${text}`);
  return bytes;
}

function base58Encode(bytes) {
  let n = BigInt("0x" + bytes.toString("hex"));
  let text = "";
  for (; n > 0n; n /= 58n) text = ALPHABET[Number(n % 58n)] + text;
  for (const b of bytes) {
    if (b !== 0) break;
    text = "1" + text;
  }
  return text;
}

const P = 2n ** 255n - 19n;
const mod = (a) => ((a % P) + P) % P;
function pow(base, exponent) {
  let result = 1n;
  for (let b = mod(base), e = exponent; e > 0n; e >>= 1n, b = mod(b * b)) if (e & 1n) result = mod(result * b);
  return result;
}
const D = mod(-121665n * pow(121666n, P - 2n));

/** Whether 32 bytes are a point of ed25519. A program address must not be one. */
function isOnCurve(bytes) {
  const le = Buffer.from(bytes).reverse();
  le[0] &= 0x7f;
  const y = BigInt("0x" + le.toString("hex"));
  if (y >= P) return false;
  // x^2 = (y^2 - 1) / (d y^2 + 1) must be a square.
  const y2 = mod(y * y);
  const x2 = mod((y2 - 1n) * pow(D * y2 + 1n, P - 2n));
  if (x2 === 0n) return bytes[31] >> 7 === 0;
  return pow(x2, (P - 1n) / 2n) === 1n;
}

function programAddress(seeds, program) {
  for (let bump = 255; bump >= 0; bump--) {
    const hash = createHash("sha256");
    for (const seed of [...seeds, Buffer.from([bump]), program, Buffer.from("ProgramDerivedAddress")]) hash.update(seed);
    const address = hash.digest();
    if (!isOnCurve(address)) return base58Encode(address);
  }
  throw new Error("no program address");
}

const u32le = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
const hex = (b) => "0x" + b.toString("hex");

/** Reads accounts at one slot, checked to belong to the program. A missing account is null. */
async function getAccounts(url, addresses, owner) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "getMultipleAccounts",
      params: [addresses, { encoding: "base64", commitment: "finalized" }],
    }),
  }).catch(() => {
    throw new Error("the Solana RPC did not answer"); // the cause can hold the URL, and that a key
  });
  if (!response.ok) throw new Error(`the Solana RPC answered HTTP ${response.status}`);
  const { result, error } = await response.json();
  if (error) throw new Error(`Solana RPC error ${error.code}`);
  const accounts = result.value.map((account, i) => {
    if (account === null) return null;
    if (account.owner !== owner) throw new Error(`${addresses[i]} belongs to ${account.owner}, not the program`);
    return Buffer.from(account.data[0], "base64");
  });
  return { slot: result.context.slot, accounts };
}

const present = (account, name) => {
  if (!account) throw new Error(`${name} does not exist on this cluster`);
  return account;
};

/** The node table, 64 bytes per slot up to the last one, from a `Registry` account. */
function nodeTable(registry) {
  const slots = registry[28];
  if (slots > NODE_SLOTS || registry.length < 64 + slots * 68) throw new Error("unexpected Registry layout");
  return Buffer.concat(Array.from({ length: slots }, (_, i) => registry.subarray(64 + i * 68 + 4, 64 + (i + 1) * 68)));
}

/** The provider log, rebuilt from the key accounts: each says which entries added and revoked it. */
function providerLog(keys) {
  const log = [];
  const put = (sequence, entry) => {
    if (sequence === 0 || log[sequence - 1]) throw new Error(`provider log entry ${sequence} is not unique`);
    log[sequence - 1] = hex(entry);
  };
  keys.forEach((key, i) => {
    const id = Buffer.alloc(4);
    id.writeUInt32BE(i + 1);
    if (key.readUInt32LE(8) !== i + 1) throw new Error(`unexpected ProviderKey layout for key ${i + 1}`);
    const time = (offset) => Buffer.from(key.subarray(offset, offset + 8)).reverse();
    const member = Buffer.from(key.subarray(12, 16)).reverse();
    put(key.readUInt32LE(96), Buffer.concat([Buffer.from([1]), id, time(80), member, key.subarray(16, 80)]));
    if (key.readUInt32LE(100) !== 0) put(key.readUInt32LE(100), Buffer.concat([Buffer.from([2]), id, time(88)]));
  });
  if (log.length !== Object.keys(log).length) throw new Error("the provider log has a gap");
  return log;
}

async function main() {
  const { values: args } = parseArgs({
    options: {
      program: { type: "string" },
      "registry-source": { type: "string" },
      "provider-log-source": { type: "string" },
      "max-age": { type: "string" },
      out: { type: "string", default: "mirror-state.json" },
    },
  });
  const url = process.env.SOLANA_RPC_URL;
  if (!url) throw new Error("SOLANA_RPC_URL is not set");
  if (!args.program) throw new Error("--program is required");
  const program = base58Decode(args.program);
  const [registrySourceId, providerLogSourceId] = ["registry-source", "provider-log-source"].map((name) => {
    if (!/^0x[0-9a-fA-F]{64}$/.test(args[name] ?? "")) throw new Error(`--${name} must be 0x and 64 hex digits`);
    return args[name].toLowerCase();
  });
  const maxAge = Number(args["max-age"]);
  if (!Number.isSafeInteger(maxAge) || maxAge <= 0) throw new Error("--max-age must be a number of seconds above 0");

  const SEED = Buffer.from("molpha_registry");
  const stateAddress = programAddress([SEED], program);
  const registryAddress = (version) => programAddress([SEED, u32le(version)], program);
  const keyAddress = (id) => programAddress([Buffer.from("molpha_provider_key"), u32le(id)], program);

  // The version is needed to know which accounts to read, and then everything is read at one slot.
  // Should the registry move in between, start again.
  let version = present((await getAccounts(url, [stateAddress], args.program)).accounts[0], "RegistryState").readUInt32LE(8);
  for (let attempt = 0; attempt < 5; attempt++) {
    const versions = version === 0 ? [0] : [version, version - 1];
    const keyCount = MAX_ACCOUNTS - 1 - versions.length;
    const { slot, accounts } = await getAccounts(
      url,
      [stateAddress, ...versions.map(registryAddress), ...Array.from({ length: keyCount }, (_, i) => keyAddress(i + 1))],
      args.program,
    );
    const state = present(accounts[0], "RegistryState");
    if (state.readUInt32LE(8) !== version) {
      version = state.readUInt32LE(8);
      continue;
    }
    const registry = present(accounts[1], `Registry ${version}`);
    const previous = version === 0 ? null : present(accounts[2], `Registry ${version - 1}`);
    const root = state.subarray(12, 44);
    if (registry.readUInt32LE(24) !== version || !registry.subarray(32, 64).equals(root)) {
      throw new Error("the Registry account does not match RegistryState");
    }
    if (root.every((b) => b === 0)) throw new Error("the registry has no node yet, so there is nothing to mirror");
    const keys = accounts.slice(1 + versions.length);
    const count = keys.findIndex((k) => k === null);
    if (count < 0) throw new Error(`more than ${keyCount - 1} provider keys: read them in pages`);
    const log = providerLog(keys.slice(0, count));

    const out = {
      config: { programId: hex(program), registrySourceId, providerLogSourceId, maxAge },
      registry: {
        version,
        // Zero when this is the first version with a node: the mirror then uses the anchor value.
        previousRoot: hex(previous ? previous.subarray(32, 64) : Buffer.alloc(32)),
        publishedAt: Number(registry.readBigInt64LE(16)),
        minSignatures: registry[31],
        nodeKeys: hex(nodeTable(registry)),
      },
      providerLog: log,
      solana: { program: args.program, slot, root: hex(root), providerLogRoot: hex(state.subarray(44, 76)) },
    };
    writeFileSync(args.out, JSON.stringify(out, null, 2) + "\n");
    console.log(`${args.out}: registry version ${version}, ${registry[28]} node slots, ${log.length} provider log entries`);
    return;
  }
  throw new Error("the registry kept changing");
}

main().catch((error) => {
  console.error(`error: ${error.message}`);
  process.exit(1);
});

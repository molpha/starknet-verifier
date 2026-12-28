// Cairo's `Serde` form: what `sncast --constructor-calldata` takes and the test vectors are stored in.
// Every function returns a list of felts as hex strings.
export const felt = (v) => ["0x" + BigInt(v).toString(16)];

export const u256 = (v) => [...felt(BigInt(v) & ((1n << 128n) - 1n)), ...felt(BigInt(v) >> 128n)];

export const list = (items, one) => [...felt(items.length), ...items.flatMap(one)];

/** A `ByteArray`: whole 31-byte words, then the rest and its length. */
export const bytes = (hex) => {
  const b = Buffer.from(hex.slice(2), "hex");
  if (b.length !== (hex.length - 2) / 2) throw new Error("not hex bytes");
  const word = (from, to) => ["0x" + (b.subarray(from, to).toString("hex") || "0")];
  const full = Math.floor(b.length / 31);
  const words = Array.from({ length: full }, (_, i) => word(i * 31, i * 31 + 31)).flat();
  return [...felt(full), ...words, ...word(full * 31), ...felt(b.length % 31)];
};

/** A node table, up to its last live slot. */
export const nodeTable = (hex) => {
  if (!/^0x([0-9a-f]{128})*$/i.test(hex)) throw new Error("a node table is 64 bytes per slot");
  const keys = (hex.slice(2).match(/.{128}/g) ?? []).map((k) => ["0x" + k.slice(0, 64), "0x" + k.slice(64)]);
  while (keys.length && keys.at(-1).every((c) => BigInt(c) === 0n)) keys.pop();
  return list(keys, ([x, y]) => [...u256(x), ...u256(y)]);
};

/** The constructor arguments of `Verifier` for a file written by `mirror-state.mjs`. */
export const constructorCalldata = ({ config, registry, providerLog }) => [
  ...u256(config.programId), ...u256(config.registrySourceId), ...u256(config.providerLogSourceId), ...felt(config.maxAge),
  ...felt(registry.version), ...u256(registry.previousRoot), ...felt(registry.publishedAt), ...felt(registry.minSignatures),
  ...nodeTable(registry.nodeKeys),
  ...list(providerLog, bytes),
];

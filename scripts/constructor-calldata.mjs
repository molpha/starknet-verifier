#!/usr/bin/env node
// What `deploy_testnet.sh` needs from a mirror state file. One value per line.
//
//   node scripts/constructor-calldata.mjs <mirror-state.json>           the constructor calldata
//   node scripts/constructor-calldata.mjs <mirror-state.json> --expect  what the deployed contract must
//       answer: the calldata of `get_registry_root`, its result, and the result of `get_provider_log`
import { readFileSync } from "node:fs";
import { constructorCalldata, felt, u256 } from "./serde.mjs";

const [file, mode] = process.argv.slice(2);
if (!file) throw new Error("usage: constructor-calldata.mjs <mirror-state.json> [--expect]");
const state = JSON.parse(readFileSync(file, "utf8"));
const lines = mode === "--expect"
  ? [
      felt(state.registry.version), u256(state.solana.root),
      [...felt(state.providerLog.length), ...u256(state.solana.providerLogRoot)],
    ].map((felts) => felts.join(" "))
  : constructorCalldata(state);
console.log(lines.join("\n"));

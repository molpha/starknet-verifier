#!/usr/bin/env bash
# Deploy the Molpha Verifier contract to Starknet Sepolia testnet.
#
# The verifier starts as a copy of the registry on Solana. Write that copy first:
#
#   SOLANA_RPC_URL=<rpc> node scripts/mirror-state.mjs --program <program id> \
#     --registry-source <0x..> --provider-log-source <0x..> --max-age <seconds> \
#     --out mirror-state.json
#
# After the deploy the script compares both of the contract's roots with Solana's and fails if they
# differ. Nothing else can be set later: the contract has no owner.
#
# Prerequisites:
#   - scarb 2.22 (Sierra 1.10; the network refuses any other version)
#   - starknet-foundry 0.64+ (sncast); tested with 0.65
#   - node 18+
#   - A funded Sepolia account imported into sncast
#
# Setup (once):
#   sncast account import \
#     --network sepolia \
#     --name deployer \
#     --address 0xYOUR_ADDRESS \
#     --type oz
#   # Then uncomment `account` / `keystore` in snfoundry.toml, or export SNCAST_ACCOUNT.
#
# Usage:
#   cp .env.example .env   # set STARKNET_RPC_URL
#   ./scripts/deploy_testnet.sh
#
# Environment:
#   MIRROR_STATE      (optional) file written by mirror-state.mjs, default mirror-state.json
#   STARKNET_RPC_URL  (required) Starknet RPC endpoint (never commit API keys)
#   SNCAST_PROFILE    (optional) snfoundry profile, default testnet
#   SNCAST_ACCOUNT    (optional) account name, overrides snfoundry.toml
#   DRY_RUN           (optional) set to 1 to estimate fees without sending txs: the
#                     declare fee if the class is new, else the deploy fee
#   DEPLOY_SALT       (optional) felt salt for deterministic address (uses --unique if unset)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -f "$ROOT_DIR/.env" ]]; then
  # shellcheck disable=SC1091
  set -a
  source "$ROOT_DIR/.env"
  set +a
fi

SNCAST_PROFILE="${SNCAST_PROFILE:-testnet}"
DRY_RUN="${DRY_RUN:-0}"

if ! command -v sncast >/dev/null 2>&1; then
  echo "error: sncast not found. Install starknet-foundry 0.64+:" >&2
  echo "  curl -L https://raw.githubusercontent.com/foundry-rs/starknet-foundry/master/scripts/install.sh | sh" >&2
  exit 1
fi

if ! command -v scarb >/dev/null 2>&1; then
  echo "error: scarb not found." >&2
  exit 1
fi

# Starknet's sequencer takes one Sierra version, 1.10 (Scarb 2.22). It refuses a
# declare with an older one as "Invalid contract class" (code 50), although the
# fee estimate before it still succeeds. sncast builds with whichever scarb is first on PATH, so check
# the Sierra version of that binary (an old ~/.local/bin install often wins).
SCARB_VERSION_LINE="$(scarb --version | head -n1)"
SIERRA_VERSION_LINE="$(scarb --version | grep -E '^sierra:' || true)"
if [[ "$SIERRA_VERSION_LINE" != *"sierra: 1.10."* ]]; then
  echo "error: deploy needs Sierra 1.10 (Scarb 2.22); the network refuses other versions." >&2
  echo "  found: $SCARB_VERSION_LINE" >&2
  echo "  $SIERRA_VERSION_LINE" >&2
  echo "  which scarb: $(command -v scarb)" >&2
  echo "  Fix: asdf install scarb 2.22.0, then put it first on PATH, e.g." >&2
  echo "    export PATH=\"\$HOME/.asdf/installs/scarb/2.22.0/bin:\$PATH\"" >&2
  exit 1
fi

MIRROR_STATE="${MIRROR_STATE:-$ROOT_DIR/mirror-state.json}"
if [[ ! -f "$MIRROR_STATE" ]]; then
  echo "error: no mirror state at $MIRROR_STATE. Write it with scripts/mirror-state.mjs." >&2
  exit 1
fi
# The build below changes directory.
MIRROR_STATE="$(cd "$(dirname "$MIRROR_STATE")" && pwd)/$(basename "$MIRROR_STATE")"

if [[ -z "${STARKNET_RPC_URL:-}" ]]; then
  echo "error: STARKNET_RPC_URL is required (Starknet RPC endpoint)." >&2
  echo "  export STARKNET_RPC_URL=https://...  or set it in .env" >&2
  exit 1
fi

CALLDATA_TEXT="$(node "$SCRIPT_DIR/constructor-calldata.mjs" "$MIRROR_STATE")"
CALLDATA=()
while IFS= read -r felt; do CALLDATA+=("$felt"); done <<<"$CALLDATA_TEXT"
{
  read -r VERSION_CALLDATA
  read -r EXPECTED_ROOT
  read -r EXPECTED_LOG
} <<<"$(node "$SCRIPT_DIR/constructor-calldata.mjs" "$MIRROR_STATE" --expect)"

SNCAST_ARGS=(--profile "$SNCAST_PROFILE")
if [[ -n "${SNCAST_ACCOUNT:-}" ]]; then
  SNCAST_ARGS+=(--account "$SNCAST_ACCOUNT")
fi


echo "==> Building Verifier (release)..."
cd "$ROOT_DIR"
scarb --profile release build --package verifier

if [[ -n "${DEPLOY_SALT:-}" ]]; then
  SALT_ARGS=(--salt "$DEPLOY_SALT")
else
  SALT_ARGS=(--unique)
fi

DEPLOY_ARGS=(
  deploy
  --url "$STARKNET_RPC_URL"
  --package verifier
  --contract-name Verifier
  --constructor-calldata "${CALLDATA[@]}"
  "${SALT_ARGS[@]}"
)

if [[ "$DRY_RUN" == "1" ]]; then
  # `sncast deploy --dry-run` panics in sncast 0.65 when it has to declare the
  # class first, and the deploy cannot be estimated before the class exists.
  # So: if the class is not on Sepolia yet, estimate the declare only; if it is
  # (a declare estimate would be rejected), estimate the deploy by class hash.
  CLASS_HASH="$(sncast utils class-hash --package verifier --contract-name Verifier \
    | sed -nE 's/^Class Hash: *(0x[0-9a-fA-F]+).*/\1/p')"
  if [[ -z "$CLASS_HASH" ]]; then
    echo "error: could not compute the Verifier class hash." >&2
    exit 1
  fi
  GET_CLASS_RESPONSE="$(curl -sS -X POST "$STARKNET_RPC_URL" \
    -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"starknet_getClass\",\"params\":[\"latest\",\"$CLASS_HASH\"]}")"
  if [[ "$GET_CLASS_RESPONSE" == *'"result"'* ]]; then
    DEPLOY_ARGS=(
      deploy
      --url "$STARKNET_RPC_URL"
      --class-hash "$CLASS_HASH"
      --constructor-calldata "${CALLDATA[@]}"
      "${SALT_ARGS[@]}"
      --dry-run
    )
    echo "==> Dry run: class $CLASS_HASH is already declared; estimating the deploy fee on Sepolia..."
  elif [[ "$GET_CLASS_RESPONSE" == *'"code":28'* ]]; then
    DEPLOY_ARGS=(
      declare
      --url "$STARKNET_RPC_URL"
      --package verifier
      --contract-name Verifier
      --dry-run
    )
    echo "==> Dry run: class $CLASS_HASH is not declared; estimating the declare fee on Sepolia (deploy fee not included)..."
  else
    echo "error: could not check whether class $CLASS_HASH is declared (unexpected RPC response)." >&2
    exit 1
  fi
else
  echo "==> Declaring and deploying Verifier to Sepolia..."
  echo "    mirror state:      $MIRROR_STATE"
fi

if [[ "$DRY_RUN" != "1" ]]; then
  # The roots are read back below, so the deploy has to be on chain first.
  SNCAST_ARGS+=(--json --wait)
fi
OUTPUT="$(sncast "${SNCAST_ARGS[@]}" "${DEPLOY_ARGS[@]}")"
echo "$OUTPUT"

if [[ "$DRY_RUN" != "1" ]]; then
  DEPLOYMENTS_DIR="$ROOT_DIR/deployments"
  mkdir -p "$DEPLOYMENTS_DIR"
  STAMP="$(date -u +"%Y%m%dT%H%M%SZ")"
  OUT_FILE="$DEPLOYMENTS_DIR/sepolia-${STAMP}.txt"
  {
    echo "network=sepolia"
    echo "profile=$SNCAST_PROFILE"
    echo "mirror_state=$MIRROR_STATE"
    echo ""
    echo "$OUTPUT"
  } >"$OUT_FILE"
  echo ""
  echo "==> Deployment record saved to $OUT_FILE"

  # Felts compare as numbers: the node drops leading zeros, and so may the file.
  FIELD='
    const [field, ...expected] = process.argv.slice(1);
    const found = require("fs").readFileSync(0, "utf8").split("\n").filter((l) => l.startsWith("{"))
      .map((l) => JSON.parse(l)[field]).filter((v) => v !== undefined).at(-1);
    if (found === undefined) { console.error("error: no " + field + " in the sncast output."); process.exit(1); }
    if (!expected.length) { console.log(found); process.exit(0); }
    const numbers = (felts) => felts.map((f) => BigInt(f)).join(" ");
    if (numbers(found) !== numbers(expected)) { console.error("  found:    " + found + "\n  expected: " + expected); process.exit(1); }
  '
  ADDRESS="$(node -e "$FIELD" contract_address <<<"$OUTPUT")"
  # Usage: check_view <function> <expected felts> [calldata]
  check_view() {
    local args=(call --url "$STARKNET_RPC_URL" --contract-address "$ADDRESS" --function "$1")
    if [[ -n "${3:-}" ]]; then args+=(--calldata "$3"); fi
    # shellcheck disable=SC2086  # the expected felts are separate arguments
    if ! sncast --profile "$SNCAST_PROFILE" --json "${args[@]}" | node -e "$FIELD" response_raw $2; then
      echo "error: $1 of $ADDRESS is not what Solana holds. Do not use this contract." >&2
      exit 1
    fi
  }
  check_view get_registry_root "$EXPECTED_ROOT" "$VERSION_CALLDATA"
  check_view get_provider_log "$EXPECTED_LOG"
  echo "==> $ADDRESS holds the registry and the provider log of Solana."
fi

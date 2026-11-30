#!/usr/bin/env bash
# Deploy the Molpha Verifier contract to Starknet Sepolia testnet.
#
# Prerequisites:
#   - scarb 2.22+ (Sierra 1.10.0 required by Sepolia)
#   - starknet-foundry 0.64+ (sncast)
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
#   cp .env.example .env   # set PROTOCOL_ADMIN and STARKNET_RPC_URL
#   ./scripts/deploy_testnet.sh
#
# Environment:
#   PROTOCOL_ADMIN    (required) ContractAddress for protocol_admin constructor arg
#   STARKNET_RPC_URL  (required) Starknet RPC endpoint (never commit API keys)
#   SNCAST_PROFILE    (optional) snfoundry profile, default testnet
#   SNCAST_ACCOUNT    (optional) account name, overrides snfoundry.toml
#   DRY_RUN           (optional) set to 1 to estimate fees without sending txs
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

# Sepolia accepts only Sierra 1.10.0 (Cairo/Scarb 2.22). A stale scarb on
# PATH (e.g. ~/.local/bin from an older install.sh) produces Sierra 1.8.0 and
# the RPC rejects the declare.
SCARB_VERSION_LINE="$(scarb --version | head -n1)"
SIERRA_VERSION_LINE="$(scarb --version | grep -E '^sierra:' || true)"
if [[ "$SIERRA_VERSION_LINE" != *"1.10.0"* ]]; then
  echo "error: Sepolia requires Sierra 1.10.0 (Scarb 2.22+)." >&2
  echo "  found: $SCARB_VERSION_LINE" >&2
  echo "  $SIERRA_VERSION_LINE" >&2
  echo "  which scarb: $(command -v scarb)" >&2
  echo "  Fix: asdf install scarb 2.22.0 && ensure asdf shims precede ~/.local/bin," >&2
  echo "  or reinstall: curl -LsSf https://docs.swmansion.com/scarb/install.sh | sh -s -- -v 2.22.0" >&2
  exit 1
fi

if [[ -z "${PROTOCOL_ADMIN:-}" ]]; then
  echo "error: PROTOCOL_ADMIN is required (Starknet address for protocol_admin)." >&2
  echo "  export PROTOCOL_ADMIN=0x...  or set it in .env" >&2
  exit 1
fi

if [[ -z "${STARKNET_RPC_URL:-}" ]]; then
  echo "error: STARKNET_RPC_URL is required (Starknet RPC endpoint)." >&2
  echo "  export STARKNET_RPC_URL=https://...  or set it in .env" >&2
  exit 1
fi

if [[ ! "$PROTOCOL_ADMIN" =~ ^0x[0-9a-fA-F]+$ ]]; then
  echo "error: PROTOCOL_ADMIN must be a hex Starknet address (0x...)." >&2
  exit 1
fi

SNCAST_ARGS=(--profile "$SNCAST_PROFILE")
if [[ -n "${SNCAST_ACCOUNT:-}" ]]; then
  SNCAST_ARGS+=(--account "$SNCAST_ACCOUNT")
fi


echo "==> Building Verifier (release)..."
cd "$ROOT_DIR"
scarb --profile release build --package verifier

DEPLOY_ARGS=(
  deploy
  --url "$STARKNET_RPC_URL"
  --package verifier
  --contract-name Verifier
  --constructor-calldata "$PROTOCOL_ADMIN"
)

if [[ -n "${DEPLOY_SALT:-}" ]]; then
  DEPLOY_ARGS+=(--salt "$DEPLOY_SALT")
else
  DEPLOY_ARGS+=(--unique)
fi

if [[ "$DRY_RUN" == "1" ]]; then
  DEPLOY_ARGS+=(--dry-run)
  echo "==> Dry run: estimating declare + deploy fees on Sepolia..."
else
  echo "==> Declaring and deploying Verifier to Sepolia..."
  echo "    protocol_admin:    $PROTOCOL_ADMIN"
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
    echo "protocol_admin=$PROTOCOL_ADMIN"
    echo ""
    echo "$OUTPUT"
  } >"$OUT_FILE"
  echo ""
  echo "==> Deployment record saved to $OUT_FILE"
fi

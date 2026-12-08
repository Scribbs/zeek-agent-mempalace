#!/usr/bin/env bash
# deploy-single.sh — Bring up single-node vLLM + analysis stack
#
# Use when only one GB10 is available (e.g. head node down).
#
# Usage:
#   ./deploy-single.sh
#   ./deploy-single.sh --skip-onboard

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

VLLM_PORT="${VLLM_PORT:-8000}"
VLLM_MODEL="${VLLM_MODEL:-nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4}"
SANDBOX_NAME="${SANDBOX_NAME:-OpenClaw}"
GATEWAY_PORT="${NEMOCLAW_GATEWAY_PORT:-9090}"

SKIP_ONBOARD=false
for arg in "$@"; do
  case "$arg" in
    --skip-onboard) SKIP_ONBOARD=true ;;
  esac
done

echo "=== Zeek-Agent Single-Node Deploy ==="
echo "VLLM_PORT=$VLLM_PORT  MODEL=$VLLM_MODEL"

# Stop any leftover cluster containers that might conflict
docker stop ray-head ray-worker vllm-single 2>/dev/null || true
docker rm ray-head ray-worker vllm-single 2>/dev/null || true

echo "[1/4] Starting single-node vLLM..."
docker compose -f docker-compose.vllm-single.yml up -d

echo "Waiting for vLLM at http://localhost:${VLLM_PORT}/v1/models ..."
for i in $(seq 1 120); do
  if curl -sf "http://localhost:${VLLM_PORT}/v1/models" >/dev/null 2>&1; then
    echo "vLLM is ready."
    break
  fi
  if [[ $i -eq 120 ]]; then
    echo "ERROR: vLLM did not become ready within 10 minutes."
    docker logs vllm-single --tail 50 || true
    exit 1
  fi
  sleep 5
done

MODEL_ID=$(curl -sf "http://localhost:${VLLM_PORT}/v1/models" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['data'][0]['id'] if d.get('data') else '')" 2>/dev/null || echo "$VLLM_MODEL")
echo "Detected model: $MODEL_ID"

if [[ "$SKIP_ONBOARD" == false ]]; then
  echo "[2/4] Onboarding NemoClaw/OpenShell to vLLM..."
  export NEMOCLAW_GATEWAY_PORT="$GATEWAY_PORT"
  export NEMOCLAW_VLLM_PORT="$VLLM_PORT"
  export NEMOCLAW_PROVIDER=custom
  export NEMOCLAW_ENDPOINT_URL="http://localhost:${VLLM_PORT}/v1"
  export NEMOCLAW_MODEL="$MODEL_ID"
  export NEMOCLAW_COMPATIBLE_AUTH_MODE=none
  export COMPATIBLE_API_KEY=dummy
  export NEMOCLAW_NON_INTERACTIVE=1
  export NEMOCLAW_YES=1
  export NEMOCLAW_SANDBOX_NAME="$SANDBOX_NAME"
  export PATH="$HOME/.local/bin:$PATH"

  if ! command -v nemoclaw >/dev/null 2>&1; then
    echo "nemoclaw not found. Installing..."
    curl -fsSL https://www.nvidia.com/nemoclaw.sh | bash || true
    export PATH="$HOME/.local/bin:$PATH"
  fi

  if command -v nemoclaw >/dev/null 2>&1; then
    nemoclaw onboard --name "$SANDBOX_NAME" --non-interactive || \
      nemoclaw onboard --name "$SANDBOX_NAME" --resume || \
      echo "WARNING: onboard returned non-zero (may already be onboarded). Continuing."
  else
    echo "WARNING: nemoclaw CLI still not available. Skip onboard and continue."
  fi
else
  echo "[2/4] Skipping NemoClaw onboard (--skip-onboard)."
fi

echo "[3/4] Starting Zeek analysis stack..."
export VLLM_BASE_URL="http://host.docker.internal:${VLLM_PORT}/v1"
export MODEL="$MODEL_ID"
docker compose -f docker-compose.analysis.yml up -d --build

echo ""
echo "=== Single-node deploy complete ==="
echo "vLLM:        http://localhost:${VLLM_PORT}/v1"
echo "Summarizer:  http://localhost:8501"
echo "NemoClaw:    nemoclaw list  /  openshell status"
echo ""
echo "Note: 120B model may be memory-constrained on one GB10."
echo "If it OOMs, lower max-model-len in docker-compose.vllm-single.yml."

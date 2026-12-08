#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:/usr/local/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOCK_PATH="${SENTINEL_SOCK:-/tmp/sentinel.sock}"
OLLAMA_URL="${OLLAMA_URL:-http://localhost:11434}"
MODEL="${SENTINEL_MODEL:-qwen2.5-coder:7b}"
MOCK_FLAG=""

if [[ "${1:-}" == "--mock-llm" ]]; then
  MOCK_FLAG="--mock-llm"
fi

if ! command -v go >/dev/null 2>&1; then
  echo "[ERROR] 'go' is not installed or not on PATH." >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "[ERROR] 'cargo' (Rust toolchain) is not installed. Install via: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
  exit 1
fi

if [[ -z "$MOCK_FLAG" ]]; then
  if ! curl -sf "${OLLAMA_URL}/api/tags" | grep -q "${MODEL}"; then
    echo "[ERROR] Ollama or model '${MODEL}' not reachable at ${OLLAMA_URL}." >&2
    echo "        Start Ollama and run: ollama pull ${MODEL}" >&2
    echo "        Or run with --mock-llm to test the UDS pipeline offline." >&2
    exit 1
  fi
fi

ORCH_PID=""
cleanup() {
  if [[ -n "$ORCH_PID" ]] && kill -0 "$ORCH_PID" >/dev/null 2>&1; then
    kill "$ORCH_PID" >/dev/null 2>&1 || true
    wait "$ORCH_PID" >/dev/null 2>&1 || true
  fi
  rm -f "$SOCK_PATH"
}
trap cleanup EXIT INT TERM

echo "[1/4] Building go-orchestrator..."
(cd "${ROOT_DIR}/go-orchestrator" && go build -o bin/sentinel-agent ./cmd/agent)

echo "[2/4] Building rust-sensor..."
(cd "${ROOT_DIR}/rust-sensor" && cargo build --release)

echo "[3/4] Starting go-orchestrator on ${SOCK_PATH}..."
"${ROOT_DIR}/go-orchestrator/bin/sentinel-agent" \
  --socket "$SOCK_PATH" \
  --ollama-url "$OLLAMA_URL" \
  --model "$MODEL" \
  --db "${SENTINEL_DB:-${ROOT_DIR}/data/sentinel_audit.db}" \
  --dry-run=true \
  ${MOCK_FLAG} &
ORCH_PID=$!

for _ in $(seq 1 50); do
  if [[ -S "$SOCK_PATH" ]]; then
    break
  fi
  sleep 0.1
done

if [[ ! -S "$SOCK_PATH" ]]; then
  echo "[ERROR] Timed out waiting for ${SOCK_PATH}" >&2
  exit 1
fi

echo "[4/4] Running rust-sensor against 4 scenarios..."
"${ROOT_DIR}/rust-sensor/target/release/sentinel-sensor" \
  --socket "$SOCK_PATH" \
  --testdata "${ROOT_DIR}/testdata"

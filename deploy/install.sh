#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/local/go/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="/usr/local/bin"
DRY_RUN=false

if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=true
fi

run_cmd() {
  if $DRY_RUN; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

OS="$(uname -s)"
echo "[1/4] Detected OS: ${OS}"

if ! command -v go >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
  echo "[ERROR] Both 'go' and 'cargo' must be installed on PATH." >&2
  exit 1
fi

echo "[2/4] Building release binaries..."
(cd "${ROOT_DIR}/go-orchestrator" && go build -o bin/sentinel-agent ./cmd/agent)
(cd "${ROOT_DIR}/rust-sensor" && cargo build --release)

echo "[3/4] Installing binaries to ${BIN_DIR}..."
run_cmd install -d "${BIN_DIR}"
run_cmd install -m 0755 "${ROOT_DIR}/go-orchestrator/bin/sentinel-agent" "${BIN_DIR}/sentinel-agent"
run_cmd install -m 0755 "${ROOT_DIR}/rust-sensor/target/release/sentinel-sensor" "${BIN_DIR}/sentinel-sensor"

echo "[4/4] Installing service definitions..."
case "${OS}" in
  Linux)
    SYSTEMD_DIR="/etc/systemd/system"
    run_cmd install -d "${SYSTEMD_DIR}" /var/lib/sentinel-agent
    run_cmd install -m 0644 "${ROOT_DIR}/deploy/systemd/sentinel-agent.service" "${SYSTEMD_DIR}/sentinel-agent.service"
    run_cmd install -m 0644 "${ROOT_DIR}/deploy/systemd/sentinel-sensor.service" "${SYSTEMD_DIR}/sentinel-sensor.service"
    run_cmd systemctl daemon-reload
    run_cmd systemctl enable --now sentinel-agent.service sentinel-sensor.service
    ;;
  Darwin)
    LAUNCHD_DIR="${HOME}/Library/LaunchAgents"
    run_cmd mkdir -p "${LAUNCHD_DIR}"
    run_cmd install -m 0644 "${ROOT_DIR}/deploy/launchd/com.sentinel.agent.plist" "${LAUNCHD_DIR}/com.sentinel.agent.plist"
    run_cmd install -m 0644 "${ROOT_DIR}/deploy/launchd/com.sentinel.sensor.plist" "${LAUNCHD_DIR}/com.sentinel.sensor.plist"
    run_cmd launchctl unload "${LAUNCHD_DIR}/com.sentinel.sensor.plist" 2>/dev/null || true
    run_cmd launchctl unload "${LAUNCHD_DIR}/com.sentinel.agent.plist" 2>/dev/null || true
    run_cmd launchctl load -w "${LAUNCHD_DIR}/com.sentinel.agent.plist"
    run_cmd launchctl load -w "${LAUNCHD_DIR}/com.sentinel.sensor.plist"
    ;;
  *)
    echo "[ERROR] Unsupported OS: ${OS}" >&2
    exit 1
    ;;
esac

echo "[DONE] sentinel-agent and sentinel-sensor installed."

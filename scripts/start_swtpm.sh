#!/usr/bin/env bash
# Start a local TPM 2.0 simulator and export TPM2TOOLS_TCTI.
# Source it, do not execute it:  source scripts/start_swtpm.sh
_PORT="${SILICONSIG_SWTPM_PORT:-2321}"
_CTRL_PORT=$((_PORT + 1))
_STATE_DIR="${SILICONSIG_SWTPM_STATE:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.swtpm}"
_PID_FILE="$_STATE_DIR/swtpm.pid"

mkdir -p "$_STATE_DIR"

if [[ -f "$_PID_FILE" ]] && kill -0 "$(cat "$_PID_FILE")" 2>/dev/null; then
  :  # already running
else
  nohup swtpm socket \
    --tpmstate "dir=$_STATE_DIR" \
    --ctrl "type=tcp,port=$_CTRL_PORT" \
    --server "type=tcp,port=$_PORT" \
    --flags not-need-init --tpm2 \
    > "$_STATE_DIR/swtpm.log" 2>&1 &
  echo $! > "$_PID_FILE"
  sleep 1
fi

export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$_PORT"
# A fresh simulator needs a startup; an already started one rejects it.
tpm2_startup -c > /dev/null 2>&1 || true
echo "swtpm ready (TPM2TOOLS_TCTI=$TPM2TOOLS_TCTI)"

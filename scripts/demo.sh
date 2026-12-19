#!/usr/bin/env bash
# End-to-end demo against the hardware TPM at /dev/tpmrm0.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -z "${TPM2TOOLS_TCTI:-}" ]]; then
  # shellcheck source=start_swtpm.sh
  source "$ROOT/scripts/start_swtpm.sh"
else
  echo "Using existing TCTI: $TPM2TOOLS_TCTI"
fi

export SILICONSIG_STATE="$ROOT/.siliconsig-demo"
CLI=(python3 -m siliconsig.cli)

rm -rf "$SILICONSIG_STATE"
rm -f demo/sample.txt.sig demo/sample.tampered.txt

echo "=== 1. init: create the key inside the TPM ==="
"${CLI[@]}" init

echo
echo "=== 2. sign: hash the file, sign the digest inside the TPM ==="
"${CLI[@]}" sign demo/sample.txt

echo
echo "=== 3. verify: public key only, no TPM needed ==="
"${CLI[@]}" verify demo/sample.txt demo/sample.txt.sig "$SILICONSIG_STATE/public.pem"

echo
echo "=== 4. tamper-demo: one byte changes, verification fails ==="
"${CLI[@]}" tamper-demo demo/sample.txt

echo
echo "Demo complete."

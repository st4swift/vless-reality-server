#!/usr/bin/env bash
set -euo pipefail

# Optional: pass OrbStack machine name as $1 (e.g. ./run-orbstack.sh debian)
# Leave empty to use the default OrbStack Linux machine.
MACHINE="${1:-}"
MAC_PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
VM_PROJECT_DIR="/mnt/mac${MAC_PROJECT_DIR}"

ORB_CMD=(orb)
if [[ -n "$MACHINE" ]]; then
  ORB_CMD+=(-m "$MACHINE")
fi

echo "==> Running in OrbStack (${MACHINE:-default machine}): ${VM_PROJECT_DIR}"

"${ORB_CMD[@]}" bash -lc "
set -euo pipefail
cd '${VM_PROJECT_DIR}'

if ! command -v go >/dev/null 2>&1; then
  echo 'ERROR: Go is not installed in this OrbStack VM.'
  echo '  Debian/Ubuntu: sudo apt update && sudo apt install -y golang-go make'
  echo '  Fedora:        sudo dnf install -y golang make'
  exit 1
fi

echo '==> Go version:' \$(go version)
echo '==> 1. Resolving dependencies & building local OrbStack binary...'
make build-local

echo '==> 2. Cross-compiling static Debian 13 x86_64 binary...'
make build-linux-amd64

ls -lh dist/

if [[ ! -f config.test.json ]]; then
  echo '==> 3. Generating test keys & config.test.json (listening on :8443)...'
  KEY_OUT=\$(./dist/vless-server keygen)
  echo \"\$KEY_OUT\"
  UUID=\$(echo \"\$KEY_OUT\" | awk '/^UUID/ {print \$3}')
  PRIV=\$(echo \"\$KEY_OUT\" | awk '/^PrivateKey/ {print \$3}')
  SID=\$(echo \"\$KEY_OUT\" | awk '/^ShortID/ {print \$3}')

  cat > config.test.json <<EOF
{
  \"listen\": \":8443\",
  \"uuids\": [\"\${UUID}\"],
  \"private_key\": \"\${PRIV}\",
  \"dest\": \"www.microsoft.com:443\",
  \"server_names\": [\"www.microsoft.com\"],
  \"short_ids\": [\"\${SID}\"],
  \"max_time_diff_ms\": 60000,
  \"block_private_ip\": true,
  \"debug\": true
}
EOF
  echo '==> Saved test config to config.test.json (change port to 8443 in client URI for local testing)'
fi

echo '==> 4. Starting vless-server on :8443 (Ctrl+C to stop)...'
exec ./dist/vless-server -c config.test.json
"

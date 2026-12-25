#!/usr/bin/env bash
set -euo pipefail

# Run this in a SECOND macOS Terminal while run-orbstack.sh is running in Terminal #1.
# Usage: ./test-orbstack.sh [orbstack_machine_name] [test_host]
MACHINE="${1:-}"
TEST_HOST="${2:-example.com}"
MAC_PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
VM_PROJECT_DIR="/mnt/mac${MAC_PROJECT_DIR}"

ORB_CMD=(orb)
if [[ -n "$MACHINE" ]]; then
  ORB_CMD+=(-m "$MACHINE")
fi

"${ORB_CMD[@]}" bash -lc "
set -euo pipefail
cd '${VM_PROJECT_DIR}'

if [[ ! -f config.test.json || ! -x ./dist/vless-server ]]; then
  echo 'ERROR: 请先在第一个终端运行 ./run-orbstack.sh 启动测试服务端'
  exit 1
fi

echo '=================================================='
echo '[测试 1/2] REALITY 主动探测无损回落测试 (不带合法凭证)'
echo '=================================================='
CERT_SUBJ=\$(echo | openssl s_client -connect 127.0.0.1:8443 -servername www.microsoft.com 2>/dev/null | openssl x509 -noout -subject -issuer 2>/dev/null || true)
if [[ -n \"\$CERT_SUBJ\" ]]; then
  echo 'PASS: 收到伪装站真实证书 ->'
  echo \"\$CERT_SUBJ\"
else
  echo 'FAIL: 未收到伪装站证书，请检查服务端是否已在 :8443 运行'
  exit 1
fi

echo
echo '=================================================='
echo '[测试 2/2] 客户端端到端 VLESS + REALITY + Vision 测试'
echo '=================================================='

if ! command -v python3 >/dev/null 2>&1; then
  echo 'ERROR: 虚拟机缺少 python3，无法解析 config.test.json'
  exit 1
fi

UUID=\$(python3 -c 'import json; c=json.load(open(\"config.test.json\")); print(c[\"uuids\"][0])')
PRIV=\$(python3 -c 'import json; c=json.load(open(\"config.test.json\")); print(c[\"private_key\"])')
SNI=\$(python3 -c 'import json; c=json.load(open(\"config.test.json\")); print(c[\"server_names\"][0])')
SID=\$(python3 -c 'import json; c=json.load(open(\"config.test.json\")); print(c[\"short_ids\"][0])')
PUB=\$(./dist/vless-server pubkey \"\$PRIV\")

echo \"UUID: \$UUID | SNI: \$SNI | ShortID: \$SID\"

XRAY_BIN=\$(command -v xray || true)
if [[ -z \"\$XRAY_BIN\" && -x /tmp/xray-test/xray ]]; then
  XRAY_BIN='/tmp/xray-test/xray'
fi

if [[ -z \"\$XRAY_BIN\" ]]; then
  echo '未检测到 xray 客户端，请先在 OrbStack 虚拟机内安装 xray（例如放入 /tmp/xray-test/xray 或系统 PATH），再重新运行本脚本完成端到端代理测试。'
  exit 0
fi

cat > /tmp/xray-client-test.json <<EOF
{
  \"log\": { \"loglevel\": \"warning\" },
  \"inbounds\": [
    {
      \"listen\": \"127.0.0.1\",
      \"port\": 10808,
      \"protocol\": \"socks\",
      \"settings\": { \"udp\": true }
    }
  ],
  \"outbounds\": [
    {
      \"protocol\": \"vless\",
      \"settings\": {
        \"vnext\": [
          {
            \"address\": \"127.0.0.1\",
            \"port\": 8443,
            \"users\": [
              {
                \"id\": \"\${UUID}\",
                \"encryption\": \"none\",
                \"flow\": \"xtls-rprx-vision\"
              }
            ]
          }
        ]
      },
      \"streamSettings\": {
        \"network\": \"tcp\",
        \"security\": \"reality\",
        \"realitySettings\": {
          \"serverName\": \"\${SNI}\",
          \"fingerprint\": \"chrome\",
          \"publicKey\": \"\${PUB}\",
          \"shortId\": \"\${SID}\"
        }
      }
    }
  ]
}
EOF

\"\$XRAY_BIN\" run -c /tmp/xray-client-test.json >/tmp/xray-client-test.log 2>&1 &
XRAY_PID=\$!
trap 'kill \$XRAY_PID 2>/dev/null || true' EXIT
sleep 1

TARGET_URL=\"https://${TEST_HOST}\"
echo \"--> 通过 VLESS + REALITY + Vision 访问 \${TARGET_URL} (触发内层 TLS 1.3 Vision 直通)...\"
HTTP_CODE=\$(curl --socks5-hostname 127.0.0.1:10808 -s -o /dev/null -w '%{http_code}' --max-time 15 \"\${TARGET_URL}\")
echo \"HTTP 状态码: \$HTTP_CODE\"

if [[ \"\$HTTP_CODE\" =~ ^(200|301|302)$ ]]; then
  echo
  echo 'ALL PASS: REALITY 伪装回落 + VLESS + Vision 端到端转发全部验证通过！'
else
  echo
  echo 'FAIL: 代理请求异常，Xray 客户端日志如下:'
  cat /tmp/xray-client-test.log || true
  exit 1
fi
"

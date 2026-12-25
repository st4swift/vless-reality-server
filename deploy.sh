#!/usr/bin/env bash
set -euo pipefail

# Debian 13 (x86_64 / arm64) VPS 一键源码编译、伪装站测速选型、单端口多用户部署脚本
#
# 常用用法:
#   sudo ./deploy.sh                         # 一键源码编译 + 测速选伪装站 + 安装启动
#   sudo ./deploy.sh --auto                  # 非交互全自动（自动选最快的伪装站）
#   sudo ./deploy.sh --probe                 # 仅测速评估 VPS 到各候选伪装站的延迟与合规性
#   sudo ./deploy.sh --add-user bob          # 单端口新增用户并立即生效
#   sudo ./deploy.sh --del-user bob          # 删除指定用户并立即生效
#   sudo ./deploy.sh --list-users            # 列出所有用户及可导入的 vless:// 链接
#   sudo ./deploy.sh --force-new-keys        # 重新选伪装站并重置全部密钥
#
# 可选环境变量:
#   PORT=443 DEST="www.apple.com:443" SNI="www.apple.com" INIT_USERS="main,phone" sudo ./deploy.sh

PORT="${PORT:-443}"
DEST="${DEST:-}"
SNI="${SNI:-}"
INIT_USERS="${INIT_USERS:-main}"
CFG_DIR="/etc/vless-server"
CFG_FILE="${CFG_DIR}/config.json"
BIN_PATH="/usr/local/bin/vless-server"
SERVICE_FILE="/etc/systemd/system/vless-server.service"

AUTO_MODE=false
FORCE_NEW_KEYS=false
ACTION="deploy"
TARGET_USER=""

CANDIDATE_DOMAINS=(
  "www.microsoft.com"
  "www.apple.com"
  "www.icloud.com"
  "gateway.icloud.com"
  "dl.google.com"
  "aws.amazon.com"
  "www.amd.com"
  "www.nvidia.com"
  "www.cloudflare.com"
  "www.oracle.com"
  "www.cisco.com"
  "www.samsung.com"
)

usage() {
  cat <<EOF
用法:
  sudo $0                         一键源码编译、测速选伪装站、安装并启动服务
  sudo $0 --auto                  非交互模式（自动选择延迟最低且合规的伪装站）
  sudo $0 --probe                 仅测速检查 VPS 到各候选伪装站的距离与 TLS 1.3/H2 合规性
  sudo $0 --add-user <用户名>     新增用户并重启生效，输出导入链接
  sudo $0 --del-user <用户名>     删除用户并重启生效
  sudo $0 --list-users            列出所有用户及其 IPv4/IPv6 导入链接
  sudo $0 --force-new-keys        强制重新生成密钥与配置（会覆盖现有 config.json）

可选环境变量:
  PORT=443                        监听端口（默认 443）
  DEST=www.microsoft.com:443      直接指定伪装目标（跳过交互测速）
  SNI=www.microsoft.com           直接指定 SNI（默认取 DEST 域名部分）
  INIT_USERS="main,phone"         首次部署初始用户名列表，逗号分隔（默认 main）
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --auto) AUTO_MODE=true; shift ;;
    --force-new-keys) FORCE_NEW_KEYS=true; shift ;;
    --probe) ACTION="probe"; shift ;;
    --add-user) ACTION="add-user"; TARGET_USER="${2:-}"; shift 2 ;;
    --del-user) ACTION="del-user"; TARGET_USER="${2:-}"; shift 2 ;;
    --list-users) ACTION="list-users"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: 未知参数 $1" >&2; usage; exit 1 ;;
  esac
done

detect_ipv4() {
  local ip
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  echo "${ip:-YOUR_VPS_IP}"
}

detect_ipv6() {
  ip -6 addr show scope global 2>/dev/null | awk '/inet6/ {sub(/\/.*/, "", $2); print $2; exit}' || true
}

probe_one_domain() {
  local d="$1"
  local out
  out="$(curl -s -o /dev/null --tlsv1.3 --http2 --max-time 4 \
    -w "%{time_connect} %{time_appconnect} %{http_version} %{http_code} %{remote_ip}" \
    "https://${d}" 2>/dev/null || true)"
  if [[ -z "${out}" ]]; then
    return 1
  fi
  local t_conn t_tls h_ver h_code r_ip
  read -r t_conn t_tls h_ver h_code r_ip <<< "${out}"
  if [[ "${h_ver}" != "2" || "${h_code}" == "000" ]]; then
    return 1
  fi
  local conn_ms tls_ms priority
  conn_ms="$(awk -v t="${t_conn}" 'BEGIN{printf "%.2f", t*1000}')"
  tls_ms="$(awk -v t="${t_tls}" 'BEGIN{printf "%.2f", t*1000}')"
  # Prefer HTTP 200 (no 301/302 redirect) first, then lowest TCP latency
  if [[ "${h_code}" == "200" ]]; then
    priority=0
  else
    priority=1
  fi
  printf "%d %09.2f %s %s %s %s %s\n" "${priority}" "${conn_ms}" "${d}" "${conn_ms}" "${tls_ms}" "${h_code}" "${r_ip}"
}

rating_for_ms() {
  awk -v ms="$1" 'BEGIN{
    if (ms < 5) print "极佳(<5ms)";
    else if (ms < 20) print "良好(<20ms)";
    else if (ms < 50) print "可用(<50ms)";
    else print "偏远(>=50ms)";
  }'
}

run_probe_and_select() {
  local select_mode="$1" # "probe_only" or "select"
  if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: 需要 curl 进行伪装站测速（Debian 可运行 apt-get install -y curl）" >&2
    exit 1
  fi

  echo "==> 正在从当前 VPS 实测各候选伪装站（验证 TLS 1.3 + HTTP/2 + TCP 延迟）..."
  local tmp_res
  tmp_res="$(mktemp)"

  for d in "${CANDIDATE_DOMAINS[@]}"; do
    (
      if line="$(probe_one_domain "${d}")"; then
        echo "${line}" >> "${tmp_res}"
      fi
    ) &
  done
  wait

  if [[ ! -s "${tmp_res}" ]]; then
    rm -f "${tmp_res}"
    echo "WARN: 所有默认候选站均测速失败，将回退使用 www.microsoft.com:443" >&2
    DEST="www.microsoft.com:443"
    SNI="www.microsoft.com"
    return
  fi

  local sorted=()
  while IFS= read -r line; do
    sorted+=("${line}")
  done < <(sort -k1,1n -k2,2n "${tmp_res}")
  rm -f "${tmp_res}"

  echo
  printf "%-4s %-22s %-10s %-10s %-6s %-14s %s\n" "编号" "伪装域名" "TCP延迟" "TLS耗时" "状态" "评价" "目标IP"
  echo "---------------------------------------------------------------------------------"
  local idx=1
  local domains=()
  for row in "${sorted[@]}"; do
    local _p _k dom c_ms t_ms code rip rate
    read -r _p _k dom c_ms t_ms code rip <<< "${row}"
    rate="$(rating_for_ms "${c_ms}")"
    printf "%-4s %-22s %-10s %-10s %-6s %-14s %s\n" "[${idx}]" "${dom}" "${c_ms}ms" "${t_ms}ms" "${code}" "${rate}" "${rip}"
    domains+=("${dom}")
    idx=$((idx + 1))
  done
  echo

  if [[ "${select_mode}" == "probe_only" ]]; then
    echo "提示: 优先选择状态码 200 且 TCP 延迟最低的域名。"
    return
  fi

  if [[ "${AUTO_MODE}" == "true" || ! -t 0 ]]; then
    SNI="${domains[0]}"
    DEST="${SNI}:443"
    echo "==> 自动选择最快合规伪装站: ${DEST}"
    return
  fi

  while true; do
    read -r -p "请选择伪装站编号 [1-${#domains[@]}]（直接回车选 [1] ${domains[0]}，或输入自定义域名）: " choice
    if [[ -z "${choice}" ]]; then
      SNI="${domains[0]}"
      DEST="${SNI}:443"
      break
    elif [[ "${choice}" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#domains[@]} )); then
      SNI="${domains[$((choice - 1))]}"
      DEST="${SNI}:443"
      break
    else
      echo "--> 正在校验自定义域名 ${choice} ..."
      if line="$(probe_one_domain "${choice}")"; then
        local _p _k dom c_ms t_ms code rip
        read -r _p _k dom c_ms t_ms code rip <<< "${line}"
        echo "    校验通过: TCP=${c_ms}ms TLS=${t_ms}ms HTTP/2 Code=${code} IP=${rip}"
        SNI="${choice}"
        DEST="${choice}:443"
        break
      else
        echo "    校验失败: ${choice} 不支持 TLS 1.3 + HTTP/2 或无法连接，请重新选择。"
      fi
    fi
  done
}

# Handle probe-only mode (does not require root)
if [[ "${ACTION}" == "probe" ]]; then
  run_probe_and_select "probe_only"
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: 请使用 root 或 sudo 运行本脚本" >&2
  exit 1
fi

fix_config_perms() {
  chown root:vless "${CFG_DIR}" "${CFG_FILE}"
  chmod 0750 "${CFG_DIR}"
  chmod 0640 "${CFG_FILE}"
}

print_all_users() {
  local ip4 ip6
  ip4="$(detect_ipv4)"
  ip6="$(detect_ipv6)"
  echo
  echo "==================== IPv4 客户端导入链接 ===================="
  "${BIN_PATH}" user list -c "${CFG_FILE}" -ip "${ip4}"
  if [[ -n "${ip6}" ]]; then
    echo
    echo "==================== IPv6 客户端导入链接 ===================="
    "${BIN_PATH}" user list -c "${CFG_FILE}" -ip "${ip6}"
  fi
  echo "============================================================="
}

# Handle user management actions
case "${ACTION}" in
  add-user)
    if [[ -z "${TARGET_USER}" ]]; then
      echo "ERROR: 请指定用户名，例如: sudo $0 --add-user bob" >&2
      exit 1
    fi
    ip4="$(detect_ipv4)"
    "${BIN_PATH}" user add -c "${CFG_FILE}" -name "${TARGET_USER}" -ip "${ip4}"
    fix_config_perms
    systemctl restart vless-server
    echo "==> 已重启 vless-server，新用户 ${TARGET_USER} 已生效。"
    exit 0
    ;;
  del-user)
    if [[ -z "${TARGET_USER}" ]]; then
      echo "ERROR: 请指定用户名或 UUID，例如: sudo $0 --del-user bob" >&2
      exit 1
    fi
    "${BIN_PATH}" user del -c "${CFG_FILE}" -name "${TARGET_USER}"
    fix_config_perms
    systemctl restart vless-server
    echo "==> 已重启 vless-server，用户 ${TARGET_USER} 已移除。"
    exit 0
    ;;
  list-users)
    print_all_users
    exit 0
    ;;
esac

# -------------------- Full Deploy / Source Build --------------------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

ensure_base_tools() {
  local need=()
  command -v curl >/dev/null 2>&1 || need+=(curl)
  command -v openssl >/dev/null 2>&1 || need+=(openssl)
  if (( ${#need[@]} > 0 )) && command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}"
  fi
}

build_or_locate_binary() {
  if [[ -f "${SCRIPT_DIR}/go.mod" && -f "${SCRIPT_DIR}/main.go" ]]; then
    echo "==> [1/6] 检测到 Go 源码，将在本机 VPS 直接源码编译..."
    if ! command -v go >/dev/null 2>&1; then
      echo "    未检测到 Go，正在安装 golang-go ..."
      if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq golang-go ca-certificates
      elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q golang ca-certificates
      else
        echo "ERROR: 无法自动安装 Go，请先手动安装 Go 1.24+ 后重跑本脚本" >&2
        exit 1
      fi
    fi
    echo "    Go 版本: $(go version)"
    (
      cd "${SCRIPT_DIR}"
      mkdir -p dist
      CGO_ENABLED=0 go mod tidy
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/vless-server .
    )
    BIN_SRC="${SCRIPT_DIR}/dist/vless-server"
    return
  fi

  echo "==> [1/6] 未检测到源码目录，查找预编译二进制..."
  BIN_SRC=""
  for cand in \
    "${SCRIPT_DIR}/vless-server-linux-amd64" \
    "${SCRIPT_DIR}/dist/vless-server-linux-amd64" \
    "${SCRIPT_DIR}/vless-server"; do
    if [[ -f "${cand}" ]]; then
      BIN_SRC="${cand}"
      break
    fi
  done
  if [[ -z "${BIN_SRC}" ]]; then
    echo "ERROR: 未找到 Go 源码或预编译二进制，请上传整个工程目录或 vless-server-linux-amd64" >&2
    exit 1
  fi
}

ensure_base_tools
build_or_locate_binary

echo "==> [2/6] 创建低权限用户 vless 并安装二进制到 ${BIN_PATH}..."
if ! id -u vless >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin vless
fi
if systemctl is-active --quiet vless-server 2>/dev/null; then
  systemctl stop vless-server
fi
install -m 0755 "${BIN_SRC}" "${BIN_PATH}"

echo "==> [3/6] 开启内核 BBR 拥塞控制与 NTP 时间同步..."
cat > /etc/sysctl.d/99-vless-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
sysctl -p /etc/sysctl.d/99-vless-bbr.conf >/dev/null 2>&1 || true
if command -v timedatectl >/dev/null 2>&1; then
  timedatectl set-ntp true >/dev/null 2>&1 || true
fi

echo "==> [4/6] 配置伪装站与单端口多用户 ${CFG_FILE}..."
mkdir -p "${CFG_DIR}"

if [[ ! -f "${CFG_FILE}" || "${FORCE_NEW_KEYS}" == "true" ]]; then
  if [[ -z "${DEST}" ]]; then
    run_probe_and_select "select"
  else
    SNI="${SNI:-${DEST%%:*}}"
  fi

  KEY_OUT="$("${BIN_PATH}" keygen)"
  PRIV="$(echo "${KEY_OUT}" | awk '/^PrivateKey/ {print $3}')"

  # Write skeleton config first, then add initial users via built-in Go CLI (100% valid JSON)
  cat > "${CFG_FILE}" <<EOF
{
  "listen": ":${PORT}",
  "users": [],
  "private_key": "${PRIV}",
  "dest": "${DEST}",
  "server_names": [
    "${SNI}"
  ],
  "short_ids": [],
  "max_time_diff_ms": 60000,
  "block_private_ip": true,
  "debug": false
}
EOF

  IFS=',' read -ra USER_ARR <<< "${INIT_USERS}"
  ip4_tmp="$(detect_ipv4)"
  for u in "${USER_ARR[@]}"; do
    u="$(echo "${u}" | xargs)"
    [[ -n "${u}" ]] && "${BIN_PATH}" user add -c "${CFG_FILE}" -name "${u}" -ip "${ip4_tmp}" >/dev/null
  done
  echo "    已生成全新配置（dest=${DEST}, sni=${SNI}, port=${PORT}, users=${INIT_USERS}）"
else
  echo "    检测到已有 ${CFG_FILE}，保留原配置与多用户列表（如需重置请加 --force-new-keys）"
fi

fix_config_perms

echo "==> [5/6] 安装并启动强沙箱 systemd 服务..."
cat > "${SERVICE_FILE}" <<'EOF'
[Unit]
Description=Minimal VLESS + REALITY + Vision Server
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=vless
Group=vless
ExecStart=/usr/local/bin/vless-server -c /etc/vless-server/config.json
Restart=on-failure
RestartSec=3s

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
MemoryDenyWriteExecute=yes
LockPersonality=yes
ReadOnlyPaths=/etc/vless-server
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "${PORT}/tcp" >/dev/null 2>&1 || true
fi

systemctl daemon-reload
systemctl enable --now vless-server
sleep 1

if ! systemctl is-active --quiet vless-server; then
  echo "ERROR: vless-server 启动失败，最近日志如下：" >&2
  journalctl -u vless-server -n 30 --no-pager >&2
  exit 1
fi

echo "==> [6/6] 部署完成！服务运行正常 (systemd: active)"
print_all_users
echo
echo "常用运维命令："
echo "  新增用户: sudo $0 --add-user <用户名>"
echo "  删除用户: sudo $0 --del-user <用户名>"
echo "  查看链接: sudo $0 --list-users"
echo "  重测伪装: sudo $0 --probe"
echo "  查看日志: journalctl -u vless-server -f"

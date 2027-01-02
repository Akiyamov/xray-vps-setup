#!/bin/bash

set -e

export GIT_BRANCH="${GIT_BRANCH:-main}"
export GIT_REPO="${GIT_REPO:-Akiyamov/xray-vps-setup}"
export RAW_BASE="${RAW_BASE:-https://raw.githubusercontent.com/$GIT_REPO/refs/heads/$GIT_BRANCH}"

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

print_join_token_from_db() {
  python3 - <<'PYEOF'
import base64, hashlib, hmac, json, os, subprocess, sys

env_path = os.environ.get("ENV_FILE", "/opt/xray-vps-setup/.env")
if not os.path.exists(env_path):
    print(f"ERROR: {env_path} not found. Run this on the Remnawave panel server.", file=sys.stderr)
    sys.exit(1)

env = {}
with open(env_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            env[k] = v.strip().strip('"')

if "APP_SECRET" not in env:
    print("ERROR: APP_SECRET not found in .env. Is this the panel server (not a node)?", file=sys.stderr)
    sys.exit(1)

pg_user = env.get("POSTGRES_USER", "postgres")
pg_db = env.get("POSTGRES_DB", "postgres")

def psql(sql):
    return subprocess.check_output(
        ["docker", "exec", "remnawave-db", "psql", "-U", pg_user, "-d", pg_db, "-At", "-F", "|", "-c", sql],
        text=True,
    ).strip()

panel_domain = env.get("SUB_PUBLIC_DOMAIN", "").split("/", 1)[0].replace("'", "''")
try:
    vless_uuid = psql("SELECT vless_uuid FROM users WHERE username = 'admin' LIMIT 1")
    host_row = psql(
        f"SELECT address, port, path FROM hosts "
        f"WHERE path IS NOT NULL AND path <> '' "
        f"ORDER BY (address = '{panel_domain}') DESC, view_position ASC, uuid ASC LIMIT 1"
    )
    tok_row = psql(
        "SELECT uuid, extract(epoch from created_at)::bigint, extract(epoch from expire_at)::bigint "
        "FROM api_tokens WHERE expire_at > now() "
        "ORDER BY (name = 'node-setup') DESC, created_at DESC LIMIT 1"
    )
except subprocess.CalledProcessError as exc:
    print(f"ERROR: failed to query remnawave-db: {exc}", file=sys.stderr)
    sys.exit(1)

if not vless_uuid or not host_row or not tok_row:
    print("ERROR: missing admin user, XHTTP host, or active API token in remnawave-db.", file=sys.stderr)
    sys.exit(1)

address, port, path = host_row.split("|", 2)
uid, iat, exp = tok_row.split("|", 2)
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")
hdr = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
pay = b64u(json.dumps({"uuid": uid, "username": None, "role": "API", "iat": int(iat), "exp": int(exp)}, separators=(",", ":")).encode())
sig = b64u(hmac.new(env["APP_SECRET"].encode("utf-8"), f"{hdr}.{pay}".encode(), hashlib.sha256).digest())
api_token = f"{hdr}.{pay}.{sig}"

vless_uri = (
    f"vless://{vless_uuid}@{address}:{port}"
    f"?type=xhttp&security=tls&path={path}"
    f"&extra=%7B%22xmux%22%3A%7B%22maxConnections%22%3A4%7D%7D#admin"
)
join_token = base64.b64encode(
    json.dumps({"vless_uri": vless_uri, "api_token": api_token}, separators=(",", ":")).encode("utf-8")
).decode("ascii")
print(join_token)
PYEOF
}

save_singbox_smux_json() {
  local server="$1" uuid="$2" out="/opt/xray-vps-setup/sing-box-smux.json"
  python3 - "$server" "$uuid" > "$out" <<'PYEOF'
import ipaddress, json, sys
server, uuid = sys.argv[1], sys.argv[2]
tls = {"enabled": True, "utls": {"enabled": True, "fingerprint": "chrome"}}
try:
    ipaddress.ip_address(server)
except ValueError:
    tls["server_name"] = server
print(json.dumps({
    "type": "vless",
    "tag": "proxy",
    "server": server,
    "server_port": 443,
    "uuid": uuid,
    "tls": tls,
    "multiplex": {
        "enabled": True,
        "protocol": "smux",
        "max_connections": 4,
        "min_streams": 4,
        "padding": True,
    },
}, indent=2))
PYEOF
  chmod 600 "$out"
}

for arg in "$@"; do
  case "$arg" in
    --join-token|--show-join-token)
      print_join_token_from_db
      exit 0
      ;;
  esac
done

if [[ "${INSTALL_MODE:-}" == "join-token" ]]; then
  print_join_token_from_db
  exit 0
fi

# Ensure interactive runs stay alive inside tmux if SSH disconnects
if [[ -z "${TMUX:-}" && "${NON_INTERACTIVE:-0}" != "1" && "${SKIP_TMUX:-0}" != "1" ]]; then
  if ! command -v tmux >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y -qq tmux
  fi
  if [[ -f "$0" && "$0" != /dev/fd/* ]]; then
    SCRIPT_COPY="$(readlink -f "$0")"
  else
    SCRIPT_COPY="/tmp/xray-vps-setup.sh"
    wget -qO "$SCRIPT_COPY" "$RAW_BASE/vps-setup.sh" \
      || curl -fsSL "$RAW_BASE/vps-setup.sh" -o "$SCRIPT_COPY"
    chmod +x "$SCRIPT_COPY"
  fi
  tmux kill-session -t xray-setup 2>/dev/null || true
  echo "Launching inside tmux session 'xray-setup' (reconnect with: tmux attach -t xray-setup)..."
  exec tmux new-session -s xray-setup "bash '$SCRIPT_COPY'; exec bash"
fi

# Install base dependencies
apt-get update -qq
apt-get install -y -qq idn sudo dnsutils wamerican openssl python3 curl wget gpg gettext-base

# Install gum for interactive TUI
install_gum() {
  mkdir -p /etc/apt/keyrings
  curl -fsSL https://repo.charm.sh/apt/gpg.key | gpg --yes --dearmor -o /etc/apt/keyrings/charm.gpg
  echo "deb [signed-by=/etc/apt/keyrings/charm.gpg] https://repo.charm.sh/apt/ * *" > /etc/apt/sources.list.d/charm.list
  apt-get update -qq
  apt-get install -y -qq gum
}

if ! command -v gum >/dev/null 2>&1; then
  echo "Installing gum..."
  install_gum
fi

if [[ "${NON_INTERACTIVE:-0}" != "1" ]]; then
  clear
  gum style \
    --border rounded \
    --border-foreground 212 \
    --padding "1 2" \
    --margin "1 0" \
    "xray-vps-setup" \
    "VLESS TCP TLS + XHTTP TLS (443) + Angie + Remnawave"

  MODE_CHOICE=$(gum choose \
    --header "What do you want to install?" \
    "remnawave (panel + node on same server)" \
    "remnawave-node (node for existing panel)" \
    "xray (standalone)" \
    "join-token (get Node Join Token from existing panel)")

  if [[ "$MODE_CHOICE" == join-token* ]]; then
    echo ""
    gum style --foreground 42 --bold "Script Node Join Token (paste ONLY into vps-setup.sh on new nodes, NOT into RemnaNode SECRET_KEY):"
    print_join_token_from_db
    echo ""
    exit 0
  elif [[ "$MODE_CHOICE" == remnawave-node* ]]; then
    export INSTALL_MODE="remnawave-node"
  elif [[ "$MODE_CHOICE" == remnawave* ]]; then
    export INSTALL_MODE="remnawave"
  else
    export INSTALL_MODE="xray"
  fi

  input_domain=$(gum input --placeholder "example.com (leave empty to use server IP)" --prompt "Domain: ")
else
  export INSTALL_MODE="${INSTALL_MODE:-remnawave}"
  input_domain="${INPUT_DOMAIN:-}"
fi

USE_IP_CERT=0
if [[ -z "$input_domain" ]]; then
  input_domain=$(curl -fsSL https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
  USE_IP_CERT=1
elif python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$input_domain" 2>/dev/null; then
  USE_IP_CERT=1
fi
export USE_IP_CERT

if [[ "$USE_IP_CERT" == "1" ]]; then
  export VLESS_DOMAIN="$input_domain"
  gum style --foreground 42 "✓ IP certificate mode (Let's Encrypt shortlived): $VLESS_DOMAIN"
  ACME_EMAIL="${ACME_EMAIL:-}"
  if [[ "${NON_INTERACTIVE:-0}" != "1" ]]; then
    ACME_EMAIL=$(gum input --placeholder "optional@email.com (leave empty to skip)" --prompt "ACME email for IP cert: ")
  fi
  export ACME_EMAIL
else
  export VLESS_DOMAIN=$(echo "$input_domain" | idn)

  SERVER_IPS=($(hostname -I))
  RESOLVED_IP=$(dig +short "$VLESS_DOMAIN" | tail -n1)

  if [ -z "$RESOLVED_IP" ]; then
    gum style --foreground 214 "Warning: Domain $VLESS_DOMAIN has no DNS record."
    if [[ "${NON_INTERACTIVE:-0}" != "1" ]] && ! gum confirm "Continue without DNS verification? (You will need to restart angie/xray after adding DNS)"; then
      echo "Come back later"
      exit 1
    fi
  else
    MATCH_FOUND=false
    for server_ip in "${SERVER_IPS[@]}"; do
      if [ "$RESOLVED_IP" == "$server_ip" ]; then
        MATCH_FOUND=true
        break
      fi
    done

    if [ "$MATCH_FOUND" = true ]; then
      gum style --foreground 42 "✓ DNS record points to this server ($RESOLVED_IP)"
    else
      gum style --foreground 214 "Warning: DNS points to $RESOLVED_IP, server IPs: ${SERVER_IPS[*]}"
      if [[ "${NON_INTERACTIVE:-0}" != "1" ]] && ! gum confirm "Continue anyway?"; then
        echo "Come back later"
        exit 1
      fi
    fi
  fi
fi

if [[ "$INSTALL_MODE" == "remnawave-node" ]]; then
  JOIN_TOKEN_HINT="To get it on the panel server, run:\nbash <(wget -qO- $RAW_BASE/vps-setup.sh) --join-token"
  if [[ "${NON_INTERACTIVE:-0}" != "1" ]]; then
    gum style --foreground 245 "Tip: $JOIN_TOKEN_HINT"
  fi
  while true; do
    if [[ "${NON_INTERACTIVE:-0}" != "1" ]]; then
      NODE_JOIN_TOKEN=$(gum input --char-limit=0 --placeholder "eyJ2bGVzc191cmkiOi..." --prompt "Script Node Join Token (base64, from vps-setup.sh on panel): ")
    fi
    export NODE_JOIN_TOKEN
    PARSE_ERR_FILE=$(mktemp)
    if PARSED_JOIN=$(python3 -c '
import base64, ipaddress, json, os, shlex, socket, sys, urllib.parse
hint = f"To get it on the panel server, run:\nbash <(wget -qO- {os.environ.get(\"RAW_BASE\", \"\")}/vps-setup.sh) --join-token"
clean_b64 = "".join(os.environ.get("NODE_JOIN_TOKEN", "").split())
if not clean_b64:
    print(f"Empty token. Paste the full base64 Script Node Join Token.\n{hint}", file=sys.stderr)
    sys.exit(1)
try:
    raw = base64.b64decode(clean_b64, validate=True).decode("utf-8")
    data = json.loads(raw)
except Exception:
    print(f"Invalid or truncated base64 JSON. Paste the full single-line Node Join Token.\n{hint}", file=sys.stderr)
    sys.exit(1)
if not isinstance(data, dict):
    print(f"Invalid Node Join Token payload.\n{hint}", file=sys.stderr)
    sys.exit(1)
if any(k in data for k in ("nodeCertPem", "nodeKeyPem", "caCertPem", "jwtPublicKey")):
    print(f"You pasted a Remnawave panel SECRET_KEY, not the Script Node Join Token.\n{hint}", file=sys.stderr)
    sys.exit(1)
if "vless_uri" not in data or "api_token" not in data:
    print(f"Token is missing vless_uri or api_token.\n{hint}", file=sys.stderr)
    sys.exit(1)
vless_uri = data["vless_uri"]
api_token = data["api_token"]
u = urllib.parse.urlparse(vless_uri)
qs = urllib.parse.parse_qs(u.query)
host = u.hostname or ""
port = str(u.port or 443)
uuid = u.username or ""
path = (qs.get("path") or ["/"])[0]
if not host or not uuid:
    print("Malformed vless_uri inside Node Join Token.", file=sys.stderr)
    sys.exit(1)
try:
    ip = socket.gethostbyname(host)
except OSError as exc:
    print(f"Could not resolve panel host {host!r}: {exc}", file=sys.stderr)
    sys.exit(1)
try:
    ipaddress.ip_address(host)
    panel_sni = ""
except ValueError:
    panel_sni = host
print(f"export PANEL_VLESS_URI={shlex.quote(vless_uri)}")
print(f"export PANEL_API_TOKEN={shlex.quote(api_token)}")
print(f"export PANEL_SERVER_HOST={shlex.quote(host)}")
print(f"export PANEL_SERVER_PORT={shlex.quote(port)}")
print(f"export PANEL_VLESS_UUID={shlex.quote(uuid)}")
print(f"export PANEL_XHTTP_PATH={shlex.quote(path)}")
print(f"export PANEL_IP={shlex.quote(ip)}")
print(f"export PANEL_SNI={shlex.quote(panel_sni)}")
' 2>"$PARSE_ERR_FILE"); then
      rm -f "$PARSE_ERR_FILE"
      eval "$PARSED_JOIN"
      break
    fi
    PARSE_ERR=$(cat "$PARSE_ERR_FILE")
    rm -f "$PARSE_ERR_FILE"
    if [[ "${NON_INTERACTIVE:-0}" == "1" ]]; then
      echo "$PARSE_ERR" >&2
      exit 1
    fi
    gum style --foreground 196 "$PARSE_ERR"
  done
  gum style --foreground 42 "✓ Panel node: $PANEL_SERVER_HOST ($PANEL_IP:$PANEL_SERVER_PORT)"
fi

# SSH hardening prompt
configure_ssh_input="${CONFIGURE_SSH:-n}"
input_ssh_port="${SSH_PORT:-}"
input_ssh_pbk="${SSH_PUBKEY:-}"
is_valid_ssh_port() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 )) || return 1
  case "$p" in
    80|443|2222|3000|3010|4111|8001|8002|8080) return 1 ;;
  esac
  return 0
}
if [[ "${NON_INTERACTIVE:-0}" != "1" ]]; then
  configure_ssh_input="n"
  if gum confirm --default=false "Create non-root SSH user and disable root/password SSH login? (First run only)"; then
    configure_ssh_input="y"
    input_ssh_port=$(gum input --value "22" --prompt "SSH port (cannot be 80, 443, 2222, 3000, 3010, 4111, 8001, 8002, 8080): ")
    while ! is_valid_ssh_port "$input_ssh_port"; do
      gum style --foreground 196 "Invalid or reserved port: $input_ssh_port"
      input_ssh_port=$(gum input --value "22" --prompt "SSH port: ")
    done

    while true; do
      input_ssh_pbk=$(gum input --placeholder "ssh-ed25519 AAAA... user@host" --prompt "SSH public key: ")
      echo "$input_ssh_pbk" > ./test_pbk
      if ssh-keygen -l -f ./test_pbk >/dev/null 2>&1; then
        rm -f ./test_pbk
        break
      fi
      rm -f ./test_pbk
      gum style --foreground 196 "Could not verify SSH public key. Try again."
    done
  fi
elif [[ "$configure_ssh_input" == "y" ]]; then
  if [[ -n "$input_ssh_port" ]] && ! is_valid_ssh_port "$input_ssh_port"; then
    gum style --foreground 196 "Invalid or reserved SSH_PORT: $input_ssh_port"
    exit 1
  fi
  if [[ -z "$input_ssh_pbk" ]]; then
    gum style --foreground 196 "CONFIGURE_SSH=y in NON_INTERACTIVE mode requires SSH_PUBKEY to avoid locking you out."
    exit 1
  fi
fi

# WARP prompt
configure_warp_input="${CONFIGURE_WARP:-n}"
if [[ "${NON_INTERACTIVE:-0}" != "1" ]]; then
  configure_warp_input="n"
  if gum confirm --default=false "Configure WARP (wgcf wg0) routing for Russian/geo-restricted websites?"; then
    configure_warp_input="y"
  fi
fi

# Enable BBR
if sysctl net.ipv4.tcp_congestion_control | grep -q bbr; then
  gum style --foreground 42 "✓ BBR is already enabled"
else
  echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf
  echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf
  sysctl -p >/dev/null 2>&1 || true
  gum style --foreground 42 "✓ Enabled BBR"
fi

export ARCH=$(dpkg --print-architecture)

if ! command -v yq >/dev/null 2>&1; then
  gum spin --show-error --spinner dot --title "Installing yq..." -- \
    bash -c "wget -q 'https://github.com/mikefarah/yq/releases/latest/download/yq_linux_${ARCH}' -O /usr/bin/yq && chmod +x /usr/bin/yq"
fi

if ! command -v docker >/dev/null 2>&1; then
  gum spin --show-error --spinner dot --title "Installing Docker..." -- \
    bash -c "curl -fsSL https://get.docker.com | sh"
fi

SSH_USER=""
for _ in $(seq 1 20); do
  cand=$(grep -E '^[a-z]{4,6}$' /usr/share/dict/words | shuf -n 1)
  if [[ -n "$cand" ]] && ! id "$cand" >/dev/null 2>&1; then
    SSH_USER="$cand"
    break
  fi
done
if [[ -z "$SSH_USER" ]]; then
  SSH_USER="ops$(openssl rand -hex 3)"
fi
export SSH_USER
export SSH_USER_PASS=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 13; echo)
detect_ssh_port() {
  local p=""
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    p=$(awk '{print $4}' <<< "$SSH_CONNECTION" || true)
  fi
  if [[ -z "$p" ]] && command -v sshd >/dev/null 2>&1; then
    p=$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}' || true)
  fi
  if [[ -z "$p" ]]; then
    p=$(systemctl show ssh.socket sshd.socket -p Listen 2>/dev/null | grep -Po '(?<=:)\d+' | head -n 1 || true)
  fi
  if [[ -z "$p" ]]; then
    p=$(ss -tlnp 2>/dev/null | grep sshd | grep -Po '(?<=:)\d+(?= )' | head -n 1 || true)
  fi
  echo "${p:-22}"
}
export CURRENT_SSH_PORT=$(detect_ssh_port)
export SSH_PORT=${input_ssh_port:-$CURRENT_SSH_PORT}

export VLESS_XHTTP_PATH="/$(openssl rand -hex 8)"
export VLESS_XHTTP_UPSTREAM="127.0.0.1:4111"
export SUB_PATH="$(openssl rand -hex 8)"

install_xray_core() {
  mkdir -p /opt/xray-vps-setup/bin
  local asset
  case "$ARCH" in
    amd64) asset="Xray-linux-64" ;;
    arm64) asset="Xray-linux-arm64-v8a" ;;
    *) echo "Unsupported architecture for Jolymmiles/Xray-core: $ARCH" >&2; exit 1 ;;
  esac
  local tag
  tag=$(curl -fsSL https://api.github.com/repos/Jolymmiles/Xray-core/releases/latest \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['tag_name'])" 2>/dev/null || echo "v26.12.23-1733")
  curl -fsSL "https://github.com/Jolymmiles/Xray-core/releases/download/${tag}/${asset}" -o /opt/xray-vps-setup/bin/xray.tmp
  chmod +x /opt/xray-vps-setup/bin/xray.tmp
  mv /opt/xray-vps-setup/bin/xray.tmp /opt/xray-vps-setup/bin/xray
}
export -f install_xray_core
gum spin --show-error --spinner dot --title "Downloading Jolymmiles/Xray-core..." -- \
  bash -c "install_xray_core"

setup_files() {
  mkdir -p /opt/xray-vps-setup/site /opt/xray-vps-setup/ssl /opt/xray-vps-setup/acme-webroot /opt/xray-vps-setup/bin
  cd /opt/xray-vps-setup

  wget -qO ./generate-site.py "$RAW_BASE/templates_for_script/generate-site.py"
  python3 ./generate-site.py /opt/xray-vps-setup/site

  if [[ "$INSTALL_MODE" == "remnawave" ]]; then
    if [[ -f /opt/xray-vps-setup/.env ]]; then
      EXISTING_DB_PASS=$(grep -E '^POSTGRES_PASSWORD=' /opt/xray-vps-setup/.env | head -n1 | cut -d= -f2- || true)
    fi
    if [[ -n "${EXISTING_DB_PASS:-}" ]]; then
      export REMNAWAVE_DB_PASS="$EXISTING_DB_PASS"
    else
      docker volume rm remnawave-db-data >/dev/null 2>&1 || true
      export REMNAWAVE_DB_PASS=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 24; echo)
    fi
    export REMNAWAVE_APP_SECRET=$(openssl rand -hex 32)
    export REMNAWAVE_WEBHOOK_SECRET=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 64; echo)
    export REMNAWAVE_ADMIN_PASS="$(tr -dc A-Za-z0-9 </dev/urandom | head -c 22; echo)Aa1"
    export REMNAWAVE_METRICS_PASS="$(tr -dc A-Za-z0-9 </dev/urandom | head -c 20; echo)"

    mkdir -p /opt/xray-vps-setup/orion
    wget -qO ./orion/index.html "https://raw.githubusercontent.com/legiz-ru/Orion/main/index.html"
    wget -qO ./docker-compose.yml "$RAW_BASE/templates_for_script/compose-remnawave"
    wget -qO- "$RAW_BASE/templates_for_script/remnawave-env" | envsubst '$REMNAWAVE_DB_PASS $REMNAWAVE_APP_SECRET $REMNAWAVE_WEBHOOK_SECRET $REMNAWAVE_METRICS_PASS $VLESS_DOMAIN $SUB_PATH' > ./.env
    wget -qO- "$RAW_BASE/templates_for_script/subpage-env" | envsubst '$SUB_PATH' > ./subpage.env
    chmod 600 ./.env ./subpage.env
    wget -qO- "$RAW_BASE/templates_for_script/angie-remnawave" | envsubst '$VLESS_DOMAIN $VLESS_XHTTP_PATH $VLESS_XHTTP_UPSTREAM $SUB_PATH' > ./angie.conf
    wget -qO ./remnawave-bootstrap.py "$RAW_BASE/templates_for_script/remnawave-bootstrap.py"
    chmod +x ./remnawave-bootstrap.py
  elif [[ "$INSTALL_MODE" == "remnawave-node" ]]; then
    wget -qO ./docker-compose.yml "$RAW_BASE/templates_for_script/compose-remnawave-node"
    wget -qO ./.env "$RAW_BASE/templates_for_script/remnawave-node-env"
    chmod 600 ./.env
    wget -qO- "$RAW_BASE/templates_for_script/angie" | envsubst '$VLESS_DOMAIN $VLESS_XHTTP_PATH $VLESS_XHTTP_UPSTREAM' > ./angie.conf
    wget -qO- "$RAW_BASE/templates_for_script/xray-client.json" | envsubst '$PANEL_SERVER_HOST $PANEL_SERVER_PORT $PANEL_VLESS_UUID $PANEL_XHTTP_PATH $PANEL_SNI' > ./xray-client.json
    chmod 600 ./xray-client.json
    wget -qO ./remnawave-node-bootstrap.py "$RAW_BASE/templates_for_script/remnawave-node-bootstrap.py"
    chmod +x ./remnawave-node-bootstrap.py
  else
    mkdir -p /opt/xray-vps-setup/xray
    export XRAY_UUID=$(/opt/xray-vps-setup/bin/xray uuid)
    wget -qO ./docker-compose.yml "$RAW_BASE/templates_for_script/compose-xray"
    wget -qO- "$RAW_BASE/templates_for_script/xray" | envsubst '$XRAY_UUID $VLESS_XHTTP_PATH' > ./xray/config.json
    chmod 600 ./xray/config.json
    wget -qO- "$RAW_BASE/templates_for_script/angie" | envsubst '$VLESS_DOMAIN $VLESS_XHTTP_PATH $VLESS_XHTTP_UPSTREAM' > ./angie.conf
  fi
}

setup_files

sshd_edit() {
  wget -qO- "$RAW_BASE/templates_for_script/00-disable-password" | envsubst '$SSH_PORT' > /etc/ssh/sshd_config.d/00-disable-password.conf
  systemctl daemon-reload
  systemctl restart ssh
}

add_user() {
  useradd -m -s /bin/bash "$SSH_USER"
  if getent group sudo >/dev/null 2>&1; then
    usermod -aG sudo "$SSH_USER"
  elif getent group wheel >/dev/null 2>&1; then
    usermod -aG wheel "$SSH_USER"
  fi
  echo "$SSH_USER:$SSH_USER_PASS" | chpasswd
  mkdir -p "/home/$SSH_USER/.ssh"
  touch "/home/$SSH_USER/.ssh/authorized_keys"
  grep -qxF "$input_ssh_pbk" "/home/$SSH_USER/.ssh/authorized_keys" || echo "$input_ssh_pbk" >> "/home/$SSH_USER/.ssh/authorized_keys"
  chmod 700 "/home/$SSH_USER/.ssh/"
  chmod 600 "/home/$SSH_USER/.ssh/authorized_keys"
  chown "$SSH_USER:$SSH_USER" -R "/home/$SSH_USER"
  usermod -aG docker "$SSH_USER"
}

ensure_rule() {
  local cmd="$1"; shift
  "$cmd" -C "$@" >/dev/null 2>&1 || "$cmd" -A "$@"
}

setup_nftables() {
  local ssh_ports="$SSH_PORT"
  if [[ "$CURRENT_SSH_PORT" != "$SSH_PORT" ]]; then
    ssh_ports="$SSH_PORT, $CURRENT_SSH_PORT"
  fi
  local node_rules=""
  if [[ "$INSTALL_MODE" == "remnawave-node" ]]; then
    node_rules="        ip saddr $PANEL_IP tcp dport 2222 accept
        tcp dport 2222 reject with tcp reset"
  fi

  mkdir -p /etc/nftables.d
  cat > /etc/nftables.d/xray-vps-setup.nft <<EOF
table inet xray_vps_setup {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        meta l4proto { icmp, ipv6-icmp } accept
        iifname { "docker0", "br-*" } accept
        tcp dport { ${ssh_ports}, 80, 443 } accept
${node_rules}
    }
}
EOF

  nft delete table inet xray_vps_setup 2>/dev/null || true
  nft -f /etc/nftables.d/xray-vps-setup.nft

  if [[ ! -f /etc/nftables.conf ]]; then
    printf '#!/usr/sbin/nft -f\ninclude "/etc/nftables.d/xray-vps-setup.nft"\n' > /etc/nftables.conf
  elif ! grep -qF '/etc/nftables.d/xray-vps-setup.nft' /etc/nftables.conf; then
    echo 'include "/etc/nftables.d/xray-vps-setup.nft"' >> /etc/nftables.conf
  fi
  systemctl enable nftables >/dev/null 2>&1 || true
}

edit_iptables() {
  ensure_rule iptables INPUT -p icmp -j ACCEPT
  ensure_rule iptables INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
  ensure_rule iptables INPUT -i docker0 -j ACCEPT
  ensure_rule iptables INPUT -i br-+ -j ACCEPT
  ensure_rule iptables INPUT -p tcp -m state --state NEW -m tcp --dport "$SSH_PORT" -j ACCEPT
  if [[ "$CURRENT_SSH_PORT" != "$SSH_PORT" ]]; then
    ensure_rule iptables INPUT -p tcp -m state --state NEW -m tcp --dport "$CURRENT_SSH_PORT" -j ACCEPT
  fi
  ensure_rule iptables INPUT -p tcp -m tcp --dport 80 -j ACCEPT
  ensure_rule iptables INPUT -p tcp -m tcp --dport 443 -j ACCEPT
  if [[ "$INSTALL_MODE" == "remnawave-node" ]]; then
    while iptables -D INPUT -p tcp -m tcp --dport 2222 -j REJECT --reject-with tcp-reset >/dev/null 2>&1; do :; done
    while iptables -D INPUT -s "$PANEL_IP" -p tcp -m tcp --dport 2222 -j ACCEPT >/dev/null 2>&1; do :; done
    iptables -A INPUT -s "$PANEL_IP" -p tcp -m tcp --dport 2222 -j ACCEPT
    iptables -A INPUT -p tcp -m tcp --dport 2222 -j REJECT --reject-with tcp-reset
  fi
  ensure_rule iptables INPUT -i lo -j ACCEPT
  ensure_rule iptables OUTPUT -o lo -j ACCEPT
  iptables -P INPUT DROP

  if command -v ip6tables >/dev/null 2>&1; then
    ensure_rule ip6tables INPUT -p ipv6-icmp -j ACCEPT 2>/dev/null || true
    ensure_rule ip6tables INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    ensure_rule ip6tables INPUT -p tcp -m state --state NEW -m tcp --dport "$SSH_PORT" -j ACCEPT 2>/dev/null || true
    if [[ "$CURRENT_SSH_PORT" != "$SSH_PORT" ]]; then
      ensure_rule ip6tables INPUT -p tcp -m state --state NEW -m tcp --dport "$CURRENT_SSH_PORT" -j ACCEPT 2>/dev/null || true
    fi
    ensure_rule ip6tables INPUT -p tcp -m tcp --dport 80 -j ACCEPT 2>/dev/null || true
    ensure_rule ip6tables INPUT -p tcp -m tcp --dport 443 -j ACCEPT 2>/dev/null || true
    if [[ "$INSTALL_MODE" == "remnawave-node" ]]; then
      ensure_rule ip6tables INPUT -p tcp -m tcp --dport 2222 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    fi
    ensure_rule ip6tables INPUT -i lo -j ACCEPT 2>/dev/null || true
    ensure_rule ip6tables OUTPUT -o lo -j ACCEPT 2>/dev/null || true
    ip6tables -P INPUT DROP 2>/dev/null || true
  fi
}

setup_firewall() {
  if ! command -v nft >/dev/null 2>&1; then
    apt-get install -y -qq nftables >/dev/null 2>&1 || true
  fi
  if command -v nft >/dev/null 2>&1 && nft list ruleset >/dev/null 2>&1; then
    setup_nftables
    gum style --foreground 42 "✓ Firewall configured via nftables"
  elif command -v iptables >/dev/null 2>&1; then
    debconf-set-selections <<EOF
iptables-persistent iptables-persistent/autosave_v4 boolean true
iptables-persistent iptables-persistent/autosave_v6 boolean true
EOF
    apt-get install -y -qq iptables-persistent netfilter-persistent >/dev/null 2>&1 || true
    edit_iptables
    netfilter-persistent save >/dev/null 2>&1 || true
    gum style --foreground 42 "✓ Firewall configured via iptables"
  else
    gum style --foreground 214 "Warning: neither nftables nor iptables is usable on this host; skipping firewall setup."
  fi
}

if [[ "$configure_ssh_input" == "y" ]]; then
  add_user
  sshd_edit
  gum style \
    --border rounded \
    --border-foreground 214 \
    --padding "1 2" \
    "SSH user created (save these credentials now!):" \
    "SSH user: $SSH_USER" \
    "SSH password: $SSH_USER_PASS" \
    "SSH port: $SSH_PORT"
fi
setup_firewall

warp_install() {
  apt-get install -y -qq wireguard-tools
  if [ ! -f /etc/wireguard/wg0.conf ]; then
    WGCF_VER=$(curl -fsSL https://api.github.com/repos/ViRb3/wgcf/releases/latest | python3 -c "import json,sys; print(json.load(sys.stdin)['tag_name'].lstrip('v'))" 2>/dev/null || echo "2.3.1")
    curl -fsSL "https://github.com/ViRb3/wgcf/releases/download/v${WGCF_VER}/wgcf_${WGCF_VER}_linux_${ARCH}" -o /usr/local/bin/wgcf
    chmod +x /usr/local/bin/wgcf
    mkdir -p /etc/wireguard
    (
      cd /etc/wireguard
      wgcf register --accept-tos
      wgcf generate
      python3 - <<'PYEOF'
with open("/etc/wireguard/wgcf-profile.conf") as f:
    lines = [l for l in f if not l.startswith("DNS =")]
out = []
for l in lines:
    out.append(l)
    if l.strip() == "[Interface]":
        out.append("Table = 51820\n")
        out.append("PostUp = ip rule add oif %i lookup 51820; ip -6 rule add oif %i lookup 51820 || true\n")
        out.append("PostDown = ip rule del oif %i lookup 51820 || true; ip -6 rule del oif %i lookup 51820 || true\n")
with open("/etc/wireguard/wg0.conf", "w") as f:
    f.writelines(out)
PYEOF
    )
    chmod 600 /etc/wireguard/wg0.conf /etc/wireguard/wgcf-account.toml /etc/wireguard/wgcf-profile.conf 2>/dev/null || true
  fi
  systemctl enable --now wg-quick@wg0

  if [[ "$INSTALL_MODE" == "xray" ]]; then
    yq eval '.outbounds += [{"tag": "native-warp", "protocol": "freedom", "streamSettings": {"sockopt": {"interface": "wg0"}}}]' -i /opt/xray-vps-setup/xray/config.json
    yq eval '.routing.rules += [{"domain": ["geosite:category-ru", "regexp:.*\\.xn--$", "regexp:.*\\.ru$", "regexp:.*\\.su$", "geosite:category-ip-geo-detect", "geosite:tiktok", "geosite:wikidot"], "outboundTag": "native-warp"}]' -i /opt/xray-vps-setup/xray/config.json
  fi
}

warp_enabled="false"
if [[ "$configure_warp_input" == "y" ]]; then
  export -f warp_install
  gum spin --show-error --spinner dot --title "Installing and connecting WARP (wgcf wg0)..." -- bash -c "warp_install" || true
  warp_enabled="true"
fi

if ! docker info >/dev/null 2>&1; then
  systemctl start docker >/dev/null 2>&1 || true
fi

if [[ "$INSTALL_MODE" == "remnawave-node" ]]; then
  export NODE_IP=$(hostname -I | awk '{print $1}')
  export NODE_NAME=$(hostname)

  TMP_XRAY_PID=""
  cleanup_tmp_xray() {
    if [[ -n "${TMP_XRAY_PID:-}" ]]; then
      kill "$TMP_XRAY_PID" >/dev/null 2>&1 || true
      wait "$TMP_XRAY_PID" >/dev/null 2>&1 || true
    fi
    rm -f /opt/xray-vps-setup/xray-client.json
  }
  trap cleanup_tmp_xray EXIT

  /opt/xray-vps-setup/bin/xray run -c /opt/xray-vps-setup/xray-client.json >/dev/null 2>&1 &
  TMP_XRAY_PID=$!

  XRAY_HTTP_PROXY="http://127.0.0.1:10808" \
  PANEL_API_TOKEN="$PANEL_API_TOKEN" \
  VLESS_DOMAIN="$VLESS_DOMAIN" \
  VLESS_XHTTP_PATH="$VLESS_XHTTP_PATH" \
  ENABLE_WARP="$warp_enabled" \
  NODE_NAME="$NODE_NAME" \
  NODE_IP="$NODE_IP" \
  ENV_FILE="/opt/xray-vps-setup/.env" \
  PANEL_SERVER_HOST="$PANEL_SERVER_HOST" \
  PANEL_SERVER_PORT="$PANEL_SERVER_PORT" \
  PANEL_VLESS_UUID="$PANEL_VLESS_UUID" \
  PANEL_XHTTP_PATH="$PANEL_XHTTP_PATH" \
  gum spin --show-error --spinner dot --title "Registering node with panel via temporary Xray tunnel..." -- \
    python3 /opt/xray-vps-setup/remnawave-node-bootstrap.py >/dev/null

  cleanup_tmp_xray
  trap - EXIT
fi

issue_tls_cert() {
  apt-get install -y -qq socat
  export HOME=/root
  if [[ ! -f /root/.acme.sh/acme.sh ]]; then
    if [[ -n "${ACME_EMAIL:-}" ]]; then
      curl -fsSL https://get.acme.sh | sh -s email="$ACME_EMAIL"
    else
      curl -fsSL https://get.acme.sh | sh
    fi
  fi
  if [[ -z "${ACME_EMAIL:-}" ]]; then
    sed -i '/^ACCOUNT_EMAIL=/d' /root/.acme.sh/account.conf 2>/dev/null || true
  fi

  local challenge_args=(--standalone)
  if ss -tln 2>/dev/null | grep -qE ':80\s'; then
    challenge_args=(-w /opt/xray-vps-setup/acme-webroot)
  fi

  local rc=0
  if [[ "$USE_IP_CERT" == "1" ]]; then
    /root/.acme.sh/acme.sh --issue \
      -d "$VLESS_DOMAIN" \
      "${challenge_args[@]}" \
      --server letsencrypt \
      --certificate-profile shortlived \
      --keylength ec-384 \
      --days 3 || rc=$?
  else
    /root/.acme.sh/acme.sh --issue \
      -d "$VLESS_DOMAIN" \
      "${challenge_args[@]}" \
      --server letsencrypt \
      --keylength ec-384 || rc=$?
  fi
  if [[ "$rc" -ne 0 && "$rc" -ne 2 ]]; then
    return "$rc"
  fi

  /root/.acme.sh/acme.sh --install-cert \
    -d "$VLESS_DOMAIN" \
    --ecc \
    --cert-file /opt/xray-vps-setup/ssl/cert.crt \
    --key-file /opt/xray-vps-setup/ssl/key.key \
    --fullchain-file /opt/xray-vps-setup/ssl/fullchain.crt \
    --reloadcmd "chmod 644 /opt/xray-vps-setup/ssl/fullchain.crt /opt/xray-vps-setup/ssl/cert.crt; chmod 600 /opt/xray-vps-setup/ssl/key.key; docker restart remnanode xray >/dev/null 2>&1 || true"

  local acme_conf="/root/.acme.sh/${VLESS_DOMAIN}_ecc/${VLESS_DOMAIN}.conf"
  if [[ -f "$acme_conf" ]]; then
    sed -i "s|^Le_Webroot=.*|Le_Webroot='/opt/xray-vps-setup/acme-webroot'|" "$acme_conf"
  fi
}

export -f issue_tls_cert
gum spin --show-error --spinner dot --title "Issuing Let's Encrypt TLS certificate via acme.sh..." -- \
  bash -c "issue_tls_cert"

gum spin --show-error --spinner dot --title "Starting Docker containers..." -- \
  docker compose -f /opt/xray-vps-setup/docker-compose.yml up -d

if [[ "$INSTALL_MODE" == "remnawave" ]]; then
  BOOTSTRAP_FILE=$(mktemp)
  trap 'rm -f "$BOOTSTRAP_FILE"' EXIT
  export PANEL_URL="http://127.0.0.1:3000"
  export PANEL_ADMIN_USER="admin"
  export PANEL_ADMIN_PASS="$REMNAWAVE_ADMIN_PASS"
  export VLESS_XHTTP_PATH
  export VLESS_DOMAIN
  export ENABLE_WARP="$warp_enabled"
  export ENV_FILE="/opt/xray-vps-setup/.env"
  export SUBPAGE_ENV_FILE="/opt/xray-vps-setup/subpage.env"
  gum spin --show-error --spinner dot --title "Bootstrapping Remnawave panel, node and Orion sub-page..." -- \
    sh -c 'exec python3 /opt/xray-vps-setup/remnawave-bootstrap.py > "$1"' _ "$BOOTSTRAP_FILE"
  BOOTSTRAP_OUT=$(cat "$BOOTSTRAP_FILE")
  rm -f "$BOOTSTRAP_FILE"
  trap - EXIT

  gum spin --show-error --spinner dot --title "Restarting RemnaNode & Subscription Page..." -- \
    docker compose -f /opt/xray-vps-setup/docker-compose.yml up -d --force-recreate remnanode remnawave-subscription-page

  VLESS_URI=$(echo "$BOOTSTRAP_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['vless_uri'])")
  VLESS_TCP_URI=$(echo "$BOOTSTRAP_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['vless_tcp_uri'])")
  ADMIN_VLESS_UUID=$(echo "$BOOTSTRAP_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['admin_vless_uuid'])")
  SUB_URL=$(echo "$BOOTSTRAP_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['subscription_url'])")
  NODE_JOIN_TOKEN=$(echo "$BOOTSTRAP_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['node_join_token'])")

  clear 2>/dev/null || true
  gum style \
    --border rounded \
    --border-foreground 42 \
    --padding "1 2" \
    "Remnawave Panel + Node + Orion installed!" \
    "" \
    "Panel URL (via admin VPN only): http://panel.internal" \
    "Panel User: admin" \
    "Panel Password: $REMNAWAVE_ADMIN_PASS"

  echo ""
  gum style --foreground 42 --bold "Admin Subscription URL (Orion):"
  echo "$SUB_URL"
  echo ""
  gum style --foreground 42 --bold "Admin VLESS XHTTP TLS URI (port 443):"
  echo "$VLESS_URI"
  echo ""
  gum style --foreground 42 --bold "Admin VLESS TCP TLS URI (port 443):"
  echo "$VLESS_TCP_URI"
  echo ""
  save_singbox_smux_json "$VLESS_DOMAIN" "$ADMIN_VLESS_UUID"
  gum style --foreground 42 --bold "sing-box outbound JSON with SMUX (for podkop) saved to /opt/xray-vps-setup/sing-box-smux.json:"
  echo "cat /opt/xray-vps-setup/sing-box-smux.json"
  echo ""
  gum style --foreground 42 --bold "Script Node Join Token (paste ONLY into vps-setup.sh on new nodes, NOT into RemnaNode SECRET_KEY):"
  echo "$NODE_JOIN_TOKEN"
  echo ""
elif [[ "$INSTALL_MODE" == "remnawave-node" ]]; then
  save_singbox_smux_json "$VLESS_DOMAIN" "$PANEL_VLESS_UUID"
  clear 2>/dev/null || true
  gum style \
    --border rounded \
    --border-foreground 42 \
    --padding "1 2" \
    "Remnawave Node installed and registered!" \
    "" \
    "Node Name: $NODE_NAME" \
    "Node Domain: $VLESS_DOMAIN" \
    "Node IP: $NODE_IP" \
    "Port 2222 restricted to panel IP: $PANEL_IP" \
    "XHTTP Path: $VLESS_XHTTP_PATH"
  echo ""
  gum style --foreground 42 --bold "sing-box outbound JSON with SMUX (for podkop) saved to /opt/xray-vps-setup/sing-box-smux.json:"
  echo "cat /opt/xray-vps-setup/sing-box-smux.json"
  echo ""
else
  VLESS_URI="vless://${XRAY_UUID}@${VLESS_DOMAIN}:443?type=xhttp&security=tls&path=${VLESS_XHTTP_PATH}&extra=%7B%22xmux%22%3A%7B%22maxConnections%22%3A4%7D%7D#admin"
  VLESS_TCP_URI="vless://${XRAY_UUID}@${VLESS_DOMAIN}:443?type=tcp&security=tls#admin-tcp"
  save_singbox_smux_json "$VLESS_DOMAIN" "$XRAY_UUID"

  clear 2>/dev/null || true
  gum style \
    --border rounded \
    --border-foreground 42 \
    --padding "1 2" \
    "Xray VLESS TCP TLS + XHTTP TLS (port 443) installed!" \
    "" \
    "UUID: $XRAY_UUID" \
    "XHTTP Path: $VLESS_XHTTP_PATH"
  echo ""
  gum style --foreground 42 --bold "VLESS XHTTP TLS URI:"
  echo "$VLESS_URI"
  echo ""
  gum style --foreground 42 --bold "VLESS TCP TLS URI:"
  echo "$VLESS_TCP_URI"
  echo ""
  gum style --foreground 42 --bold "sing-box outbound JSON with SMUX (for podkop) saved to /opt/xray-vps-setup/sing-box-smux.json:"
  echo "cat /opt/xray-vps-setup/sing-box-smux.json"
  echo ""
fi

if [[ -n "${TMUX:-}" ]]; then
  gum style --foreground 245 \
    "tmux controls: scroll = Ctrl+B then [ (arrows/PgUp/PgDn, q to exit scroll) | detach = Ctrl+B then d | close = exit"
  echo ""
fi

set +e

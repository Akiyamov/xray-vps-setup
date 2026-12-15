<h1 align="center">VLESS XHTTP + Angie (чистый Xray в Docker)</h1>

### Что потребуется:
- VPS (Ubuntu / Debian)
- Свой домен (A-запись направлена на IP сервера)

## Настройка сервера

### Настройка SSH

На своем ПК (Linux / macOS / Windows PowerShell) сгенерируйте ключ:
```bash
ssh-keygen -t ed25519
```
Перекиньте публичную часть ключа на VPS.  
На Linux:
```bash
ssh-copy-id -i ~/.ssh/id_ed25519.pub ваш_пользователь@ваша_vps
```
На Windows (PowerShell):
```powershell
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh ваш_пользователь@ваша_vps "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
```

**Далее все делается на VPS.**  
Если вы заходите под `root`, сначала создайте обычного пользователя с `sudo` и перекиньте ключ ему (иначе `PermitRootLogin no` заблокирует вам вход!):
```bash
useradd -m -s /bin/bash -G sudo myuser && passwd myuser
```

Отключим вход по паролю и под `root`:
```bash
nano /etc/ssh/sshd_config.d/00-disable-password.conf
```
Вставляем:
```conf
PasswordAuthentication no
PermitRootLogin no
```
Перезапускаем SSH:
```bash
systemctl restart ssh
```

### Настройка iptables
Оставляем открытыми только SSH (22), 80 и 443:
```bash
apt-get update && apt-get install -y iptables-persistent
iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp -m tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -P INPUT DROP
netfilter-persistent save
```

### Включение BBR
```bash
echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf
echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf
sysctl -p
```

## Создание прокси

### Установка Docker и утилит
```bash
apt-get update && apt-get install -y gettext-base curl wget
bash <(wget -qO- https://get.docker.com)
```

### Подготовка переменных
Создайте рабочую папку и задайте переменные (подставьте свой домен):
```bash
mkdir -p /opt/xray-vps-setup/xray /opt/xray-vps-setup/site

export VLESS_DOMAIN="example.com"
export XRAY_UUID=$(cat /proc/sys/kernel/random/uuid)
export VLESS_XHTTP_PATH="/$(openssl rand -hex 8)"
export VLESS_XHTTP_UPSTREAM="127.0.0.1:4111"
```

### Сайт-заглушка
Сгенерируем уникальный статический сайт (чтобы не светиться одинаковым хешем в сканерах):
```bash
wget -qO /opt/xray-vps-setup/generate-site.py https://raw.githubusercontent.com/Akiyamov/xray-vps-setup/refs/heads/feat/remnawave/templates_for_script/generate-site.py
python3 /opt/xray-vps-setup/generate-site.py /opt/xray-vps-setup/site
```

### Конфигурация Docker Compose
Создайте `/opt/xray-vps-setup/docker-compose.yml`:
```yaml
services:
  angie:
    image: docker.angie.software/angie:minimal
    container_name: angie
    restart: always
    network_mode: host
    volumes:
      - angie-data:/var/lib/angie
      - ./angie.conf:/etc/angie/angie.conf:ro
      - ./site:/usr/share/angie/html:ro
  xray:
    image: ghcr.io/xtls/xray-core:latest
    container_name: xray
    restart: always
    network_mode: host
    user: root
    volumes:
      - ./xray:/etc/xray
    entrypoint: ["xray", "-config", "/etc/xray/config.json"]

volumes:
  angie-data:
    driver: local
    external: false
    name: angie-data
```

### Конфигурация Angie
Angie слушает 80/443, сам получает ACME-сертификат, проксирует XHTTP на локальный Xray (`127.0.0.1:4111`), а всё остальное отдает из `/usr/share/angie/html`:
```bash
wget -qO- https://raw.githubusercontent.com/Akiyamov/xray-vps-setup/refs/heads/feat/remnawave/templates_for_script/angie \
  | envsubst '$VLESS_DOMAIN $VLESS_XHTTP_PATH $VLESS_XHTTP_UPSTREAM' > /opt/xray-vps-setup/angie.conf
```

### Конфигурация Xray
Создайте `/opt/xray-vps-setup/xray/config.json` (подставьте свои `$XRAY_UUID` и `$VLESS_XHTTP_PATH`):
```bash
cat <<EOF > /opt/xray-vps-setup/xray/config.json
{
  "log": {
    "loglevel": "info"
  },
  "inbounds": [
    {
      "tag": "VLESS XHTTP",
      "port": 4111,
      "listen": "127.0.0.1",
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "$XRAY_UUID",
            "email": "admin"
          }
        ],
        "decryption": "none"
      },
      "sniffing": {
        "enabled": true,
        "routeOnly": true,
        "destOverride": ["http", "tls"]
      },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": {
          "path": "$VLESS_XHTTP_PATH"
        }
      }
    }
  ],
  "outbounds": [
    { "tag": "DIRECT", "protocol": "freedom" },
    { "tag": "BLOCK", "protocol": "blackhole" }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      { "protocol": ["bittorrent"], "outboundTag": "BLOCK" },
      { "ip": ["geoip:private"], "outboundTag": "BLOCK" }
    ]
  }
}
EOF
```

### Запуск
```bash
docker compose -f /opt/xray-vps-setup/docker-compose.yml up -d
```

Ваша ссылка для подключения:
```bash
echo "vless://${XRAY_UUID}@${VLESS_DOMAIN}:443?type=xhttp&security=tls&path=${VLESS_XHTTP_PATH}#xray"
```

## Настройка WARP (через wgcf)

Вместо `warp-cli` используем нативный WireGuard-интерфейс `wg0` в отдельной таблице маршрутизации `51820`:
```bash
apt-get install -y wireguard-tools
ARCH=$(dpkg --print-architecture)
WGCF_VER=$(curl -fsSL https://api.github.com/repos/ViRb3/wgcf/releases/latest | python3 -c "import json,sys; print(json.load(sys.stdin)['tag_name'].lstrip('v'))")
curl -fsSL "https://github.com/ViRb3/wgcf/releases/download/v${WGCF_VER}/wgcf_${WGCF_VER}_linux_${ARCH}" -o /usr/local/bin/wgcf
chmod +x /usr/local/bin/wgcf

mkdir -p /etc/wireguard && cd /etc/wireguard
wgcf register --accept-tos
wgcf generate
```
Уберите строку `DNS = ...` из `wgcf-profile.conf` и добавьте в секцию `[Interface]` изолированную таблицу маршрутизации:
```ini
Table = 51820
PostUp = ip rule add oif %i lookup 51820; ip -6 rule add oif %i lookup 51820 || true
PostDown = ip rule del oif %i lookup 51820 || true; ip -6 rule del oif %i lookup 51820 || true
```
Сохраните в `/etc/wireguard/wg0.conf`, выставьте `chmod 600 /etc/wireguard/wg0.conf` и включите интерфейс:
```bash
systemctl enable --now wg-quick@wg0
```

Установите `yq`, добавьте `native-warp` в `/opt/xray-vps-setup/xray/config.json` и перезапустите контейнеры:
```bash
ARCH=$(dpkg --print-architecture)
wget -q "https://github.com/mikefarah/yq/releases/latest/download/yq_linux_${ARCH}" -O /usr/bin/yq && chmod +x /usr/bin/yq
yq eval '.outbounds += [{"tag": "native-warp", "protocol": "freedom", "streamSettings": {"sockopt": {"interface": "wg0"}}}]' -i /opt/xray-vps-setup/xray/config.json
yq eval '.routing.rules += [{"domain": ["geosite:category-ru", "regexp:.*\\.xn--$", "regexp:.*\\.ru$", "regexp:.*\\.su$", "geosite:category-ip-geo-detect", "geosite:tiktok", "geosite:wikidot"], "outboundTag": "native-warp"}]' -i /opt/xray-vps-setup/xray/config.json
docker compose -f /opt/xray-vps-setup/docker-compose.yml down && docker compose -f /opt/xray-vps-setup/docker-compose.yml up -d
```

#
Если есть что поправить или дополнить — делайте PR или пишите в [тг](https://t.me/Akiyamov).

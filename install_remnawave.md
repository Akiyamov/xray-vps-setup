<h1 align="center">VLESS XHTTP + Angie + Remnawave в Docker</h1>

### Что потребуется:
- VPS (Ubuntu / Debian)
- Свой домен (A-запись направлена на IP сервера)

## Настройка сервера

Настройка SSH, `iptables` (порты 22, 80, 443) и BBR полностью аналогична [гайду для чистого Xray](install_xray.md#настройка-сервера).

## Установка Remnawave (панель + нода)

### Установка Docker
```bash
bash <(wget -qO- https://get.docker.com)
```

### Подготовка данных
Создайте рабочие папки:
```bash
mkdir -p /opt/xray-vps-setup/site /opt/xray-vps-setup/orion
```

Сгенерируйте значения, которые понадобятся в конфигах:
- **VLESS_DOMAIN**: ваш домен (для IDN — только в punycode).
- **VLESS_XHTTP_PATH**: `openssl rand -hex 8` (в конфигах с `/` в начале, например `/a1b2c3d4e5f67890`).
- **SUB_PATH**: `openssl rand -hex 8` (путь для страницы подписки).
- **REMNAWAVE_DB_PASS**: `tr -dc A-Za-z0-9 </dev/urandom | head -c 24; echo`
- **REMNAWAVE_APP_SECRET**: `openssl rand -hex 32`
- **REMNAWAVE_WEBHOOK_SECRET**: `openssl rand -hex 32`

### Файлы `.env` и `subpage.env`
Создайте `/opt/xray-vps-setup/.env` и подставьте свои значения:
```conf
### APP ###
APP_PORT=3000
METRICS_PORT=3001
API_INSTANCES=1

### DATABASE ###
POSTGRES_USER=postgres
POSTGRES_PASSWORD=REMNAWAVE_DB_PASS
POSTGRES_DB=postgres
DATABASE_URL="postgresql://postgres:REMNAWAVE_DB_PASS@remnawave-db:5432/postgres"

### REDIS ###
REDIS_SOCKET=/var/run/valkey/valkey.sock

### SECRETS ###
APP_SECRET=REMNAWAVE_APP_SECRET
WEBHOOK_SECRET_HEADER=REMNAWAVE_WEBHOOK_SECRET

### DOMAINS ###
PANEL_DOMAIN=panel.internal
FRONT_END_DOMAIN=*
SUB_PUBLIC_DOMAIN=VLESS_DOMAIN/SUB_PATH

### NOTIFICATIONS / METRICS ###
IS_TELEGRAM_NOTIFICATIONS_ENABLED=false
METRICS_USER=admin
METRICS_PASS=admin
WEBHOOK_ENABLED=false
SERVICE_SNI_VERIFICATION=false

### NODE ###
NODE_PORT=2222
NODE_SECRET_KEY=
```
`NODE_SECRET_KEY` пока оставляем пустым — заполним после первого запуска панели.

Создайте `/opt/xray-vps-setup/subpage.env`:
```conf
APP_PORT=3010
REMNAWAVE_PANEL_URL=http://remnawave:3000
REMNAWAVE_API_TOKEN=
CUSTOM_SUB_PREFIX=SUB_PATH
TRUST_PROXY=1
```
`REMNAWAVE_API_TOKEN` тоже заполним из панели чуть позже.

### Docker Compose
Создайте `/opt/xray-vps-setup/docker-compose.yml`:
<details>
<summary>docker-compose.yml</summary>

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

  remnawave:
    image: remnawave/backend:3
    container_name: remnawave
    hostname: remnawave
    restart: always
    env_file:
      - ./.env
    networks:
      - remnawave-network
    extra_hosts:
      - "host.docker.internal:host-gateway"
    volumes:
      - valkey-socket:/var/run/valkey
    ports:
      - "127.0.0.1:3000:${APP_PORT:-3000}"
    healthcheck:
      test: ["CMD-SHELL", "curl -f http://localhost:${METRICS_PORT:-3001}/health"]
      interval: 10s
      timeout: 5s
      retries: 12
      start_period: 90s
    depends_on:
      remnawave-db:
        condition: service_healthy
      remnawave-redis:
        condition: service_healthy

  remnawave-db:
    image: postgres:18.4
    container_name: remnawave-db
    hostname: remnawave-db
    restart: always
    shm_size: 512mb
    env_file:
      - ./.env
    environment:
      - POSTGRES_USER=${POSTGRES_USER}
      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
      - POSTGRES_DB=${POSTGRES_DB}
      - TZ=UTC
    networks:
      - remnawave-network
    volumes:
      - remnawave-db-data:/var/lib/postgresql
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U $${POSTGRES_USER} -d $${POSTGRES_DB}"]
      interval: 3s
      timeout: 10s
      retries: 5

  remnawave-redis:
    image: valkey/valkey:9-alpine
    container_name: remnawave-redis
    hostname: remnawave-redis
    restart: always
    networks:
      - remnawave-network
    volumes:
      - valkey-socket:/var/run/valkey
    command: >
      valkey-server
      --save ""
      --appendonly no
      --maxmemory-policy noeviction
      --loglevel warning
      --unixsocket /var/run/valkey/valkey.sock
      --unixsocketperm 777
      --port 0
    healthcheck:
      test: ["CMD", "valkey-cli", "-s", "/var/run/valkey/valkey.sock", "ping"]
      interval: 3s
      timeout: 3s
      retries: 5

  remnanode:
    image: remnawave/node:latest
    container_name: remnanode
    hostname: remnanode
    restart: always
    network_mode: host
    cap_add:
      - NET_ADMIN
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    env_file:
      - ./.env
    environment:
      - NODE_PORT=2222
      - SECRET_KEY=${NODE_SECRET_KEY}

  remnawave-subscription-page:
    image: remnawave/subscription-page:latest
    container_name: remnawave-subscription-page
    hostname: remnawave-subscription-page
    restart: always
    env_file:
      - ./subpage.env
    networks:
      - remnawave-network
    ports:
      - "127.0.0.1:3010:3010"
    volumes:
      - ./orion/index.html:/opt/app/frontend/index.html:ro
    depends_on:
      remnawave:
        condition: service_healthy

networks:
  remnawave-network:
    driver: bridge

volumes:
  angie-data:
    driver: local
    external: false
    name: angie-data
  remnawave-db-data:
    driver: local
    external: false
    name: remnawave-db-data
  valkey-socket:
    driver: local
    external: false
    name: valkey-socket
```

</details>

### Конфигурация Angie
Создайте `/opt/xray-vps-setup/angie.conf` и замените `VLESS_DOMAIN`, `VLESS_XHTTP_PATH` и `SUB_PATH` на свои:
<details>
<summary>angie.conf</summary>

```nginx
user angie;
worker_processes auto;

error_log /var/lib/angie/error.log notice;

events {
    worker_connections 1024;
}

http {
    server_tokens off;
    log_format main '[$time_local] $remote_addr "$http_referer" "$http_user_agent"';
    access_log /var/lib/angie/access.log main;

    map $http_upgrade $connection_upgrade {
        default upgrade;
        ""      close;
    }

    resolver 1.1.1.1;
    acme_client vless https://acme-v02.api.letsencrypt.org/directory;
    ssl_ecdh_curve X25519:P-256:P-384;

    server {
        listen 80;
        listen [::]:80;
        return 301 https://VLESS_DOMAIN$request_uri;
    }

    server {
        listen                  443 ssl default_server;
        listen                  [::]:443 ssl default_server;
        ssl_reject_handshake    on;
        ssl_protocols           TLSv1.2 TLSv1.3;
    }

    server {
        listen                  443 ssl;
        listen                  [::]:443 ssl;
        http2                   on;

        server_name             VLESS_DOMAIN;

        acme vless;
        ssl_certificate         $acme_cert_vless;
        ssl_certificate_key     $acme_cert_key_vless;

        ssl_protocols           TLSv1.2 TLSv1.3;
        ssl_ciphers             ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305;
        ssl_prefer_server_ciphers on;

        ssl_stapling            on;
        ssl_stapling_verify     on;
        resolver                1.1.1.1 valid=60s;
        resolver_timeout        2s;

        # XHTTP трафик -> Xray (VLESS_XHTTP_PATH уже со слэшем в начале, например /a1b2c3d4e5f67890)
        location VLESS_XHTTP_PATH {
            proxy_pass               http://127.0.0.1:4111;
            proxy_http_version       1.1;
            proxy_set_header         Host              $host;
            proxy_set_header         X-Real-IP         $remote_addr;
            proxy_set_header         Upgrade           $http_upgrade;
            proxy_set_header         Connection        $connection_upgrade;
            proxy_buffering          off;
            proxy_request_buffering  off;
            proxy_cache              off;
            proxy_read_timeout       300s;
            proxy_send_timeout       300s;
        }

        # Страница подписки по случайному пути
        location ~ ^/SUB_PATH(/.*)?$ {
            proxy_pass               http://127.0.0.1:3010;
            proxy_http_version       1.1;
            proxy_set_header         Host              $host;
            proxy_set_header         X-Real-IP         $remote_addr;
            proxy_set_header         X-Forwarded-For   $remote_addr;
            proxy_set_header         X-Forwarded-Proto https;
        }

        location /assets/ {
            proxy_pass               http://127.0.0.1:3010;
            proxy_http_version       1.1;
            proxy_set_header         Host              $host;
        }

        # Сайт-заглушка
        location / {
            root /usr/share/angie/html;
            index index.html;
        }
    }

    # Внутренний прокси для панели (доступен только через Xray outbound PANEL)
    server {
        listen 127.0.0.1:8080;
        server_name panel.internal;

        location / {
            proxy_pass               http://127.0.0.1:3000;
            proxy_http_version       1.1;
            proxy_set_header         Host              $host;
            proxy_set_header         X-Real-IP         $remote_addr;
            proxy_set_header         X-Forwarded-For   $remote_addr;
            proxy_set_header         X-Forwarded-Proto http;
            proxy_set_header         Upgrade           $http_upgrade;
            proxy_set_header         Connection        $connection_upgrade;

            proxy_hide_header        Content-Security-Policy;
            proxy_hide_header        Strict-Transport-Security;
        }
    }
}
```

</details>

### Сайт-заглушка и тема Orion
Положите любой свой статический `index.html` в `/opt/xray-vps-setup/site/index.html` (или сгенерируйте уникальный через `generate-site.py` из репозитория) и скачайте [Orion](https://github.com/legiz-ru/Orion) для страницы подписки:
```bash
curl -fsSL "https://raw.githubusercontent.com/legiz-ru/Orion/main/index.html" -o /opt/xray-vps-setup/orion/index.html
```

### Первый запуск и настройка через веб-интерфейс
Поднимите стек:
```bash
docker compose -f /opt/xray-vps-setup/docker-compose.yml up -d
```

Панель слушает только на `127.0.0.1:3000`. Чтобы зайти в нее первый раз с ПК до настройки VPN, пробросьте порт по SSH:
```bash
ssh -L 3000:127.0.0.1:3000 ваш_пользователь@ваша_vps
```
Откройте в браузере `http://127.0.0.1:3000`, зарегистрируйте администратора и настройте панель:

1. **Профили конфигурации → Xray**:
   - В `inbounds` добавьте `VLESS XHTTP` (`listen: "127.0.0.1"`, `port: 4111`, `network: "xhttp"`, `path: "VLESS_XHTTP_PATH"` — со слэшем в начале).
   - В `outbounds` добавьте (помимо `DIRECT` и `BLOCK`):
     ```json
     { "tag": "DIRECT", "protocol": "freedom" },
     { "tag": "BLOCK", "protocol": "blackhole" },
     { "tag": "PANEL", "protocol": "freedom", "settings": { "redirect": "127.0.0.1:8080" } }
     ```
   - В `routing.rules` добавьте правила доступа к панели (Remnawave подставляет в `user` числовой ID пользователя из таблицы *Пользователи*; для первого созданного юзера `admin` это `1`):
     ```json
     { "user": ["1"], "domain": ["full:panel.internal"], "outboundTag": "PANEL" },
     { "domain": ["full:panel.internal"], "outboundTag": "BLOCK" },
     { "ip": ["geoip:private"], "outboundTag": "BLOCK" }
     ```
2. **Ноды → Создать ноду**:
   - Адрес `127.0.0.1`, порт `2222`, выберите свой конфиг-профиль.
   - Скопируйте выданный `SECRET_KEY`, вставьте его в `/opt/xray-vps-setup/.env` в `NODE_SECRET_KEY=` и пересоздайте контейнер ноды:
     ```bash
     docker compose -f /opt/xray-vps-setup/docker-compose.yml up -d --force-recreate remnanode
     ```
3. **Хосты → Создать хост**:
   - Адрес `VLESS_DOMAIN`, порт `443`, TLS, транспорт `xhttp`, в дополнительных параметрах `xmux` укажите `maxConnections: 4`.
4. **Пользователи**:
   - Создайте пользователя `admin` (убедитесь, что его числовой ID совпадает с тем, что указан в `routing.rules`).
5. **Токен для страницы подписки**:
   - В настройках панели выпустите API-токен (достаточно прав на чтение пользователей/подписок), вставьте его в `/opt/xray-vps-setup/subpage.env` в `REMNAWAVE_API_TOKEN=` и пересоздайте `remnawave-subscription-page`:
     ```bash
     docker compose -f /opt/xray-vps-setup/docker-compose.yml up -d --force-recreate remnawave-subscription-page
     ```

После этого SSH-туннель на порт `3000` больше не нужен — подключаетесь к VPN под `admin` и открываете панель по `http://panel.internal`.

## Подключение дополнительной ноды

На новом сервере настраиваете SSH, `iptables` (порты 22, 80, 443) и BBR, ставите Docker, а порт `2222` закрываете строго на IP панели:
```bash
iptables -A INPUT -p tcp -s <PANEL_IP> --dport 2222 -j ACCEPT
iptables -A INPUT -p tcp --dport 2222 -j DROP
netfilter-persistent save
```

Создайте `/opt/xray-vps-setup/.env`:
```conf
NODE_PORT=2222
NODE_SECRET_KEY=КЛЮЧ_ИЗ_ПАНЕЛИ
```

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

  remnanode:
    image: remnawave/node:latest
    container_name: remnanode
    hostname: remnanode
    restart: always
    network_mode: host
    cap_add:
      - NET_ADMIN
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    env_file:
      - ./.env
    environment:
      - NODE_PORT=2222
      - SECRET_KEY=${NODE_SECRET_KEY}

volumes:
  angie-data:
    driver: local
    external: false
    name: angie-data
```

Положите `angie.conf` (как в [инструкции для чистого Xray](install_xray.md#конфигурация-angie), с `proxy_pass http://127.0.0.1:4111` и сайтом-заглушкой в `/opt/xray-vps-setup/site/index.html`) и запустите:
```bash
docker compose -f /opt/xray-vps-setup/docker-compose.yml up -d
```
Остается добавить ноду (IP нового сервера, порт `2222`) и хост в веб-интерфейсе панели.

## Настройка WARP (через wgcf)

> [!NOTE]
> В Remnawave конфиг Xray хранится в базе панели, поэтому файл `/opt/xray-vps-setup/xray/config.json` на сервере создавать не нужно (и `yq` из гайда для чистого Xray тут не используется) — правки вносятся прямо в веб-интерфейсе панели.

1. Установите `wgcf` и поднимите интерфейс `wg0` на сервере (на той ноде, с которой нужен выход через WARP):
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
Уберите строку `DNS = ...` из `/etc/wireguard/wgcf-profile.conf` и добавьте в секцию `[Interface]`:
```ini
Table = 51820
PostUp = ip rule add oif %i lookup 51820; ip -6 rule add oif %i lookup 51820 || true
PostDown = ip rule del oif %i lookup 51820 || true; ip -6 rule del oif %i lookup 51820 || true
```
Сохраните в `/etc/wireguard/wg0.conf`, выставьте права и включите:
```bash
chmod 600 /etc/wireguard/wg0.conf
systemctl enable --now wg-quick@wg0
```

2. Откройте панель Remnawave → **Профили конфигурации** → ваш профиль Xray и добавьте:
   - В `outbounds`:
     ```json
     {
       "tag": "native-warp",
       "protocol": "freedom",
       "streamSettings": {
         "sockopt": {
           "interface": "wg0"
         }
       }
     }
     ```
   - В `routing.rules`:
     ```json
     {
       "domain": [
         "geosite:category-ru",
         "regexp:.*\\.xn--$",
         "regexp:.*\\.ru$",
         "regexp:.*\\.su$",
         "geosite:category-ip-geo-detect",
         "geosite:tiktok",
         "geosite:wikidot"
       ],
       "outboundTag": "native-warp"
     }
     ```
   Сохраните профиль в панели — нода применит его автоматически.

#
Если есть что поправить или дополнить — делайте PR или пишите в [тг](https://t.me/Akiyamov).

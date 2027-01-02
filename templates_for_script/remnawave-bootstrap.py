#!/usr/bin/env python3
"""Bootstrap Remnawave panel, local node, Xray VLESS XHTTP profile, and admin-only panel routing."""

import base64
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request

PANEL_URL = os.environ.get("PANEL_URL", "http://127.0.0.1:3000").rstrip("/")
ADMIN_USER = os.environ.get("PANEL_ADMIN_USER", "admin")
ADMIN_PASS = os.environ["PANEL_ADMIN_PASS"]
VLESS_XHTTP_PATH = os.environ.get("VLESS_XHTTP_PATH", "/10dce81bc58129e0")
VLESS_DOMAIN = os.environ.get("VLESS_DOMAIN", "example.com")
ENABLE_WARP = os.environ.get("ENABLE_WARP", "false").lower() == "true"
NODE_ADDRESS = os.environ.get("NODE_ADDRESS", "host.docker.internal")
NODE_PORT = int(os.environ.get("NODE_PORT", "2222"))
ENV_FILE = os.environ.get("ENV_FILE", "/opt/xray-vps-setup/.env")
SUBPAGE_ENV_FILE = os.environ.get("SUBPAGE_ENV_FILE", "/opt/xray-vps-setup/subpage.env")

BASE_HEADERS = {
    "Host": "panel.internal",
    "X-Forwarded-Proto": "https",
    "X-Forwarded-For": "127.0.0.1",
    "x-remnawave-client-type": "browser",
    "Content-Type": "application/json",
}


def api(method, path, data=None, token=None):
    headers = dict(BASE_HEADERS)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(f"{PANEL_URL}{path}", data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def wait_for_panel(timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status, payload = api("GET", "/api/auth/status")
            if status == 200:
                return payload["response"]
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("Timed out waiting for Remnawave panel to become ready")


def update_env_var(env_path, key, value):
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    updated = []
    found = False
    for line in lines:
        if line.startswith(f"{key}="):
            updated.append(f"{key}={value}\n")
            found = True
        else:
            updated.append(line)
    if not found:
        updated.append(f"{key}={value}\n")
    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(updated)
    os.chmod(env_path, 0o600)


def main():
    auth_status = wait_for_panel()

    if auth_status.get("isRegisterAllowed"):
        status, reg = api("POST", "/api/auth/register", {"username": ADMIN_USER, "password": ADMIN_PASS})
        if status not in (200, 201):
            raise RuntimeError(f"Failed to register panel admin ({status}): {reg}")
        jwt = reg["response"]["accessToken"]
    else:
        status, login = api("POST", "/api/auth/login", {"username": ADMIN_USER, "password": ADMIN_PASS})
        if status != 200:
            raise RuntimeError(f"Failed to login panel admin ({status}): {login}")
        jwt = login["response"]["accessToken"]

    status, keygen = api("GET", "/api/keygen", token=jwt)
    if status != 200:
        raise RuntimeError(f"Failed to fetch node keygen ({status}): {keygen}")
    node_secret_key = keygen["response"]["pubKey"]
    update_env_var(ENV_FILE, "NODE_SECRET_KEY", node_secret_key)

    status, squads = api("GET", "/api/internal-squads", token=jwt)
    if status != 200 or not squads["response"]["internalSquads"]:
        raise RuntimeError(f"Failed to fetch internal squads ({status}): {squads}")
    squad_uuid = squads["response"]["internalSquads"][0]["uuid"]

    status, profiles = api("GET", "/api/config-profiles", token=jwt)
    if status != 200 or not profiles["response"]["configProfiles"]:
        raise RuntimeError(f"Failed to fetch config profiles ({status}): {profiles}")
    profile_uuid = profiles["response"]["configProfiles"][0]["uuid"]

    status, user_resp = api("GET", "/api/users/by-username/admin", token=jwt)
    if status == 200:
        user_data = user_resp["response"]
    else:
        status, user_resp = api(
            "POST",
            "/api/users",
            {
                "username": "admin",
                "status": "ACTIVE",
                "expireAt": "2099-12-31T23:59:59.000Z",
                "activeInternalSquads": [squad_uuid],
            },
            token=jwt,
        )
        if status not in (200, 201):
            raise RuntimeError(f"Failed to create admin user ({status}): {user_resp}")
        user_data = user_resp["response"]

    admin_xray_id = str(user_data["id"])
    admin_vless_uuid = user_data["vlessUuid"]

    outbounds = [
        {"tag": "DIRECT", "protocol": "freedom"},
        {"tag": "BLOCK", "protocol": "blackhole"},
        {
            "tag": "PANEL",
            "protocol": "freedom",
            "settings": {
                "redirect": "127.0.0.1:8080",
                "finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}],
            },
        },
    ]
    rules = [
        {"user": [admin_xray_id], "domain": ["full:panel.internal"], "outboundTag": "PANEL"},
        {"domain": ["full:panel.internal"], "outboundTag": "BLOCK"},
        {"ip": ["geoip:private"], "outboundTag": "BLOCK"},
    ]

    if ENABLE_WARP:
        outbounds.append(
            {
                "tag": "native-warp",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"interface": "wg0"}},
            }
        )
        rules.append(
            {
                "domain": [
                    "geosite:category-ru",
                    "regexp:.*\\.xn--$",
                    "regexp:.*\\.ru$",
                    "regexp:.*\\.su$",
                    "geosite:category-ip-geo-detect",
                    "geosite:tiktok",
                    "geosite:wikidot",
                ],
                "outboundTag": "native-warp",
            }
        )

    xray_config = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "VLESS TCP TLS",
                "port": 443,
                "listen": "0.0.0.0",
                "protocol": "vless",
                "settings": {
                    "clients": [],
                    "decryption": "none",
                    "flow": "",
                    "fallbacks": [
                        {"alpn": "h2", "dest": "127.0.0.1:8002", "xver": 1},
                        {"dest": "127.0.0.1:8001", "xver": 1},
                    ],
                },
                "sniffing": {"enabled": True, "routeOnly": True, "destOverride": ["http", "tls", "quic"]},
                "streamSettings": {
                    "network": "raw",
                    "security": "tls",
                    "tlsSettings": {
                        "alpn": ["h2", "http/1.1"],
                        "minVersion": "1.2",
                        "certificates": [
                            {"certificateFile": "/ssl/fullchain.crt", "keyFile": "/ssl/key.key"}
                        ],
                    },
                },
            },
            {
                "tag": "VLESS XHTTP",
                "port": 4111,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
                "sniffing": {"enabled": True, "routeOnly": True, "destOverride": ["http", "tls", "quic"]},
                "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": VLESS_XHTTP_PATH}},
            },
        ],
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }

    status, cp = api(
        "PATCH",
        "/api/config-profiles",
        {"uuid": profile_uuid, "config": xray_config},
        token=jwt,
    )
    if status != 200:
        raise RuntimeError(f"Failed to update config profile ({status}): {cp}")
    inbounds_by_tag = {i["tag"]: i["uuid"] for i in cp["response"]["inbounds"]}
    tcp_inbound_uuid = inbounds_by_tag["VLESS TCP TLS"]
    xhttp_inbound_uuid = inbounds_by_tag["VLESS XHTTP"]
    all_inbound_uuids = [tcp_inbound_uuid, xhttp_inbound_uuid]

    status, sq = api(
        "PATCH",
        "/api/internal-squads",
        {"uuid": squad_uuid, "inbounds": all_inbound_uuids},
        token=jwt,
    )
    if status != 200:
        raise RuntimeError(f"Failed to update internal squad ({status}): {sq}")

    status, nodes = api("GET", "/api/nodes", token=jwt)
    if status != 200:
        raise RuntimeError(f"Failed to list nodes ({status}): {nodes}")
    existing_nodes = nodes["response"] if isinstance(nodes["response"], list) else nodes["response"].get("nodes", [])
    if not any(n.get("name") == "local-node" for n in existing_nodes):
        status, node = api(
            "POST",
            "/api/nodes",
            {
                "name": "local-node",
                "address": NODE_ADDRESS,
                "port": NODE_PORT,
                "configProfile": {
                    "activeConfigProfileUuid": profile_uuid,
                    "activeInbounds": all_inbound_uuids,
                },
            },
            token=jwt,
        )
        if status not in (200, 201):
            raise RuntimeError(f"Failed to create local node ({status}): {node}")

    try:
        ipaddress.ip_address(VLESS_DOMAIN)
        host_sni = ""
    except ValueError:
        host_sni = VLESS_DOMAIN

    status, hosts = api("GET", "/api/hosts", token=jwt)
    if status == 200 and not hosts["response"]:
        api(
            "POST",
            "/api/hosts",
            {
                "inbound": {"configProfileUuid": profile_uuid, "configProfileInboundUuid": xhttp_inbound_uuid},
                "remark": "node-1 XHTTP",
                "address": VLESS_DOMAIN,
                "port": 443,
                "sni": host_sni,
                "path": VLESS_XHTTP_PATH,
                "securityLayer": "TLS",
                "xhttpExtraParams": {"xmux": {"maxConnections": 4}},
            },
            token=jwt,
        )
        api(
            "POST",
            "/api/hosts",
            {
                "inbound": {"configProfileUuid": profile_uuid, "configProfileInboundUuid": tcp_inbound_uuid},
                "remark": "node-1 TCP",
                "address": VLESS_DOMAIN,
                "port": 443,
                "sni": host_sni,
                "securityLayer": "TLS",
                "muxParams": {
                    "smux": {
                        "enabled": True,
                        "protocol": "smux",
                        "max-connections": 4,
                        "min-streams": 4,
                        "padding": True,
                    }
                },
            },
            token=jwt,
        )

    status, tok = api("POST", "/api/tokens", {"name": "node-setup", "expiresInDays": 365}, token=jwt)
    if status not in (200, 201):
        raise RuntimeError(f"Failed to create node-setup API token ({status}): {tok}")
    api_token = tok["response"]["token"]

    status, sub_tok = api("POST", "/api/tokens", {"name": "subscription-page", "expiresInDays": 365}, token=jwt)
    if status not in (200, 201):
        raise RuntimeError(f"Failed to create subscription-page API token ({status}): {sub_tok}")
    update_env_var(SUBPAGE_ENV_FILE, "REMNAWAVE_API_TOKEN", sub_tok["response"]["token"])

    vless_uri = (
        f"vless://{admin_vless_uuid}@{VLESS_DOMAIN}:443"
        f"?type=xhttp&security=tls&path={VLESS_XHTTP_PATH}"
        f"&extra=%7B%22xmux%22%3A%7B%22maxConnections%22%3A4%7D%7D#admin"
    )
    vless_tcp_uri = f"vless://{admin_vless_uuid}@{VLESS_DOMAIN}:443?type=tcp&security=tls#admin-tcp"
    node_join_token = base64.b64encode(
        json.dumps({"vless_uri": vless_uri, "api_token": api_token}, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    print(
        json.dumps(
            {
                "panel_url": "http://panel.internal",
                "panel_admin_user": ADMIN_USER,
                "panel_admin_pass": ADMIN_PASS,
                "api_token": api_token,
                "node_join_token": node_join_token,
                "xray_admin_id": admin_xray_id,
                "admin_vless_uuid": admin_vless_uuid,
                "vless_xhttp_path": VLESS_XHTTP_PATH,
                "vless_uri": vless_uri,
                "vless_tcp_uri": vless_tcp_uri,
                "subscription_url": user_data.get("subscriptionUrl", ""),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

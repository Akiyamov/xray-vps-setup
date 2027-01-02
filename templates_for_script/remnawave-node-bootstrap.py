#!/usr/bin/env python3
"""Register a standalone RemnaNode with an existing Remnawave panel via local Xray HTTP proxy."""

import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request

PANEL_URL = "http://panel.internal"
PROXY_URL = os.environ.get("XRAY_HTTP_PROXY", "http://127.0.0.1:10808")
API_TOKEN = os.environ["PANEL_API_TOKEN"]
VLESS_DOMAIN = os.environ["VLESS_DOMAIN"]
VLESS_XHTTP_PATH = os.environ["VLESS_XHTTP_PATH"]
ENABLE_WARP = os.environ.get("ENABLE_WARP", "false").lower() == "true"
NODE_NAME = os.environ.get("NODE_NAME", socket.gethostname())
NODE_IP = os.environ["NODE_IP"]
NODE_PORT = int(os.environ.get("NODE_PORT", "2222"))
ENV_FILE = os.environ.get("ENV_FILE", "/opt/xray-vps-setup/.env")
PANEL_SERVER_HOST = os.environ["PANEL_SERVER_HOST"]
PANEL_SERVER_PORT = int(os.environ.get("PANEL_SERVER_PORT", "443"))
PANEL_VLESS_UUID = os.environ["PANEL_VLESS_UUID"]
PANEL_XHTTP_PATH = os.environ["PANEL_XHTTP_PATH"]

OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": PROXY_URL, "https": PROXY_URL})
)


def api(method, path, data=None):
    headers = {
        "Host": "panel.internal",
        "Authorization": f"Bearer {API_TOKEN}",
        "Content-Type": "application/json",
    }
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(f"{PANEL_URL}{path}", data=body, headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def wait_for_proxy_panel(timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status, _ = api("GET", "/api/keygen")
            if status == 200:
                return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("Timed out reaching http://panel.internal through Xray proxy")


def update_env_secret(env_path, secret_key):
    with open(env_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    out = []
    found = False
    for line in lines:
        if line.startswith("NODE_SECRET_KEY="):
            out.append(f"NODE_SECRET_KEY={secret_key}\n")
            found = True
        else:
            out.append(line)
    if not found:
        out.append(f"NODE_SECRET_KEY={secret_key}\n")
    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(out)
    os.chmod(env_path, 0o600)


def main():
    wait_for_proxy_panel()

    status, keygen = api("GET", "/api/keygen")
    if status != 200:
        raise RuntimeError(f"Failed to fetch keygen ({status}): {keygen}")
    update_env_secret(ENV_FILE, keygen["response"]["pubKey"])

    status, admin_user = api("GET", "/api/users/by-username/admin")
    if status != 200:
        raise RuntimeError(f"Failed to fetch admin user ({status}): {admin_user}")
    admin_xray_id = str(admin_user["response"]["id"])

    try:
        ipaddress.ip_address(PANEL_SERVER_HOST)
        panel_sni = ""
    except ValueError:
        panel_sni = PANEL_SERVER_HOST

    outbounds = [
        {"tag": "DIRECT", "protocol": "freedom"},
        {"tag": "BLOCK", "protocol": "blackhole"},
        {
            "tag": "PANEL",
            "protocol": "vless",
            "settings": {
                "address": PANEL_SERVER_HOST,
                "port": PANEL_SERVER_PORT,
                "id": PANEL_VLESS_UUID,
                "encryption": "none",
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {"serverName": panel_sni, "fingerprint": "chrome"},
                "xhttpSettings": {"path": PANEL_XHTTP_PATH},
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

    tcp_tag = f"VLESS TCP TLS {NODE_NAME}"
    xhttp_tag = f"VLESS XHTTP {NODE_NAME}"
    xray_config = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": tcp_tag,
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
                "tag": xhttp_tag,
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

    profile_name = re.sub(r"[^A-Za-z0-9_\s-]", "-", f"node-{NODE_NAME}")
    status, profiles = api("GET", "/api/config-profiles")
    if status != 200:
        raise RuntimeError(f"Failed to list config profiles ({status}): {profiles}")
    existing_cp = next(
        (p for p in profiles["response"]["configProfiles"] if p["name"] == profile_name),
        None,
    )
    if existing_cp:
        status, cp = api("PATCH", "/api/config-profiles", {"uuid": existing_cp["uuid"], "config": xray_config})
    else:
        status, cp = api("POST", "/api/config-profiles", {"name": profile_name, "config": xray_config})
    if status not in (200, 201):
        raise RuntimeError(f"Failed to create/update config profile ({status}): {cp}")

    profile_uuid = cp["response"]["uuid"]
    inbounds_by_tag = {i["tag"]: i["uuid"] for i in cp["response"]["inbounds"]}
    tcp_inbound_uuid = inbounds_by_tag[tcp_tag]
    xhttp_inbound_uuid = inbounds_by_tag[xhttp_tag]
    all_inbound_uuids = [tcp_inbound_uuid, xhttp_inbound_uuid]

    status, squads = api("GET", "/api/internal-squads")
    if status == 200 and squads["response"]["internalSquads"]:
        sq = squads["response"]["internalSquads"][0]
        sq_inbounds = [i["uuid"] for i in sq.get("inbounds", [])]
        changed = False
        for iu in all_inbound_uuids:
            if iu not in sq_inbounds:
                sq_inbounds.append(iu)
                changed = True
        if changed:
            api("PATCH", "/api/internal-squads", {"uuid": sq["uuid"], "inbounds": sq_inbounds})

    status, nodes = api("GET", "/api/nodes")
    if status != 200:
        raise RuntimeError(f"Failed to list nodes ({status}): {nodes}")
    existing_nodes = nodes["response"] if isinstance(nodes["response"], list) else nodes["response"].get("nodes", [])
    if not any(n.get("address") == NODE_IP for n in existing_nodes):
        status, node = api(
            "POST",
            "/api/nodes",
            {
                "name": NODE_NAME,
                "address": NODE_IP,
                "port": NODE_PORT,
                "configProfile": {
                    "activeConfigProfileUuid": profile_uuid,
                    "activeInbounds": all_inbound_uuids,
                },
            },
        )
        if status not in (200, 201):
            raise RuntimeError(f"Failed to create node ({status}): {node}")

    try:
        ipaddress.ip_address(VLESS_DOMAIN)
        host_sni = ""
    except ValueError:
        host_sni = VLESS_DOMAIN

    status, hosts = api("GET", "/api/hosts")
    if status == 200:
        existing_host_inbounds = {
            (h.get("inbound") or {}).get("configProfileInboundUuid")
            for h in hosts["response"]
            if h.get("address") == VLESS_DOMAIN
        }
        if xhttp_inbound_uuid not in existing_host_inbounds:
            api(
                "POST",
                "/api/hosts",
                {
                    "inbound": {"configProfileUuid": profile_uuid, "configProfileInboundUuid": xhttp_inbound_uuid},
                    "remark": f"{NODE_NAME} XHTTP",
                    "address": VLESS_DOMAIN,
                    "port": 443,
                    "sni": host_sni,
                    "path": VLESS_XHTTP_PATH,
                    "securityLayer": "TLS",
                    "xhttpExtraParams": {"xmux": {"maxConnections": 4}},
                },
            )
        if tcp_inbound_uuid not in existing_host_inbounds:
            api(
                "POST",
                "/api/hosts",
                {
                    "inbound": {"configProfileUuid": profile_uuid, "configProfileInboundUuid": tcp_inbound_uuid},
                    "remark": f"{NODE_NAME} TCP",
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
            )

    print(
        json.dumps(
            {
                "node_name": NODE_NAME,
                "node_ip": NODE_IP,
                "node_domain": VLESS_DOMAIN,
                "vless_xhttp_path": VLESS_XHTTP_PATH,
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

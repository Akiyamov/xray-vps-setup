# xray-vps-setup
VLESS XHTTP со своим доменом, Angie и Remnawave. А что еще нужно для счастья?

> [!IMPORTANT]
> Дайте секс

В этом варианте **Angie** (форк nginx) слушает на 443, сам получает сертификаты, проксирует XHTTP на Xray, отдает подписку по случайному пути, а всё остальное маскирует уникальным локально сгенерированным сайтом. Панель **Remnawave** наружу вообще не торчит и открывается только по `http://panel.internal` через ваш же VPN (и только для `admin`).

## Скрипт

Сразу запускается внутри `tmux`-сессии `xray-setup` (если отвалится интернет — `tmux attach -t xray-setup`), работает с менюшкой на `gum`.

Три режима на выбор:
1. **Remnawave (панель + нода)** — ставит панель, локальную ноду, Xray, Angie, `remnawave-subscription-page` с темой [Orion](https://github.com/legiz-ru/Orion) (Mihomo / Clash / Happ / V2Ray из коробки), создает юзера `admin` с `xmux` и выдает VLESS-ключ, ссылку на подписку и **Node Join Token (base64)**.
2. **Remnawave Node** — подключает новый сервер по одному base64-токену: ставит ноду, Angie и Xray, регистрирует в панели, закрывает порт `2222` только на IP панели и дает доступ к `http://panel.internal` с этой ноды.
3. **Xray (standalone)** — голый Xray + Angie без панели.

На ваше усмотрение (в самом начале, чтобы не отвалиться посреди установки) настроит:
- Пользователя для SSH по ключу (с запретом входа под `root` и по паролю).
- `iptables`, запретив всё, кроме SSH, 80 и 443 (и `2222` строго с IP панели на отдельных нодах).
- WARP через нативный **wgcf** (`wg0`) для ру-сайтов.

```bash
bash <(wget -qO- https://raw.githubusercontent.com/Akiyamov/xray-vps-setup/refs/heads/feat/remnawave/vps-setup.sh)
```

## Плейбук

[Ansible-galaxy](https://galaxy.ansible.com/ui/standalone/roles/Akiyamov/xray-vps-setup/install/)
```yaml
- name: Setup vps
  hosts: some_host
  roles:
    - Akiyamov.xray-vps-setup
  vars:
    domain: example.com # домен, уровень неважен
    setup_variant: remnawave # remnawave или xray
    setup_warp: false # true или false
```

## Ручная установка

- [Чистый Xray (VLESS XHTTP + Angie)](install_xray.md)
- [Remnawave + ноды](install_remnawave.md)

## Почему не <strike>nginx</strike>caddy, haproxy, marzban, 3x-ui, sing-box...

<strike>Caddy</strike> Angie сам получит сертификаты, поэтому нам не придется их получать через `acme.sh` или `certbot`.  
Marzban деприкейтед, Pasarguard несерьезно.  
3X-ui мерзотная панель.  
Sing-box не очень.  
[<strike>XHTTP позже, а больше не надо. Уже точно.</strike>](https://www.youtube.com/watch?v=kVn6bap2KxQ)

## Связь
Issues, PR ну или мой [тг](https://t.me/Akiyamov).

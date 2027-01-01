# prohod-engine

> **Ядро Prohod (`prohod-engine`)** — форк [`podkop-net/sing-box`](https://github.com/podkop-net/sing-box), ветка `podkop-engine-1.14`, зафиксированный базовый коммит `e01bbc4d12e0` (`podkop-engine r36`, sing-box `1.14.12`). Для приложения Prohod, не универсальный sing-box для произвольного использования. Лицензия ядра и перенесённых портов — **GPL-3.0-or-later** ([LICENSE](LICENSE)).
>
> Добавления к `podkop-engine` r36 (протоколы портированы из `ushan0v/sing-box-forkop`):
> - тег `prohod_servers`: серверные inbound (`socks`, `http`, `shadowsocks`, `vmess`, `trojan`, `vless`, `anytls`, `hysteria2`/`tuic` при `with_quic`) в сборке `podkop_slim`, без включения `tun` inbound и лишних сервисов; `trusttunnel` и `mieru` управляются своими тегами `with_trusttunnel` / `with_mieru` независимо от `prohod_servers`;
> - WireGuard (`type: wireguard`) и AmneziaWG (`type: amneziawg`) endpoint'ы под тегами `with_wireguard` и `with_gvisor` (userspace-стек gVisor при `system: false`); `wireguard-go` с AWG лежит внутри модуля в `internal/wireguardgo` без внешнего module replace, лицензия сохранена;
> - TrustTunnel (HTTP/2, HTTP/3 при `with_quic`) и Mieru: клиенты и серверы, ссылки `tt://`, `mieru://`, `mierus://` в `common/sharelink`;
> - серверный VLESS Encryption: поле `decryption` на inbound `vless` (совместимо с клиентом VLESS Encryption и Vision).
>
> Нестандартные верхнеуровневые расширения ядра Forkop (`providers`, `parser`, native `fallback`) сюда не переносились: подписки и выбор серверов реализованы в Go-backend Prohod.

---

# Исходный README upstream sing-box

The universal proxy platform.

[![Packaging status](https://repology.org/badge/vertical-allrepos/sing-box.svg)](https://repology.org/project/sing-box/versions)

## Documentation

https://sing-box.sagernet.org

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```
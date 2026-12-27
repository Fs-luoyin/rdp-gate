# Deployment guide

This guide describes the reference deployment used in the original project. It is intentionally parameterized: adapt hostnames, IPs, ports and paths.

## Topology

```
client -> public-ip:3389 (gate.py)
              |
              +-> 127.0.0.1:13390 (frps)
              |         -> frp tunnel -> hinas frpc -> 127.0.0.1:3390 (FreeRDP proxy)
              |                                       -> Windows PC:3389 (LAN)
              +-> scanner path: fake NTLM TYPE2, log, reject
```

## What each side needs

| Side | Requirement |
|---|---|
| VPS / edge host | Public reachable `listen_port` (e.g. TCP 3389), Python 3.8+, cert/key, optional frps |
| Relay host | frps reachable by frpc, allowed port for `upstream` (e.g. 13390) |
| Home/Linux proxy host | FreeRDP proxy 3.35 (+ required patches), frpc, SAM file, config.ini with target credentials |
| Windows PC | RDP enabled on LAN; recommended NLA/CredSSP default; do not expose its 3389 publicly |
| Admin (optional) | hinas `rdp-admin` bound to 127.0.0.1 behind LAN nginx; token file 600 |

## Configuration

1. Copy `examples/config.example.json` to `config.json` on the gate host.
2. Set `listen_port`, `upstream`, `whitelist`, `spn_host`, `route` (`direct` or `reencode`) and engine fields as needed.
3. Copy `deploy/rdp-gate.service` to `/etc/systemd/system/rdp-gate.service`; adjust paths and user.
4. `systemctl daemon-reload && systemctl enable --now rdp-gate`.
5. Check `journalctl -u rdp-gate -f` and `/var/log/rdp-gate.log`.

### Route selection (`direct` vs `reencode`)

- `route=direct`: backend FreeRDP proxy must run `GFX=true` and include `Microsoft::Windows::RDS::Graphics` in `[Channels] Passthrough=...` (the reference deployment config).
- `route=reencode`: set `GFX=false` or remove the Graphics passthrough entry on the FreeRDP proxy, then restart `freerdp-proxy`; gate logs `route_requested` and `mode=reencode`. The gate transport itself remains byte-transparent.
- Changing routes affects currently connected RDP sessions; reconnect after the proxy restart. Keep a backup of `config.ini` and roll back by restoring it and restarting `freerdp-proxy`.

### Port changes

- Change both `listen_port` in config (+ firewall/security group/NAT) and client connection address.
- Change `upstream` only if frps port changes; also update frps `allowPorts` if configured.
- Change frpc `remotePort` when the public relay port changes; keep gate upstream in sync.
- Change frpc `localPort` only if the local FreeRDP proxy listens elsewhere.
- Change proxy target port only on its own config.

## Verification

- `ss -tlnp | grep 3389` shows `gate.py` listening.
- A scanner connection should log `verdict: reject` and not reach the proxy.
- A real Windows RDP client should be relayed to proxy and then to the PC.
- Check both gate and proxy logs; do not rely on a single 200/connection-success alone.

## Rollback

- Stop and disable `rdp-gate.service` (or restore the previous service config and config backup).
- Restore previous frpc/port mapping from your backup.
- Keep old tunnel/port until the new path is verified.

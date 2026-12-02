# CLAUDE.md

Guidance for Claude Code in this repository. Communicate with the user in Persian; keep code,
commands, paths and identifiers in English.

## What this is

`proxy-keeper` keeps an HTTP proxy alive on a headless Linux server from V2Ray/Xray subscription
links (the same links used in Happ/v2rayN). A systemd timer runs `proxy_keeper.py check` every 5
minutes; after `FAILS_BEFORE_SWITCH` failed checks it re-reads every subscription, real-delay tests
all nodes through one temporary Xray, and switches to the fastest working node, served as an HTTP
inbound on `LISTEN:PORT` (default `0.0.0.0:10809`). `EXPECTED_EGRESS_IPS` restricts selection to
nodes whose public egress IP is whitelisted somewhere (e.g. an exchange API key).

It is meant to be reusable for other companies/servers: nothing in the code may be specific to
one deployment. Deployment-specific values live only in `/etc/proxy-keeper/config.env` on each
server (root, 600) and never in Git.

## Layout

| Path | Purpose |
|---|---|
| `proxy_keeper.py` | everything: config, subscription parsing (vless/vmess/trojan/ss, base64/plain/JSON), Xray config, probing, check/refresh/list/status |
| `setup.sh` | guided interactive install for a fresh server (asks before each step) |
| `install.sh` | non-interactive install/upgrade of files and units; never overwrites config |
| `proxy-keeper-allow` | bash client allowlist for the proxy port: own iptables/ip6tables chain `PROXY_KEEPER_ALLOW`, list in `/etc/proxy-keeper/allowed-clients.txt`, re-applied at boot by `proxy-keeper-allow.service`; inert until that file exists |
| `systemd/` | `proxy-keeper-xray.service` (the proxy), `proxy-keeper.service` + `.timer` (5-min check), `proxy-keeper-allow.service` (boot) |
| `config.env.example` | template; real config is `/etc/proxy-keeper/config.env` |
| `tests/` | `python3 -m unittest discover -s tests -v` (stdlib only, no network) |

Constraints: Python 3.8+ standard library only, no pip packages; Xray-core at
`/usr/local/bin/xray`; never log subscription URLs or node credentials (names, hosts, latencies
only). Keep shell scripts LF and ASCII.

## Commands

```bash
python3 -m unittest discover -s tests -v      # tests
sudo proxy-keeper list | refresh | status     # on a server
journalctl -u proxy-keeper.service -n 50
```

Copy to a server without GitHub (CRLF-safe): `git archive HEAD | ssh <host> 'rm -rf ~/proxy-keeper-src && mkdir -p ~/proxy-keeper-src && tar -x -C ~/proxy-keeper-src'`, then `sudo bash install.sh` there.

## Scope

Work only on proxy-keeper itself (code, install, firewall, the servers it runs on). Applications
that use the proxy are out of scope: do not change them or propose changes to them.

## Deployments

Deployment notes (servers, addresses, firewall setup) are private: they live in the git-ignored
`CLAUDE.local.md`, never in tracked files. Before committing, check that no real IP, hostname,
subscription link or company name has entered a tracked file.

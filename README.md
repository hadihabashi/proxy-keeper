# proxy-keeper

Keeps an HTTP proxy alive on a headless Linux server from a V2Ray/Xray **subscription link**,
the same link you would add to Happ, v2rayN or Hiddify. Every 5 minutes it checks the proxy;
if the proxy is down, it re-reads the subscription, measures every node's real delay, switches
to the fastest one that works, and serves it as an HTTP proxy on `0.0.0.0:10809` (configurable).

No GUI, no Docker, no Python packages: one standard-library Python script, Xray-core, and three
systemd units.

## How it works

```
proxy-keeper.timer (every 5 min)
  -> proxy-keeper check
       live proxy healthy?  -> yes: done
       failed FAILS_BEFORE_SWITCH times in a row?
         -> fetch subscription (fallback: last good copy)
         -> parse vless / vmess / trojan / ss (base64, plain or Xray-JSON subscriptions)
         -> one temporary Xray with one local inbound per node; GET TEST_URL through each
         -> optional: keep only nodes whose egress IP is in EXPECTED_EGRESS_IPS
         -> write /var/lib/proxy-keeper/xray.json, `xray run -test`, restart
            proxy-keeper-xray.service, verify; if it fails, try the next fastest (up to 3)
       no node works -> the current config is left untouched
```

Supported transports: tcp (incl. http header), ws, grpc, httpupgrade, xhttp/splithttp, h2,
kcp; security none, tls and reality.

## Install

### Guided (recommended)

On a fresh Debian/Ubuntu (apt) or RHEL/Rocky/Alma/CentOS/Fedora (dnf/yum) server:

```bash
command -v git > /dev/null || { command -v apt-get > /dev/null && sudo apt-get install -y git || sudo dnf install -y git; }
git clone https://github.com/hadihabashi/proxy-keeper.git && cd proxy-keeper
sudo bash setup.sh
```

Without git, download the source as an archive instead:

```bash
curl -fsSL https://github.com/hadihabashi/proxy-keeper/archive/refs/heads/main.tar.gz | tar -xz
cd proxy-keeper-main && sudo bash setup.sh
```

If the server cannot reach GitHub at all, download that archive on another machine, copy it to
the server (scp, WinSCP, ...), unpack it with `tar -xzf main.tar.gz` and run `setup.sh` from the
unpacked folder. Setup also downloads Xray-core from GitHub; in that case put the `xray` binary at
`/usr/local/bin/xray` yourself first and setup will skip that step.

`setup.sh` asks before each step: prerequisites (installs missing python3, curl, unzip,
iptables and ss with the server's package manager), Xray-core from the official release
(SHA256-verified), the proxy-keeper files, your subscription links (typed hidden, saved
root-only), port and optional required egress IPs, a real-delay test of every node, starting
the proxy with the 5-minute timer, and finally the firewall: it opens the port in firewalld or
ufw if one is active, then asks which client IPs may connect. Re-running it is safe.

### By hand

1. Install Xray-core to `/usr/local/bin/xray`. Either the official installer
   (`https://github.com/XTLS/Xray-install`) or by hand: download `Xray-linux-64.zip` from
   `https://github.com/XTLS/Xray-core/releases`, then `unzip` it and
   `install -m 755 xray /usr/local/bin/xray`. If you use the official installer, disable its own
   `xray.service` (`systemctl disable --now xray`) so it does not also hold a port.
2. Copy this folder to the server and run `sudo bash install.sh`.
3. Put your link in `/etc/proxy-keeper/config.env` (`SUBSCRIPTION_URLS`, one link per line inside the quotes; root, mode 600).
4. Test, then start:

```bash
sudo proxy-keeper list       # real-delay test of every node; changes nothing
sudo proxy-keeper refresh    # pick the fastest and start the proxy now
sudo systemctl enable --now proxy-keeper-xray.service proxy-keeper.timer
```

Upgrading: `git pull` (or copy the new files) and run `sudo bash install.sh` again; your config
is kept.

## Restrict who can use it

`LISTEN=0.0.0.0` answers on every interface and the proxy has no password. `proxy-keeper-allow`
limits the proxy port to the clients you list, with its own iptables chain
(`PROXY_KEEPER_ALLOW`, jumped to from `INPUT` for that TCP port only); other ports, chains and
the firewall policy are not touched, and ufw is not needed.

```bash
sudo proxy-keeper-allow add 203.0.113.10 office     # an IPv4 address or subnet, plus a note
sudo proxy-keeper-allow remove 203.0.113.10
sudo proxy-keeper-allow list    # allowed IPs, blocked-packet count, who is connected now
sudo proxy-keeper-allow off     # emergency: remove the rules (re-applied at boot)
```

The list is kept in `/etc/proxy-keeper/allowed-clients.txt` and re-applied at boot by
`proxy-keeper-allow.service`; until that file exists nothing is filtered. `127.0.0.0/8` (health
checks) and `172.16.0.0/12` (Docker containers on the same host, e.g. `http://172.17.0.1:10809`)
are always allowed. A client on the server's own LAN that uses the router's public IP arrives
with the router's LAN address (hairpin NAT): allow that address.

- The allowlist is IPv4. Xray listens dual-stack, so on IPv6 only `::1` may connect to the
  port; every other IPv6 source is dropped.
- With ufw or firewalld active, their own rules apply as well: open the port there too
  (e.g. `ufw allow 10809/tcp`) and let `proxy-keeper-allow` restrict it. After a
  `ufw reload` / `firewall-cmd --reload`, run `sudo proxy-keeper-allow apply` and check
  `sudo proxy-keeper-allow list` says `Filter: ACTIVE`.
- Also limit the port in front of the server (cloud security group, router port forward) when
  you can; the two layers are independent.

## Day to day

```bash
sudo proxy-keeper status                     # health, current node, consecutive failures
journalctl -u proxy-keeper.service -n 50     # what each check did, and every switch
systemctl list-timers proxy-keeper.timer
```

## Settings worth knowing

| Key | Default | Meaning |
|---|---|---|
| `FAILS_BEFORE_SWITCH` | `2` | consecutive failed checks before switching (about 10 min) |
| `REFRESH_HOURS` | `0` | also re-pick the fastest node every N hours while healthy |
| `EXPECTED_EGRESS_IPS` | empty | only use nodes whose public IP is in this list |
| `INCLUDE_NAME` / `EXCLUDE_NAME` | empty | filter nodes by words in their name |
| `TEST_URL` | `https://www.gstatic.com/generate_204` | real-delay and health target |

**IP-whitelisted APIs:** if the service behind the proxy whitelists your IP (exchange API keys,
bank APIs), switching to another node changes your egress IP and the API will reject you. Set
`EXPECTED_EGRESS_IPS` to the whitelisted IPs: other nodes are then never selected, and a node
that suddenly changes egress counts as unhealthy.

## Security notes

- The subscription link and the node credentials are secrets. They live only in
  `/etc/proxy-keeper/config.env` and `/var/lib/proxy-keeper/` (root, mode 600/700) and are never
  logged; logs show node names, hosts and latencies only.
- The proxy has no authentication; the firewall is the access control.

## Development

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT, see `LICENSE`.

#!/usr/bin/env bash
# Guided proxy-keeper setup for a fresh systemd Linux server (Debian/Ubuntu with apt, or
# RHEL/Rocky/Alma/CentOS/Fedora with dnf or yum). Run from this folder as root:
#   sudo bash setup.sh
#
# Walks through every step and asks before each one:
#   1. prerequisites (python3 >= 3.8, curl, unzip, iptables, ss); installs missing ones with
#      apt-get, dnf or yum, whichever this server has
#   2. Xray-core from the official GitHub release, SHA256-verified (skipped if present)
#   3. proxy-keeper files and systemd units (install.sh)
#   4. subscription links, port, optional required egress (exit) IPs ->/etc/proxy-keeper/config.env
#   5. test every node (changes nothing)
#   6. pick the fastest, start the proxy, enable the 5-minute timer
#   7. open the port in firewalld/ufw if one is active, optional client allowlist (proxy-keeper-allow)
# Safe to re-run: each step can be skipped, and an existing config is only changed if you say so.
set -euo pipefail
umask 077

[[ $EUID -eq 0 ]] || { echo 'Run as root: sudo bash setup.sh' >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"
config=/etc/proxy-keeper/config.env
# sudo on RHEL-like systems drops /usr/local/{s,}bin from PATH; our tools live there.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
ask() {  # ask "question" default(y/n) -> returns 0 for yes
  local answer prompt='[Y/n]'
  [[ "${2:-y}" == n ]] && prompt='[y/N]'
  read -r -p "$1 $prompt " answer < /dev/tty || answer=''
  answer="${answer:-${2:-y}}"
  [[ "$answer" =~ ^[Yy] ]]
}
fail() { echo "ERROR: $*" >&2; exit 1; }

# ------------------------------------------------------------------ 1
step '1/7 Prerequisites'
command -v systemctl > /dev/null || fail 'systemd is required.'
pm=''
for candidate in apt-get dnf yum; do
  command -v "$candidate" > /dev/null && { pm="$candidate"; break; }
done
echo "Package manager: ${pm:-none found}"
package_for() {  # command -> package that provides it with this package manager
  case "$1:$pm" in
    ss:apt-get) echo iproute2 ;;
    ss:*) echo iproute ;;
    iptables:dnf) echo iptables-nft ;;
    *) echo "$1" ;;
  esac
}
pkg_install() {
  case "$pm" in
    apt-get) apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" ;;
    dnf|yum) "$pm" install -y -q "$@" ;;
    *) return 1 ;;
  esac
}
missing=()
for tool in python3 curl unzip iptables ss; do
  command -v "$tool" > /dev/null || missing+=("$(package_for "$tool")")
done
if (( ${#missing[@]} )); then
  [[ -n "$pm" ]] || fail "install these first: ${missing[*]}"
  ask "Install ${missing[*]} with $pm?" || fail "install these first: ${missing[*]}"
  pkg_install "${missing[@]}" || fail "$pm could not install: ${missing[*]}"
fi
for tool in python3 curl unzip iptables ss; do
  command -v "$tool" > /dev/null || fail "$tool is still missing; install it and re-run."
done
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
  echo "python3 here is $(python3 -V 2>&1); proxy-keeper needs 3.8 or newer."
  [[ "$pm" == dnf ]] && echo 'On RHEL/Rocky/Alma 8: dnf install -y python39 && alternatives --set python3 /usr/bin/python3.9'
  fail 'python3 >= 3.8 is required.'
fi
echo "python3 $(python3 -c 'import platform; print(platform.python_version())'), curl, unzip, iptables, ss: OK"

# ------------------------------------------------------------------ 2
step '2/7 Xray-core'
if [[ -x /usr/local/bin/xray ]]; then
  echo "Found: $(/usr/local/bin/xray version | head -1)"
  install_xray=no
  ask 'Reinstall/upgrade Xray to the latest release?' n && install_xray=yes
else
  install_xray=yes
fi
if [[ "$install_xray" == yes ]]; then
  case "$(uname -m)" in
    x86_64) asset=Xray-linux-64.zip ;;
    aarch64|arm64) asset=Xray-linux-arm64-v8a.zip ;;
    *) fail "unsupported CPU $(uname -m); install Xray to /usr/local/bin/xray by hand." ;;
  esac
  tag="$(curl -fsSI https://github.com/XTLS/Xray-core/releases/latest \
        | sed -n 's#^location: .*/tag/\(v[0-9.]*\).*#\1#ip' | tr -d '\r')"
  [[ -n "$tag" ]] || fail 'cannot reach GitHub to find the latest Xray release.'
  echo "Downloading $asset $tag from github.com/XTLS/Xray-core"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  base="https://github.com/XTLS/Xray-core/releases/download/$tag"
  curl -fsSL -o "$work/$asset" "$base/$asset"
  curl -fsSL -o "$work/$asset.dgst" "$base/$asset.dgst"
  want="$(grep -i 'SHA2-256' "$work/$asset.dgst" | sed 's/.*= *//' | tr -d '\r ')"
  got="$(sha256sum "$work/$asset" | cut -d' ' -f1)"
  [[ -n "$want" && "$want" == "$got" ]] || fail 'Xray SHA256 does not match the release digest; not installing.'
  unzip -q -o "$work/$asset" xray -d "$work"
  install -m 755 "$work/xray" /usr/local/bin/xray
  echo "Installed: $(/usr/local/bin/xray version | head -1) (SHA256 verified)"
  if systemctl is-active --quiet xray.service 2> /dev/null; then
    echo 'Note: another xray.service is running; make sure it does not use the same port.'
  fi
fi

# ------------------------------------------------------------------ 3
step '3/7 proxy-keeper files'
bash "$here/install.sh" > /dev/null
echo 'Installed /usr/local/lib/proxy-keeper, /usr/local/bin/proxy-keeper and the systemd units.'

# ------------------------------------------------------------------ 4
step '4/7 Configuration'
edit_config=yes
if [[ -e "$config" ]] && ! grep -q REPLACE_ME "$config"; then
  echo "$config already has subscription links."
  ask 'Replace the links / port / egress IPs now?' n || edit_config=no
fi
if [[ "$edit_config" == yes ]]; then
  echo 'Paste your subscription links, one per line (input is hidden). Empty line to finish.'
  links=()
  while true; do
    read -r -s -p "  link $(( ${#links[@]} + 1 )): " link < /dev/tty || link=''
    echo
    [[ -z "$link" ]] && break
    [[ "$link" =~ ^https?:// ]] || { echo '  not an http(s) link, skipped'; continue; }
    [[ "$link" == *"'"* ]] && { echo '  links with a single quote are not supported, skipped'; continue; }
    links+=("$link")
  done
  (( ${#links[@]} )) || fail 'at least one subscription link is required.'
  read -r -p 'HTTP proxy port [10809]: ' port < /dev/tty || port=''
  port="${port:-10809}"
  [[ "$port" =~ ^[0-9]+$ ]] && (( port > 0 && port < 65536 )) || fail 'invalid port.'
  echo 'Optional, OUTGOING side: the public IP(s) that websites see when traffic leaves through'
  echo 'the proxy (the node exit IP), for APIs that whitelist your IP, e.g. an exchange API key.'
  echo 'Only nodes that exit with one of these IPs will be used. This is NOT who may connect to'
  echo "the proxy (that is step 7) and NOT this server's own address. Empty = accept any node."
  read -r -p 'Required egress (exit) IPs, comma separated []: ' egress < /dev/tty || egress=''
  egress="${egress// /}"
  python3 -c '
import ipaddress, sys
for item in filter(None, sys.argv[1].split(",")):
    try:
        ip = ipaddress.ip_address(item)
    except ValueError:
        sys.exit("not an IP address: " + item)
    if not ip.is_global:
        sys.exit(item + " is a private/local address; the egress IP is the node public exit IP")
' "$egress" || fail 'egress IPs must be public IP addresses, comma separated.'
  python3 - "$config" "$port" "$egress" "${links[@]}" <<'PY'
import re, sys
path, port, egress, links = sys.argv[1], sys.argv[2], sys.argv[3].replace(' ', ''), sys.argv[4:]
text = open(path, encoding='utf-8').read()
block = "SUBSCRIPTION_URLS='\n" + "\n".join(links) + "\n'"
text = re.sub(r"(?ms)^SUBSCRIPTION_URLS='.*?'", lambda m: block, text, count=1)
text = re.sub(r"(?m)^PORT=.*$", "PORT=" + port, text, count=1)
text = re.sub(r"(?m)^EXPECTED_EGRESS_IPS=.*$", "EXPECTED_EGRESS_IPS=" + egress, text, count=1)
open(path, 'w', encoding='utf-8').write(text)
PY
  chmod 600 "$config"
  echo "Saved ${#links[@]} link(s) to $config (root only, mode 600)."
fi
port="$(sed -n 's/^PORT=//p' "$config" | head -1)"

# ------------------------------------------------------------------ 5
step '5/7 Test every node (changes nothing)'
if ask 'Run the real-delay test now? (about 10-30 s)'; then
  proxy-keeper list || true
fi

# ------------------------------------------------------------------ 6
step '6/7 Start the proxy'
if ask "Pick the fastest node, start the proxy on 0.0.0.0:$port and enable the 5-minute check?"; then
  if proxy-keeper refresh; then
    systemctl enable --now proxy-keeper-xray.service proxy-keeper.timer > /dev/null
    echo "Proxy is up: http://<this-server>:$port"
    curl -fsS --max-time 10 -x "http://127.0.0.1:$port" -o /dev/null -w 'self-test through the proxy: HTTP %{http_code}\n' \
      https://www.gstatic.com/generate_204 || echo 'self-test failed; see: journalctl -u proxy-keeper.service'
  else
    echo 'No working node yet; nothing was started. Check the links and run: sudo proxy-keeper list'
  fi
fi

# ------------------------------------------------------------------ 7
step '7/7 Firewall and client allowlist'
# A host firewall that is already on would block the port even for allowed clients.
if command -v firewall-cmd > /dev/null && systemctl is-active --quiet firewalld; then
  if firewall-cmd -q --query-port="$port/tcp"; then
    echo "firewalld: port $port/tcp is already open."
  elif ask "firewalld is active and blocks port $port. Open $port/tcp in firewalld (permanent)?"; then
    firewall-cmd -q --permanent --add-port="$port/tcp" && firewall-cmd -q --reload
    echo "firewalld: opened $port/tcp."
  else
    echo "firewalld still blocks port $port: clients cannot connect until you open it."
  fi
elif command -v ufw > /dev/null && ufw status | grep -q 'Status: active'; then
  if ask "ufw is active and blocks port $port. Allow $port/tcp in ufw?"; then
    ufw allow "$port/tcp" > /dev/null
    echo "ufw: allowed $port/tcp."
  else
    echo "ufw still blocks port $port: clients cannot connect until you allow it."
  fi
fi
echo
echo "The proxy has no password: only the client IPs you allow should reach port $port."
echo 'proxy-keeper-allow filters only this port with its own iptables chain; localhost and'
echo 'Docker bridges (172.16.0.0/12) are always allowed. Clients behind a router that'
echo 'hairpins (LAN host using the public IP) arrive with the router LAN IP: allow that too.'
proxy-keeper-allow list | sed -n '/^Allowed clients/,$p'
read -r -p 'Client IPs/subnets to allow (comma separated, empty = skip): ' clients < /dev/tty || clients=''
for client in ${clients//,/ }; do
  proxy-keeper-allow add "$client" 'added by setup.sh' || echo "  skipped $client"
done
if [[ -z "$clients" && ! -e /etc/proxy-keeper/allowed-clients.txt ]]; then
  echo "Skipped: port $port stays open to every source. Later: sudo proxy-keeper-allow add <ip>"
fi

step 'Done'
echo 'Status:  sudo proxy-keeper status'
echo 'Clients: sudo proxy-keeper-allow list'
echo 'Logs:    journalctl -u proxy-keeper.service -n 50'
echo 'Config:  /etc/proxy-keeper/config.env (root only)'
exit 0

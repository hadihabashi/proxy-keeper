#!/usr/bin/env bash
# Install or upgrade proxy-keeper on a systemd Linux host. Run as root from this folder:
#   sudo bash install.sh
# Needs python3 (3.8+) and an Xray-core binary at /usr/local/bin/xray (see README).
# Re-running is safe: it never overwrites an existing /etc/proxy-keeper/config.env.
set -euo pipefail
umask 077

[[ $EUID -eq 0 ]] || { echo 'Run as root (sudo bash install.sh).' >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"
command -v python3 > /dev/null || { echo 'python3 is required.' >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo 'python3 >= 3.8 is required.' >&2; exit 1; }
[[ -x /usr/local/bin/xray ]] || { echo 'Xray not found at /usr/local/bin/xray (see README).' >&2; exit 1; }

install -d -m 755 /usr/local/lib/proxy-keeper
install -m 755 "$here/proxy_keeper.py" /usr/local/lib/proxy-keeper/proxy_keeper.py
ln -sf /usr/local/lib/proxy-keeper/proxy_keeper.py /usr/local/bin/proxy-keeper
install -m 755 "$here/proxy-keeper-allow" /usr/local/sbin/proxy-keeper-allow
install -d -m 700 /etc/proxy-keeper /var/lib/proxy-keeper
if [[ ! -e /etc/proxy-keeper/config.env ]]; then
  install -m 600 "$here/config.env.example" /etc/proxy-keeper/config.env
  created_config=yes
fi
for unit in proxy-keeper-xray.service proxy-keeper.service proxy-keeper.timer proxy-keeper-allow.service; do
  install -m 644 "$here/systemd/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
# Client allowlist: re-applied at every boot; it filters nothing until allowed-clients.txt exists.
systemctl enable proxy-keeper-allow.service > /dev/null
if [[ -e /etc/proxy-keeper/allowed-clients.txt ]]; then
  /usr/local/sbin/proxy-keeper-allow apply
fi

if [[ "${created_config:-no}" == yes ]] || grep -q REPLACE_ME /etc/proxy-keeper/config.env; then
  echo 'Installed. Now set SUBSCRIPTION_URLS in /etc/proxy-keeper/config.env, then run:'
  echo '  sudo proxy-keeper list       # test every node, change nothing'
  echo '  sudo proxy-keeper refresh    # pick the fastest and start the proxy'
  echo '  sudo systemctl enable --now proxy-keeper-xray.service proxy-keeper.timer'
  exit 0
fi
systemctl enable proxy-keeper-xray.service proxy-keeper.timer > /dev/null
systemctl restart proxy-keeper.timer
echo 'Upgraded; the timer is active. Status: sudo proxy-keeper status'
exit 0

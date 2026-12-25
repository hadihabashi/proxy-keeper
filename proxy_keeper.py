#!/usr/bin/env python3
"""proxy-keeper: keep an Xray-backed HTTP proxy alive from a subscription link.

Every run (a systemd timer, every 5 minutes by default):

1. Check the live proxy: fetch TEST_URL through it (and, if EXPECTED_EGRESS_IPS is set,
   check that its public egress IP is one of them).
2. If healthy, stop. If it has failed FAILS_BEFORE_SWITCH runs in a row (or the forced
   REFRESH_HOURS interval elapsed), fetch the subscription, real-delay test every node
   through a temporary Xray instance, pick the fastest working one, write the live Xray
   config with an HTTP inbound on LISTEN:PORT, restart the Xray service and verify it.
3. If the subscription cannot be fetched, the last good copy is used. If no node works,
   the current config is left untouched.

Standard library only; Python 3.8+. The subscription URL and node credentials are never
logged: only node names, hosts and latencies.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures
import hashlib
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

DEFAULTS = {
    "SUBSCRIPTION_URL": "",
    "SUBSCRIPTION_URLS": "",
    "SUBSCRIPTION_USER_AGENT": "v2rayN/6.45",
    "LISTEN": "0.0.0.0",
    "PORT": "10809",
    "TEST_URL": "https://www.gstatic.com/generate_204",
    "IP_CHECK_URL": "https://api.ipify.org",
    "EXPECTED_EGRESS_IPS": "",
    "INCLUDE_NAME": "",
    "EXCLUDE_NAME": "",
    "FAILS_BEFORE_SWITCH": "2",
    "REFRESH_HOURS": "0",
    "PROBE_TIMEOUT": "8",
    "PROBE_CONCURRENCY": "16",
    "XRAY_BIN": "/usr/local/bin/xray",
    "XRAY_CONFIG": "/var/lib/proxy-keeper/xray.json",
    "XRAY_SERVICE": "proxy-keeper-xray.service",
    "STATE_DIR": "/var/lib/proxy-keeper",
}
SUPPORTED_SCHEMES = ("vless", "vmess", "trojan", "ss")


def log(message: str) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%S%z") + " " + message, flush=True)


# --------------------------------------------------------------------------- config


def load_config(path: str) -> Dict[str, str]:
    """Read a KEY=VALUE env file (shell-style quoting allowed); environment overrides it."""
    config = dict(DEFAULTS)
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        index = 0
        while index < len(lines):
            line = lines[index].strip()
            index += 1
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key.startswith("export "):
                key = key[7:].strip()
            while True:  # a quoted value may span several lines
                try:
                    parts = shlex.split(value, comments=True)
                    break
                except ValueError:
                    if index >= len(lines):
                        raise ValueError("unclosed quote for %s in %s" % (key, path)) from None
                    value += "\n" + lines[index]
                    index += 1
            config[key] = parts[0] if parts else ""
    for key in DEFAULTS:
        if key in os.environ:
            config[key] = os.environ[key]
    return config


# --------------------------------------------------------------------------- parsing


def _b64decode(text: str) -> bytes:
    text = text.strip().replace("\n", "").replace("\r", "")
    text += "=" * (-len(text) % 4)
    if "-" in text or "_" in text:
        return base64.urlsafe_b64decode(text)
    return base64.b64decode(text)


def decode_subscription(body: bytes) -> List[str]:
    """Return proxy URIs from a subscription body (base64 list, plain list, or Xray JSON)."""
    text = body.decode("utf-8", errors="replace").strip()
    if text.startswith("[") or text.startswith("{"):
        try:
            return ["json:" + json.dumps(item) for item in _json_outbounds(json.loads(text))]
        except ValueError:
            pass
    if "://" not in text:
        try:
            text = _b64decode(text).decode("utf-8", errors="replace")
        except (ValueError, binascii.Error):
            return []
    return [line.strip() for line in text.splitlines() if line.strip().split("://", 1)[0] in SUPPORTED_SCHEMES]


def _json_outbounds(data) -> List[dict]:
    configs = data if isinstance(data, list) else [data]
    found = []
    for config in configs:
        if not isinstance(config, dict):
            continue
        for outbound in config.get("outbounds", []):
            if outbound.get("protocol") in ("vless", "vmess", "trojan", "shadowsocks"):
                outbound = dict(outbound)
                outbound["_name"] = config.get("remarks") or outbound.get("tag") or "json"
                found.append(outbound)
                break
    return found


def _first(query: Dict[str, List[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        values = query.get(key)
        if values and values[0] != "":
            return values[0]
    return default


def _flat_settings(settings: dict) -> dict:
    """Outbound settings in the flat form; Xray 26.12 removed the vnext/servers lists."""
    for key in ("vnext", "servers"):
        if settings.get(key):
            server = dict(settings[key][0])
            users = server.pop("users", None) or [{}]
            flat = {name: value for name, value in settings.items() if name != key}
            return {**flat, **server, **users[0]}
    return settings


def _stream_settings(network: str, security: str, params: Dict[str, str]) -> dict:
    network = (network or "tcp").lower()
    if network == "splithttp":
        network = "xhttp"
    if network == "h2":
        network = "http"
    stream: dict = {"network": network}
    host, path = params.get("host", ""), params.get("path", "")
    if network == "ws":
        stream["wsSettings"] = {"path": path or "/", **({"host": host} if host else {})}
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": params.get("serviceName", "") or path,
                                  "multiMode": params.get("mode", "") == "multi"}
    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path or "/", **({"host": host} if host else {})}
    elif network == "xhttp":
        settings = {"path": path or "/"}
        if host:
            settings["host"] = host
        if params.get("mode"):
            settings["mode"] = params["mode"]
        stream["xhttpSettings"] = settings
    elif network == "http":
        stream["httpSettings"] = {"path": path or "/", **({"host": host.split(",")} if host else {})}
    elif network == "kcp":
        stream["kcpSettings"] = {"header": {"type": params.get("headerType", "none") or "none"},
                                 **({"seed": params["seed"]} if params.get("seed") else {})}
    elif network == "tcp" and params.get("headerType") == "http":
        stream["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [path or "/"], "headers": {"Host": host.split(",") if host else []}}}}

    security = (security or "none").lower()
    if security == "tls":
        tls = {"serverName": params.get("sni", "") or host or params.get("address", "")}
        if params.get("fp"):
            tls["fingerprint"] = params["fp"]
        if params.get("alpn"):
            tls["alpn"] = params["alpn"].split(",")
        if params.get("allowInsecure") in ("1", "true"):
            tls["allowInsecure"] = True
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": params.get("sni", ""),
            "fingerprint": params.get("fp", "") or "chrome",
            "publicKey": params.get("pbk", ""),
            "shortId": params.get("sid", ""),
            "spiderX": params.get("spx", ""),
        }
    return stream


def parse_uri(uri: str) -> Tuple[str, dict]:
    """Parse one proxy URI into (display name, Xray outbound without tag). Raises ValueError."""
    if uri.startswith("json:"):
        outbound = json.loads(uri[5:])
        name = str(outbound.pop("_name", "json"))
        outbound.pop("tag", None)
        outbound["settings"] = _flat_settings(outbound.get("settings", {}))
        return name, outbound
    scheme = uri.split("://", 1)[0].lower()
    if scheme == "vmess":
        return _parse_vmess(uri)
    if scheme == "ss":
        uri = _expand_legacy_ss(uri)
    parsed = urllib.parse.urlsplit(uri)
    name = urllib.parse.unquote(parsed.fragment) or parsed.hostname or scheme
    if not parsed.hostname or not parsed.port:
        raise ValueError("missing host or port")
    query = urllib.parse.parse_qs(parsed.query)
    params = {key: _first(query, key) for key in query}
    params["address"] = parsed.hostname
    if scheme == "vless":
        user = {"id": urllib.parse.unquote(parsed.username or ""),
                "encryption": params.get("encryption", "none") or "none"}
        if params.get("flow"):
            user["flow"] = params["flow"]
        outbound = {"protocol": "vless", "settings": {
            "address": parsed.hostname, "port": parsed.port, **user}}
        outbound["streamSettings"] = _stream_settings(params.get("type", "tcp"), params.get("security", "none"), params)
    elif scheme == "trojan":
        outbound = {"protocol": "trojan", "settings": {
            "address": parsed.hostname, "port": parsed.port,
            "password": urllib.parse.unquote(parsed.username or "")}}
        outbound["streamSettings"] = _stream_settings(params.get("type", "tcp"), params.get("security", "tls"), params)
    elif scheme == "ss":
        method, password = _ss_credentials(uri, parsed)
        outbound = {"protocol": "shadowsocks", "settings": {
            "address": parsed.hostname, "port": parsed.port, "method": method, "password": password}}
    else:
        raise ValueError("unsupported scheme")
    return name, outbound


def _expand_legacy_ss(uri: str) -> str:
    """Turn the legacy ss://BASE64(method:password@host:port)#name form into SIP002."""
    body, _, fragment = uri[5:].partition("#")
    body, _, query = body.partition("?")
    if "@" in body:
        return uri
    decoded = _b64decode(body).decode("utf-8")
    userinfo, _, hostport = decoded.rpartition("@")
    method, _, password = userinfo.partition(":")
    rebuilt = "ss://%s:%s@%s" % (urllib.parse.quote(method, safe=""), urllib.parse.quote(password, safe=""), hostport)
    return rebuilt + ("?" + query if query else "") + ("#" + fragment if fragment else "")


def _ss_credentials(uri: str, parsed: urllib.parse.SplitResult) -> Tuple[str, str]:
    userinfo = urllib.parse.unquote(parsed.username or "")
    if parsed.password is not None:  # SIP002 plain form: method:password@host:port
        return userinfo, urllib.parse.unquote(parsed.password)
    decoded = _b64decode(userinfo).decode("utf-8")
    method, _, password = decoded.partition(":")
    if not password:
        raise ValueError("bad ss credentials")
    return method, password


def _parse_vmess(uri: str) -> Tuple[str, dict]:
    payload = uri.split("://", 1)[1].split("#", 1)[0]
    data = json.loads(_b64decode(payload).decode("utf-8"))
    address, port = data.get("add", ""), int(data.get("port", 0))
    if not address or not port:
        raise ValueError("missing host or port")
    params = {
        "address": address,
        "host": str(data.get("host", "")),
        "path": str(data.get("path", "")),
        "sni": str(data.get("sni", "")),
        "alpn": str(data.get("alpn", "")),
        "fp": str(data.get("fp", "")),
        "headerType": str(data.get("type", "")),
        "serviceName": str(data.get("path", "")) if data.get("net") == "grpc" else "",
    }
    user = {"id": data.get("id", ""), "security": data.get("scy", "auto") or "auto"}
    outbound = {"protocol": "vmess", "settings": {"address": address, "port": port, **user},
                "streamSettings": _stream_settings(str(data.get("net", "tcp")), str(data.get("tls", "") or "none"), params)}
    return str(data.get("ps", "") or address), outbound


def outbound_host(outbound: dict) -> str:
    settings = outbound.get("settings", {})
    return "%s:%s" % (settings["address"], settings.get("port")) if settings.get("address") else "?"


def parse_nodes(uris: List[str], include: str = "", exclude: str = "") -> List[Tuple[str, dict]]:
    nodes, seen = [], set()
    for uri in uris:
        try:
            name, outbound = parse_uri(uri)
        except (ValueError, KeyError, TypeError, UnicodeDecodeError, binascii.Error):
            continue
        if include and not any(word.lower() in name.lower() for word in include.split(",") if word):
            continue
        if exclude and any(word.lower() in name.lower() for word in exclude.split(",") if word):
            continue
        key = json.dumps(outbound, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        nodes.append((name, outbound))
    return nodes


# --------------------------------------------------------------------------- xray configs


def live_config(outbound: dict, listen: str, port: int) -> dict:
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "http-in", "listen": listen, "port": port, "protocol": "http", "settings": {}}],
        "outbounds": [dict(outbound, tag="proxy"), {"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["http-in"], "outboundTag": "proxy"}]},
    }


def probe_config(outbounds: List[dict], ports: List[int]) -> dict:
    inbounds, rules, tagged = [], [], []
    for index, (outbound, port) in enumerate(zip(outbounds, ports)):
        inbounds.append({"tag": "in%d" % index, "listen": "127.0.0.1", "port": port, "protocol": "http", "settings": {}})
        tagged.append(dict(outbound, tag="out%d" % index))
        rules.append({"type": "field", "inboundTag": ["in%d" % index], "outboundTag": "out%d" % index})
    return {"log": {"loglevel": "none"}, "inbounds": inbounds,
            "outbounds": tagged + [{"tag": "block", "protocol": "blackhole"}], "routing": {"rules": rules}}


def free_ports(count: int) -> List[int]:
    sockets, ports = [], []
    try:
        for _ in range(count):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
            ports.append(sock.getsockname()[1])
    finally:
        for sock in sockets:
            sock.close()
    return ports


# --------------------------------------------------------------------------- network


def fetch(url: str, proxy: Optional[str], timeout: float, user_agent: str = "proxy-keeper") -> bytes:
    handlers = [urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with opener.open(request, timeout=timeout) as response:
        return response.read(1 << 22)


def measure(proxy: str, test_url: str, timeout: float) -> Optional[float]:
    """Best of two real-delay requests through the proxy, in milliseconds; None if both fail."""
    best = None
    for _ in range(2):
        started = time.monotonic()
        try:
            fetch(test_url, proxy, timeout)
        except Exception:  # noqa: BLE001 - any failure means the node does not work
            continue
        elapsed = (time.monotonic() - started) * 1000
        best = elapsed if best is None else min(best, elapsed)
    return best


def egress_ip(proxy: str, config: Dict[str, str], timeout: float) -> Optional[str]:
    try:
        return fetch(config["IP_CHECK_URL"], proxy, timeout).decode().strip()
    except Exception:  # noqa: BLE001
        return None


def allowed_ips(config: Dict[str, str]) -> List[str]:
    return [ip.strip() for ip in config["EXPECTED_EGRESS_IPS"].split(",") if ip.strip()]


def xray_accepts(config: Dict[str, str], outbound: dict) -> bool:
    """Ask Xray to validate a config holding only this outbound."""
    with tempfile.TemporaryDirectory(prefix="proxy-keeper-") as workdir:
        path = os.path.join(workdir, "node.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"outbounds": [outbound]}, handle)
        return subprocess.call([config["XRAY_BIN"], "run", "-test", "-c", path],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0


def usable_nodes(nodes: List[Tuple[str, dict]], config: Dict[str, str]) -> List[Tuple[str, dict]]:
    """Drop nodes this Xray version rejects; one of them would stop the shared probe process."""
    usable = []
    for name, outbound in nodes:
        if xray_accepts(config, outbound):
            usable.append((name, outbound))
        else:
            log("probe: xray rejects the config of %s; skipping it" % name)
    return usable


def probe_nodes(nodes: List[Tuple[str, dict]], config: Dict[str, str],
                show_egress: bool = False) -> List[Tuple[float, int, Optional[str]]]:
    """Real-delay test every node through one temporary Xray process.

    Returns (latency_ms, node_index, egress_ip) for every working, allowed node, fastest first.
    """
    if not nodes:
        return []
    timeout = float(config["PROBE_TIMEOUT"])
    ports = free_ports(len(nodes))
    results = []
    with tempfile.TemporaryDirectory(prefix="proxy-keeper-") as workdir:
        path = os.path.join(workdir, "probe.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(probe_config([outbound for _, outbound in nodes], ports), handle)
        process = subprocess.Popen([config["XRAY_BIN"], "run", "-c", path],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            if not _wait_port(ports[0], 10, process):
                error = process.stderr.read().decode(errors="replace")[-500:] if process.poll() is not None else ""
                log("probe: temporary xray did not start " + error.strip())
                return []
            wanted = allowed_ips(config)

            def check(index: int):
                proxy = "http://127.0.0.1:%d" % ports[index]
                latency = measure(proxy, config["TEST_URL"], timeout)
                if latency is None:
                    return None
                ip = egress_ip(proxy, config, timeout) if wanted or show_egress else None
                if wanted and ip not in wanted:
                    log("probe: %s works (%.0f ms) but egress is not allowed" % (nodes[index][0], latency))
                    return None
                return (latency, index, ip)

            workers = max(1, int(config["PROBE_CONCURRENCY"]))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                for result in pool.map(check, range(len(nodes))):
                    if result:
                        results.append(result)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
    return sorted(results)


def _wait_port(port: int, seconds: float, process: Optional[subprocess.Popen] = None) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            return False
        with socket.socket() as sock:
            sock.settimeout(0.5)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


# --------------------------------------------------------------------------- state and actions


def state_path(config: Dict[str, str], name: str) -> str:
    return os.path.join(config["STATE_DIR"], name)


def read_state(config: Dict[str, str]) -> dict:
    try:
        with open(state_path(config, "state.json"), encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def write_private(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    temp = path + ".tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.replace(temp, path)


def save_state(config: Dict[str, str], state: dict) -> None:
    write_private(state_path(config, "state.json"), json.dumps(state, indent=2).encode())


def live_proxy(config: Dict[str, str]) -> str:
    return "http://127.0.0.1:%s" % config["PORT"]


def health_check(config: Dict[str, str]) -> Tuple[bool, str]:
    proxy = live_proxy(config)
    latency = measure(proxy, config["TEST_URL"], float(config["PROBE_TIMEOUT"]))
    if latency is None:
        return False, "test URL unreachable through the live proxy"
    wanted = allowed_ips(config)
    if wanted:
        ip = egress_ip(proxy, config, float(config["PROBE_TIMEOUT"]))
        if ip not in wanted:
            return False, "egress IP %s is not in EXPECTED_EGRESS_IPS" % (ip or "unknown")
    return True, "%.0f ms" % latency


def subscription_urls(config: Dict[str, str]) -> List[str]:
    """SUBSCRIPTION_URL plus SUBSCRIPTION_URLS (comma, space or newline separated)."""
    raw = config.get("SUBSCRIPTION_URL", "") + "\n" + config.get("SUBSCRIPTION_URLS", "")
    urls = []
    for part in raw.replace(",", "\n").split():
        if part and part not in urls:
            urls.append(part)
    return urls


def load_subscription(config: Dict[str, str]) -> List[str]:
    """Nodes from every subscription; each falls back to its own last good copy."""
    uris: List[str] = []
    for number, url in enumerate(subscription_urls(config), start=1):
        digest = hashlib.sha256(url.encode()).hexdigest()[:16]
        cache = state_path(config, "subscription-%s.cache" % digest)
        body = None
        # Direct first; if the panel is blocked here, through the live proxy (if it still works).
        for proxy in (None, live_proxy(config)):
            try:
                fetched = fetch(url, proxy, 20, config["SUBSCRIPTION_USER_AGENT"])
            except Exception as error:  # noqa: BLE001
                log("subscription %d: fetch %s failed (%s)" % (number, "via proxy" if proxy else "direct",
                                                               type(error).__name__))
                continue
            if decode_subscription(fetched):
                body = fetched
                write_private(cache, body)
                break
            log("subscription %d: fetched body contains no supported node" % number)
        if body is None:
            try:
                with open(cache, "rb") as handle:
                    body = handle.read()
                log("subscription %d: using last good copy" % number)
            except OSError:
                log("subscription %d: no cached copy" % number)
                continue
        found = decode_subscription(body)
        log("subscription %d: %d node URI(s)" % (number, len(found)))
        uris.extend(found)
    if not uris:
        log("subscription: no nodes from any subscription (is SUBSCRIPTION_URLS set?)")
    return uris


def systemctl(*args: str) -> int:
    return subprocess.call(["systemctl", *args])


def switch(config: Dict[str, str], state: dict) -> bool:
    nodes = parse_nodes(load_subscription(config), config["INCLUDE_NAME"], config["EXCLUDE_NAME"])
    log("refresh: %d node(s) parsed" % len(nodes))
    nodes = usable_nodes(nodes, config)
    ranked = probe_nodes(nodes, config)
    if not ranked:
        log("refresh: no working node; keeping the current config")
        return False
    for latency, index, ip in ranked[:5]:
        log("refresh: candidate %s (%s) %.0f ms%s" % (nodes[index][0], outbound_host(nodes[index][1]), latency,
                                                     " egress=" + ip if ip else ""))
    for _latency, index, _ip in ranked[:3]:
        name, outbound = nodes[index]
        data = json.dumps(live_config(outbound, config["LISTEN"], int(config["PORT"])), indent=2).encode()
        previous = None
        if os.path.exists(config["XRAY_CONFIG"]):
            with open(config["XRAY_CONFIG"], "rb") as handle:
                previous = handle.read()
        write_private(config["XRAY_CONFIG"], data)
        if subprocess.call([config["XRAY_BIN"], "run", "-test", "-c", config["XRAY_CONFIG"]],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
            log("refresh: xray rejected the config for %s" % name)
            if previous is not None:
                write_private(config["XRAY_CONFIG"], previous)
            continue
        systemctl("restart", config["XRAY_SERVICE"])
        _wait_port(int(config["PORT"]), 10)
        healthy, detail = health_check(config)
        if healthy:
            log("refresh: switched to %s (%s), %s" % (name, outbound_host(outbound), detail))
            state.update(node=name, host=outbound_host(outbound), switched_at=int(time.time()), failures=0)
            return True
        log("refresh: %s failed after switching (%s)" % (name, detail))
    return False


def run_check(config: Dict[str, str], force: bool = False) -> int:
    state = read_state(config)
    if not os.path.exists(config["XRAY_CONFIG"]):
        log("check: no live config yet; picking a node")
        force = True
    if not force:
        if systemctl("is-active", "--quiet", config["XRAY_SERVICE"]) != 0:
            log("check: %s is not active; starting it" % config["XRAY_SERVICE"])
            systemctl("restart", config["XRAY_SERVICE"])
            _wait_port(int(config["PORT"]), 10)
        healthy, detail = health_check(config)
        refresh_hours = float(config["REFRESH_HOURS"])
        due = refresh_hours > 0 and time.time() - state.get("switched_at", 0) >= refresh_hours * 3600
        if healthy and not due:
            if state.get("failures"):
                state["failures"] = 0
                save_state(config, state)
            log("check: healthy via %s, %s" % (state.get("node", "current node"), detail))
            return 0
        if not healthy:
            state["failures"] = int(state.get("failures", 0)) + 1
            log("check: unhealthy (%s), failure %d/%s" % (detail, state["failures"], config["FAILS_BEFORE_SWITCH"]))
            if state["failures"] < int(config["FAILS_BEFORE_SWITCH"]):
                save_state(config, state)
                return 1
        else:
            log("check: periodic refresh is due")
    switched = switch(config, state)
    save_state(config, state)
    return 0 if switched else 2


def run_list(config: Dict[str, str]) -> int:
    nodes = parse_nodes(load_subscription(config), config["INCLUDE_NAME"], config["EXCLUDE_NAME"])
    nodes = usable_nodes(nodes, config)
    ranked = {index: (latency, ip) for latency, index, ip in probe_nodes(nodes, config, show_egress=True)}
    for index, (name, outbound) in enumerate(nodes):
        latency, ip = ranked.get(index, (None, None))
        print("%-40s %-28s %s%s" % (name[:40], outbound_host(outbound),
                                    "%.0f ms" % latency if latency is not None else "FAIL",
                                    " egress=" + ip if ip else ""))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs="?", default="check", choices=("check", "refresh", "list", "status"),
                        help="check (default, for the timer), refresh (force a switch), "
                             "list (test every node, change nothing), status")
    parser.add_argument("--config", default=os.environ.get("PROXY_KEEPER_CONFIG", "/etc/proxy-keeper/config.env"))
    args = parser.parse_args(argv)
    config = load_config(args.config)
    if args.command == "status":
        healthy, detail = health_check(config)
        print(json.dumps({"healthy": healthy, "detail": detail, **read_state(config)}, indent=2))
        return 0 if healthy else 1
    if args.command == "list":
        return run_list(config)
    return run_check(config, force=args.command == "refresh")


if __name__ == "__main__":
    sys.exit(main())

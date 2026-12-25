import base64
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import proxy_keeper as pk  # noqa: E402

UUID = "11111111-2222-3333-4444-555555555555"
VLESS_REALITY = (
    "vless://%s@reality.example.com:443?type=tcp&security=reality&sni=www.microsoft.com"
    "&fp=chrome&pbk=PUBKEY&sid=ab12&flow=xtls-rprx-vision&encryption=none#DE%%20Reality" % UUID
)
VLESS_WS_TLS = "vless://%s@ws.example.com:8443?type=ws&security=tls&path=%%2Fws&host=cdn.example.com#WS" % UUID
TROJAN = "trojan://secret@tj.example.com:443?sni=tj.example.com#Trojan"
VMESS = "vmess://" + base64.b64encode(json.dumps({
    "v": "2", "ps": "VM grpc", "add": "vm.example.com", "port": "2053", "id": UUID, "aid": "0",
    "net": "grpc", "path": "svc", "tls": "tls", "sni": "vm.example.com",
}).encode()).decode()
SS_SIP002 = "ss://" + base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:pw").decode().rstrip("=") + "@ss.example.com:8388#SS"
SS_LEGACY = "ss://" + base64.b64encode(b"aes-256-gcm:p@ss@old.example.com:8389").decode() + "#Old"


class ParseTests(unittest.TestCase):
    def test_base64_subscription_keeps_supported_lines(self):
        body = base64.b64encode("\n".join([VLESS_REALITY, "hysteria2://x@h:1#skip", TROJAN]).encode())
        self.assertEqual(pk.decode_subscription(body), [VLESS_REALITY, TROJAN])

    def test_plain_and_unpadded_urlsafe_subscriptions(self):
        self.assertEqual(pk.decode_subscription((VLESS_WS_TLS + "\n").encode()), [VLESS_WS_TLS])
        unpadded = base64.urlsafe_b64encode(SS_SIP002.encode()).rstrip(b"=")
        self.assertEqual(pk.decode_subscription(unpadded), [SS_SIP002])

    def test_vless_reality(self):
        name, out = pk.parse_uri(VLESS_REALITY)
        self.assertEqual(name, "DE Reality")
        self.assertEqual(out["settings"], {"address": "reality.example.com", "port": 443, "id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"})
        reality = out["streamSettings"]["realitySettings"]
        self.assertEqual((reality["publicKey"], reality["shortId"], reality["serverName"]),
                         ("PUBKEY", "ab12", "www.microsoft.com"))

    def test_vless_ws_tls_uses_host_for_sni(self):
        _, out = pk.parse_uri(VLESS_WS_TLS)
        stream = out["streamSettings"]
        self.assertEqual(stream["wsSettings"], {"path": "/ws", "host": "cdn.example.com"})
        self.assertEqual(stream["tlsSettings"]["serverName"], "cdn.example.com")

    def test_trojan_defaults_to_tls(self):
        _, out = pk.parse_uri(TROJAN)
        self.assertEqual(out["settings"]["password"], "secret")
        self.assertEqual(out["streamSettings"]["security"], "tls")

    def test_vmess_grpc(self):
        name, out = pk.parse_uri(VMESS)
        self.assertEqual(name, "VM grpc")
        self.assertEqual(out["streamSettings"]["grpcSettings"]["serviceName"], "svc")
        self.assertEqual(out["settings"]["port"], 2053)

    def test_shadowsocks_both_forms(self):
        _, out = pk.parse_uri(SS_SIP002)
        self.assertEqual(out["settings"]["method"], "chacha20-ietf-poly1305")
        _, out = pk.parse_uri(SS_LEGACY)
        server = out["settings"]
        self.assertEqual((server["address"], server["port"], server["password"]), ("old.example.com", 8389, "p@ss"))

    def test_parse_nodes_skips_broken_dedupes_and_filters(self):
        nodes = pk.parse_nodes([VLESS_REALITY, VLESS_REALITY, "vless://broken", TROJAN], exclude="trojan")
        self.assertEqual([name for name, _ in nodes], ["DE Reality"])

    def test_json_subscription(self):
        body = json.dumps([{"remarks": "J1", "outbounds": [
            {"protocol": "vless", "tag": "proxy", "settings": {"vnext": []}}, {"protocol": "freedom"}]}]).encode()
        name, out = pk.parse_uri(pk.decode_subscription(body)[0])
        self.assertEqual((name, out["protocol"], "tag" in out), ("J1", "vless", False))

    def test_json_subscription_old_lists_become_flat(self):
        vless = {"protocol": "vless", "settings": {"vnext": [
            {"address": "a.example.com", "port": 443, "users": [{"id": UUID, "encryption": "none"}]}]}}
        trojan = {"protocol": "trojan", "settings": {"servers": [
            {"address": "b.example.com", "port": 8443, "password": "x"}]}}
        body = json.dumps([{"outbounds": [vless]}, {"outbounds": [trojan]}]).encode()
        outs = [out for _, out in pk.parse_nodes(pk.decode_subscription(body))]
        self.assertEqual(outs[0]["settings"], {"address": "a.example.com", "port": 443, "id": UUID, "encryption": "none"})
        self.assertEqual(outs[1]["settings"], {"address": "b.example.com", "port": 8443, "password": "x"})
        self.assertEqual(pk.outbound_host(outs[1]), "b.example.com:8443")


class ConfigTests(unittest.TestCase):
    def test_live_config_routes_http_inbound_to_node(self):
        _, out = pk.parse_uri(TROJAN)
        config = pk.live_config(out, "0.0.0.0", 10809)
        self.assertEqual(config["inbounds"][0]["listen"], "0.0.0.0")
        self.assertEqual(config["inbounds"][0]["port"], 10809)
        self.assertEqual(config["outbounds"][0]["tag"], "proxy")
        self.assertEqual(config["routing"]["rules"][0]["outboundTag"], "proxy")

    def test_probe_config_one_inbound_per_node(self):
        outs = [pk.parse_uri(u)[1] for u in (TROJAN, VLESS_WS_TLS)]
        config = pk.probe_config(outs, [20001, 20002])
        self.assertEqual([i["port"] for i in config["inbounds"]], [20001, 20002])
        self.assertTrue(all(i["listen"] == "127.0.0.1" for i in config["inbounds"]))
        self.assertEqual([r["outboundTag"] for r in config["routing"]["rules"]], ["out0", "out1"])

    def test_load_config_reads_quoted_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.env")
            with open(path, "w") as handle:
                handle.write("# comment\nSUBSCRIPTION_URL='https://x/sub?a=1&b=2'\nPORT=1080\n")
            with mock.patch.dict(os.environ, {}, clear=True):
                config = pk.load_config(path)
        self.assertEqual(config["SUBSCRIPTION_URL"], "https://x/sub?a=1&b=2")
        self.assertEqual(config["PORT"], "1080")


class CheckFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = dict(pk.DEFAULTS, STATE_DIR=self.tmp.name, XRAY_CONFIG=os.path.join(self.tmp.name, "xray.json"))
        with open(self.config["XRAY_CONFIG"], "w") as handle:
            handle.write("{}")
        patcher = mock.patch.object(pk, "systemctl", return_value=0)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_healthy_does_not_switch(self):
        with mock.patch.object(pk, "health_check", return_value=(True, "40 ms")), \
                mock.patch.object(pk, "switch") as switch:
            self.assertEqual(pk.run_check(self.config), 0)
        switch.assert_not_called()

    def test_switches_only_after_threshold(self):
        with mock.patch.object(pk, "health_check", return_value=(False, "down")), \
                mock.patch.object(pk, "switch", return_value=True) as switch:
            self.assertEqual(pk.run_check(self.config), 1)
            switch.assert_not_called()
            self.assertEqual(pk.run_check(self.config), 0)
            switch.assert_called_once()

    def test_missing_live_config_switches_immediately(self):
        os.remove(self.config["XRAY_CONFIG"])
        with mock.patch.object(pk, "switch", return_value=True) as switch:
            self.assertEqual(pk.run_check(self.config), 0)
        switch.assert_called_once()

    def test_subscription_fetch_failure_uses_cache(self):
        self.config["SUBSCRIPTION_URLS"] = "https://sub.invalid/x"
        with mock.patch.object(pk, "fetch", return_value=base64.b64encode(TROJAN.encode())):
            self.assertEqual(pk.load_subscription(self.config), [TROJAN])
        with mock.patch.object(pk, "fetch", side_effect=OSError("blocked")) as fetch:
            self.assertEqual(pk.load_subscription(self.config), [TROJAN])
        self.assertEqual([call.args[1] for call in fetch.call_args_list], [None, "http://127.0.0.1:10809"])

    def test_multiple_subscriptions_are_merged(self):
        self.config["SUBSCRIPTION_URL"] = "https://a/sub"
        self.config["SUBSCRIPTION_URLS"] = "\nhttps://b/sub, https://a/sub\n"
        bodies = {"https://a/sub": TROJAN.encode(), "https://b/sub": base64.b64encode(VLESS_WS_TLS.encode())}
        with mock.patch.object(pk, "fetch", side_effect=lambda url, *a: bodies[url]):
            self.assertEqual(pk.load_subscription(self.config), [TROJAN, VLESS_WS_TLS])

    def test_multiline_quoted_config_value(self):
        path = os.path.join(self.tmp.name, "multi.env")
        with open(path, "w") as handle:
            handle.write("SUBSCRIPTION_URLS='\nhttps://a/sub?x=1&y=2\nhttps://b/sub\n'\nPORT=1081\n")
        with mock.patch.dict(os.environ, {}, clear=True):
            config = pk.load_config(path)
        self.assertEqual(pk.subscription_urls(config), ["https://a/sub?x=1&y=2", "https://b/sub"])
        self.assertEqual(config["PORT"], "1081")

    def test_switch_picks_fastest_and_falls_back_to_next(self):
        nodes_uris = [TROJAN, VLESS_WS_TLS]
        ranked = [(50.0, 1, None), (90.0, 0, None)]
        health = iter([(False, "dead"), (True, "95 ms")])
        state = {}
        with mock.patch.object(pk, "load_subscription", return_value=nodes_uris), \
                mock.patch.object(pk, "xray_accepts", return_value=True), \
                mock.patch.object(pk, "probe_nodes", return_value=ranked), \
                mock.patch.object(pk.subprocess, "call", return_value=0), \
                mock.patch.object(pk, "_wait_port", return_value=True), \
                mock.patch.object(pk, "health_check", side_effect=lambda c: next(health)):
            self.assertTrue(pk.switch(self.config, state))
        self.assertEqual(state["node"], "Trojan")
        with open(self.config["XRAY_CONFIG"]) as handle:
            live = json.load(handle)
        self.assertEqual(live["outbounds"][0]["protocol"], "trojan")

    def test_node_rejected_by_xray_is_skipped(self):
        nodes = pk.parse_nodes([TROJAN, VLESS_WS_TLS])
        with mock.patch.object(pk, "xray_accepts", side_effect=[False, True]):
            self.assertEqual([name for name, _ in pk.usable_nodes(nodes, self.config)], ["WS"])

    def test_no_working_node_keeps_config(self):
        with mock.patch.object(pk, "load_subscription", return_value=[TROJAN]), \
                mock.patch.object(pk, "xray_accepts", return_value=True), \
                mock.patch.object(pk, "probe_nodes", return_value=[]):
            self.assertFalse(pk.switch(self.config, {}))
        with open(self.config["XRAY_CONFIG"]) as handle:
            self.assertEqual(handle.read(), "{}")


if __name__ == "__main__":
    unittest.main()

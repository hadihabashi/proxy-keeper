"""Tests for proxy-keeper-allow that need no root and no iptables (the `rules` command)."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "proxy-keeper-allow")
BASH = shutil.which("bash")


@unittest.skipUnless(BASH and os.name == "posix", "needs bash on a POSIX host")
class AllowRulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.allow = os.path.join(self.tmp, "allowed-clients.txt")
        self.config = os.path.join(self.tmp, "config.env")
        with open(self.config, "w") as handle:
            handle.write("SUBSCRIPTION_URLS='\nhttps://example.com/sub/x\n'\nPORT=10900\n")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_script(self, *args):
        env = dict(os.environ, PK_ALLOW_FILE=self.allow, PK_CONFIG=self.config, PK_LIB_DIR=ROOT)
        env.pop("PORT", None)
        return subprocess.run([BASH, SCRIPT, *args], env=env, capture_output=True, text=True)

    def write_allow(self, text):
        with open(self.allow, "w") as handle:
            handle.write(text)

    def test_rules_have_builtins_entries_and_final_drop(self):
        self.write_allow("# clients\n192.0.2.1  # router hairpin\n\n  10.1.2.0/24 office\n")
        result = self.run_script("rules")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "# IPv4 (iptables-restore --noflush)",
            "*filter",
            ":PROXY_KEEPER_ALLOW - [0:0]",
            "-A PROXY_KEEPER_ALLOW -s 127.0.0.0/8 -j ACCEPT",
            "-A PROXY_KEEPER_ALLOW -s 172.16.0.0/12 -j ACCEPT",
            "-A PROXY_KEEPER_ALLOW -s 192.0.2.1 -j ACCEPT",
            "-A PROXY_KEEPER_ALLOW -s 10.1.2.0/24 -j ACCEPT",
            "-A PROXY_KEEPER_ALLOW -j DROP",
            "COMMIT",
            "# IPv6 (ip6tables-restore --noflush)",
            "*filter",
            ":PROXY_KEEPER_ALLOW - [0:0]",
            "-A PROXY_KEEPER_ALLOW -s ::1/128 -j ACCEPT",
            "-A PROXY_KEEPER_ALLOW -j DROP",
            "COMMIT",
            "# jump in both: -I INPUT -p tcp -m tcp --dport 10900 -j PROXY_KEEPER_ALLOW",
        ])

    def test_missing_file_allows_only_builtins(self):
        result = self.run_script("rules")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("192.168", result.stdout)

    def test_invalid_entries_are_rejected(self):
        for bad in ("10.1.2.3/24", "999.1.1.1", "0.0.0.0/0", "::1", "evil;rm"):
            self.write_allow(bad + "\n")
            result = self.run_script("rules")
            self.assertNotEqual(result.returncode, 0, bad)
            self.assertNotIn("COMMIT", result.stdout, bad)

    def test_unknown_command_prints_usage(self):
        result = self.run_script("bogus")
        self.assertEqual(result.returncode, 2)
        self.assertIn("proxy-keeper-allow add", result.stderr)


if __name__ == "__main__":
    unittest.main()

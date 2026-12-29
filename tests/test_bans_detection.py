"""Per-site CrowdSec sensitivity, and never-ban entries that expire.

Run with:  uv run --frozen python -m unittest tests.test_bans_detection -v
"""
import json
import os
import unittest
from datetime import timedelta
from unittest import mock

import tests._env as env
from tests import _bans, _crowdsec

from src import audit
from src.bans import allowlist, detection, fsio, protected, render, service, store

SITE = ("example.com {{\n\timport {d}/bans-manual*.caddy\n\timport {d}/bans-crowdsec*.caddy\n"
        "\trespond 200\n}}\n").format(d=env.BANS_DIR)
ACTOR = "admin@example.com"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


class Case(unittest.TestCase):
    def setUp(self):
        _bans.reset(SITE)
        _bans.fresh_audit(self)
        service.reset_caches()
        self.addCleanup(service.reset_caches)
        p = mock.patch.object(protected, "read_docker_networks", lambda: [])
        p.start()
        self.addCleanup(p.stop)
        self.caddy = _bans.FakeCaddy().install(self)
        _crowdsec.enable(self)

    def policy(self, name="crowdsec"):
        return (fsio.read_bytes(render.SOURCES[name].path) or b"").decode()

    def events(self):
        return [(e["action"], e["detail"]) for e in audit.iter_entries()]


class DetectionTest(Case):
    def test_a_level_is_rendered_for_its_hosts_only_and_standard_removes_it(self):
        for host, level in (("b.example.com", "relaxed"), ("a.example.com", "relaxed"), ("c.example.org", "off")):
            body, status = service.set_detection({"host": host, "level": level}, ACTOR)
            self.assertEqual(status, 200, body)
        self.assertIn("@caddy_console_crowdsec_rules_relaxed host a.example.com b.example.com\n"
                      "log_append @caddy_console_crowdsec_rules_relaxed caddy_console_rules relaxed\n", self.policy())
        self.assertIn("@caddy_console_crowdsec_rules_off host c.example.org\n", self.policy())
        self.assertNotIn("caddy_console_rules", self.policy("manual"))
        self.assertEqual(detection.load(), {"a.example.com": "relaxed", "b.example.com": "relaxed", "c.example.org": "off"})
        self.assertIn(("detection_changed", "c.example.org off"), self.events())
        for host in list(detection.load()):
            service.set_detection({"host": host, "level": "standard"}, ACTOR)
        self.assertEqual(detection.load(), {})
        self.assertNotIn("caddy_console_rules", self.policy())

    def test_later_transactions_keep_it(self):
        service.set_detection({"host": "a.example.com", "level": "off"}, ACTOR)
        service.apply_crowdsec([_crowdsec.accepted("203.0.113.9", 1)], snapshot=True)
        self.assertIn("caddy_console_rules off", self.policy())
        self.assertIn("203.0.113.9", self.policy())

    def test_input_that_could_change_the_caddyfile_is_refused(self):
        for host in ("a b", "a\nb", "a{b", "{env.X}", "", None, "x" * 254, "a..b", "-a.com", "*", 5,
                     "*.example.com"):
            with self.subTest(host=host):
                body, status = service.set_detection({"host": host, "level": "off"}, ACTOR)
                self.assertEqual((status, body["code"]), (400, "invalid_host"))
        self.assertEqual(service.set_detection({"host": "a.example.com", "level": "x"}, ACTOR)[0]["code"], "invalid_level")
        self.assertEqual(service.set_detection(None, ACTOR)[1], 400)
        self.assertEqual(service.set_detection({"host": "A.Example.com", "level": "off"}, ACTOR)[1], 200)
        self.assertEqual(detection.load(), {"a.example.com": "off"})

    def test_a_damaged_file_means_standard_rules(self):
        for raw in (b"{", b'{"version":1,"sites":{"a{b":"off"}}', b'{"version":1,"sites":{"a.com":"x"}}', b"[]"):
            fsio.atomic_write(detection.PATH, raw, 0o600)
            self.assertEqual(detection.load(), {})

    def test_the_plugin_route_carries_it_too(self):
        data = render.render_plugin_route(["private_ranges"], {"a.example.com": "off"}).decode()
        self.assertIn("\t@caddy_console_plugin_rules_off host a.example.com\n"
                      "\tlog_append @caddy_console_plugin_rules_off caddy_console_rules off\n", data)

    def test_status_reports_levels_and_rules(self):
        service.set_detection({"host": "a.example.com", "level": "relaxed"}, ACTOR)
        self.assertEqual(service.status(None)["detection"], {"sites": {"a.example.com": "relaxed"}})

    def test_the_crowdsec_files_match_in_every_stack(self):
        files = {"zz-caddy-console-sensitivity.yaml": "crowdsec/parsers/s02-enrich/zz-caddy-console-sensitivity.yaml",
                 "caddy-console-relaxed.yaml": "crowdsec/scenarios/caddy-console-relaxed.yaml"}
        for name, path in files.items():
            want = read(path)
            self.assertIn(f"'{render.RULES_FIELD}'", want)
            self.assertIn(path, read("docker-compose.crowdsec.yaml"))
            for stack in ("docker-compose.nas.crowdsec.yaml", "docker-compose.nas.crowdsec-plugin.yaml"):
                block = read(stack).split(f"/{name} <<'")[1].split("\n", 1)[1]
                embedded = []
                for line in block.splitlines(True):
                    if line.strip() in ("PARSER", "SCENARIO"):
                        break
                    embedded.append(line[8:] if line.strip() else "\n")
                self.assertEqual("".join(embedded), want, (stack, name))


class ExpiringAllowlistTest(Case):
    IP = "198.51.100.7"

    def add(self, **kw):
        return service.add_allowlist({"value": self.IP, "note": "", **kw}, ACTOR)

    def test_durations(self):
        for duration, hours in (("4h", 4), ("8h", 8), ("12h", 12), ("24h", 24)):
            body, status = self.add(duration=duration)
            self.assertEqual(status, 201, body)
            e = body["entry"]
            self.assertEqual(store.parse_iso(e["expires_at"]) - store.parse_iso(e["created_at"]), timedelta(hours=hours))
            service.remove_allowlist(e["id"], ACTOR)
        for kw in ({}, {"duration": "never"}):
            e = self.add(**kw)[0]["entry"]
            self.assertIsNone(e["expires_at"])
            self.assertNotIn(b"expires_at", fsio.read_bytes(allowlist.PATH))      # an older console still reads it
            service.remove_allowlist(e["id"], ACTOR)
        self.assertEqual(self.add(duration="7y")[0]["code"], "invalid_duration")

    def test_an_expired_entry_is_removed_and_bans_apply_again(self):
        service.add_ban({"value": "198.51.100.0/24", "duration": "7d"}, ACTOR, None)
        self.add(duration="4h")
        self.assertIn(self.IP, self.policy("manual"))
        self.assertEqual(service.expire_tick(now=store.utc_now() + timedelta(hours=3)), "idle")
        self.assertEqual(service.expire_tick(now=store.utc_now() + timedelta(hours=5)), "applied")
        self.assertEqual(allowlist.load(), [])
        self.assertNotIn(self.IP, self.policy("manual"))
        self.assertIn(("allowlist_expired", self.IP), self.events())

    def test_an_expired_entry_protects_nothing_even_before_the_cleanup(self):
        self.add(duration="4h")
        doc = json.loads(fsio.read_bytes(allowlist.PATH))
        doc["entries"][0]["expires_at"] = store.iso(store.utc_now() - timedelta(minutes=1))
        fsio.atomic_write(allowlist.PATH, json.dumps(doc).encode(), 0o600)
        self.assertEqual(service.add_ban({"value": self.IP, "duration": "4h"}, ACTOR, None)[1], 201)
        self.assertEqual(self.add(duration="4h")[1], 201)
        self.assertEqual(len(allowlist.load()), 1)

    def test_the_plugin_allowlist_command_leaves_out_temporary_entries(self):
        self.add(duration="4h")
        service.add_allowlist({"value": "198.51.100.8"}, ACTOR)
        with mock.patch.object(service, "_plugin_active", lambda: True):
            command = service._plugin_status(None, store.load(), {}, "")["allowlist"]
        self.assertIn("198.51.100.8", command)
        self.assertNotIn(self.IP, command)

    def test_a_bad_expiry_is_corrupt(self):
        self.add(duration="4h")
        doc = json.loads(fsio.read_bytes(allowlist.PATH))
        doc["entries"][0]["expires_at"] = "soon"
        fsio.atomic_write(allowlist.PATH, json.dumps(doc).encode(), 0o600)
        with self.assertRaises(allowlist.Corrupt):
            allowlist.load()


if __name__ == "__main__":
    unittest.main()

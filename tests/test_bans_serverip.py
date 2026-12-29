"""The server's own public address is never banned: lookup parsing, the state
file, the shared transaction, address changes, failures and the off switch.

Run with:  uv run --frozen python -m unittest tests.test_bans_serverip -v
"""
import json
import os
import unittest
from datetime import timedelta
from unittest import mock

import requests

import tests._env as env
from tests import _bans, _crowdsec

from src import audit, config
from src.bans import fsio, profile, protected, render, serverip, service, store

SITE = ("example.com {{\n\timport {d}/bans-manual*.caddy\n\timport {d}/bans-crowdsec*.caddy\n"
        "\trespond 200\n}}\n").format(d=env.BANS_DIR)
ACTOR = "admin@example.com"
HOME, MOVED = "8.8.8.8", "9.9.9.9"


def trace(ip, warp="off", gateway="off"):
    return f"fl=1f1\nh=1.1.1.1\nip={ip}\nts=1.0\nwarp={warp}\ngateway={gateway}\n"


class Response:
    def __init__(self, text, status=200):
        self.status_code, self._body = status, text.encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_content(self, size):
        yield from (self._body[i:i + size] for i in range(0, len(self._body), size))


class Session:
    """One canned answer per family; an exception is raised, None is unreachable."""

    def __init__(self, v4=None, v6=None):
        self.answers, self.calls = {serverip.URLS["v4"]: v4, serverip.URLS["v6"]: v6}, []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        answer = self.answers[url]
        if answer is None:
            raise requests.ConnectionError("no route")
        return answer if isinstance(answer, Response) else Response(answer)


def exclusion(path):
    text = (fsio.read_bytes(path) or b"").decode()
    line = next((l for l in text.splitlines() if l.strip().startswith("not client_ip ")), "")
    return line.split()[2:]


class ParseTest(unittest.TestCase):
    def test_v4_is_a_single_address_and_v6_its_64(self):
        self.assertEqual(serverip.parse(trace(HOME), "v4"), HOME)
        self.assertEqual(serverip.parse(trace("2001:4860:1:2:aaaa::5"), "v6"), "2001:4860:1:2::/64")

    def test_refuses_anything_that_is_not_this_servers_own_public_address(self):
        for text, family in ((trace("192.168.1.5"), "v4"), (trace("100.64.1.1"), "v4"), (trace("127.0.0.1"), "v4"),
                             (trace("0.0.0.0/0"), "v4"), (trace("nope"), "v4"), ("h=1.1.1.1\n", "v4"), ("", "v4"),
                             (trace("2001:4860::1"), "v4"), (trace(HOME), "v6"), (trace("fd00::1"), "v6"),
                             (trace(HOME) + "ip=9.9.9.9\n", "v4"),
                             (trace("104.27.1.1"), "v4"),              # a Cloudflare edge address
                             (trace(HOME, warp="on"), "v4"), (trace(HOME, gateway="on"), "v4")):
            with self.subTest(text=text, family=family), self.assertRaises(serverip.LookupFailed):
                serverip.parse(text, family)

    def test_fetch_is_bounded_and_follows_no_redirect(self):
        s = Session(v4=trace(HOME))
        self.assertEqual(serverip.fetch(s, "v4"), HOME)
        kw = s.calls[0][1]
        self.assertFalse(kw["allow_redirects"])
        self.assertTrue(kw["timeout"])
        for bad in (Response(trace(HOME), 302), Response("x" * (serverip.MAX_BYTES + 1)), None):
            with self.subTest(bad=bad), self.assertRaises(serverip.LookupFailed):
                serverip.fetch(Session(v4=bad), "v4")


class StateTest(unittest.TestCase):
    def setUp(self):
        _bans.reset()

    def test_round_trip_and_damaged_files_protect_nothing(self):
        self.assertEqual(serverip.load(), {"v4": [], "v6": []})
        stored = {"v4": [HOME, MOVED], "v6": ["2001:4860:1:2::/64"]}
        fsio.atomic_write(serverip.PATH, serverip.dumps(stored), 0o600)
        self.assertEqual(serverip.load(), stored)
        self.assertEqual([str(n) for n in serverip.networks(stored)], [HOME + "/32", MOVED + "/32", "2001:4860:1:2::/64"])
        for broken in (b"{", b"[]", b'{"version":1,"v4":"0.0.0.0/0","v6":null}', b'{"version":1,"v4":"8.0.0.0/8","v6":null}',
                       b'{"version":1,"v4":null,"v6":"::/0"}', b'{"version":3,"v4":["8.8.8.8"],"v6":[]}',
                       b'{"version":2,"v4":"8.8.8.8","v6":[]}', b'{"version":2,"v4":["8.0.0.0/8"],"v6":[]}',
                       b'{"version":2,"v4":[null],"v6":[]}',
                       b'{"version":2,"v4":["8.8.8.1","8.8.8.2","8.8.8.3","8.8.8.4","8.8.8.5"],"v6":[]}'):
            with self.subTest(broken=broken):
                fsio.atomic_write(serverip.PATH, broken, 0o600)
                self.assertEqual(serverip.load(), {"v4": [], "v6": []})

    def test_the_first_release_wrote_one_address_per_family(self):
        fsio.atomic_write(serverip.PATH, b'{"version":1,"v4":"8.8.8.8","v6":null}', 0o600)
        self.assertEqual(serverip.load(), {"v4": [HOME], "v6": []})


class ServiceTest(unittest.TestCase):
    def setUp(self):
        _bans.reset(SITE)
        _bans.fresh_audit(self)
        service.reset_caches()
        self.addCleanup(service.reset_caches)
        for target, name, value in ((protected, "read_docker_networks", lambda: []),
                                    (config, "BANS_PROTECT_SERVER_IP", True)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.caddy = _bans.FakeCaddy().install(self)
        _crowdsec.enable(self)

    def tick(self, now=None, **answers):
        """A tick that is due now."""
        with mock.patch.object(service, "server_ip_due", lambda *a: True):
            return service.server_ip_tick(session=Session(**answers), now=now)

    def age_check(self, seconds):
        with open(service.SERVER_IP_CHECK_PATH, encoding="utf-8") as f:
            doc = json.load(f)
        doc["checked_at"] = store.iso(store.utc_now() - timedelta(seconds=seconds))
        fsio.atomic_write(service.SERVER_IP_CHECK_PATH, json.dumps(doc).encode(), 0o600)

    def loads(self):
        return sum(1 for c in self.caddy.calls if c[0] == "load")

    def test_an_existing_crowdsec_ban_of_the_server_stops_being_enforced(self):
        service.apply_crowdsec([_crowdsec.accepted(HOME, 1), _crowdsec.accepted("203.0.113.9", 2)], snapshot=True)
        path = render.SOURCES["crowdsec"].path
        self.assertNotIn(HOME, exclusion(path))
        before = self.loads()
        self.assertEqual(self.tick(v4=trace(HOME)), "updated")
        self.assertIn(HOME, exclusion(path))
        self.assertEqual(self.loads(), before + 1)
        listed = {r["value"]: r["protected"] for r in service.list_bans()[0]["records"]}
        self.assertEqual(listed, {HOME: "server", "203.0.113.9": None})
        self.assertIn(("server_ip_changed", "system"), [(e["action"], e["user"]) for e in audit.iter_entries()])

    def test_new_bans_of_the_server_are_refused(self):
        self.tick(v4=trace(HOME))
        body, status = service.add_ban({"value": HOME, "duration": "24h"}, ACTOR, None)
        self.assertEqual((status, body["code"], body["category"]), (400, "protected_overlap", "server"))
        r = service.apply_crowdsec([_crowdsec.accepted(HOME, 1)], snapshot=True)
        self.assertEqual(r.protected, {"server": 1})

    def test_a_new_address_replaces_the_old_one_after_an_hour(self):
        service.add_ban({"value": "203.0.113.9", "duration": "24h"}, ACTOR, None)
        path, now = render.SOURCES["manual"].path, store.utc_now()
        self.tick(v4=trace(HOME), now=now)
        self.assertEqual(self.tick(v4=trace(MOVED), now=now + timedelta(minutes=5)), "updated")
        self.assertEqual(serverip.load()["v4"], [MOVED, HOME])
        self.assertIn(MOVED, exclusion(path))
        self.assertIn(HOME, exclusion(path))
        self.assertEqual(self.tick(v4=trace(MOVED), now=now + timedelta(minutes=61)), "updated")
        self.assertEqual(serverip.load()["v4"], [MOVED])
        self.assertNotIn(HOME, exclusion(path))

    def test_two_internet_lines_stay_protected_without_reloading(self):
        service.add_ban({"value": "203.0.113.9", "duration": "24h"}, ACTOR, None)
        now = store.utc_now()
        self.tick(v4=trace(HOME), now=now)
        self.tick(v4=trace(MOVED), now=now + timedelta(minutes=5))
        before = self.loads()
        for i in range(2, 40):
            self.assertEqual(self.tick(v4=trace((HOME, MOVED)[i % 2]), now=now + timedelta(minutes=5 * i)), "current")
        self.assertEqual(self.loads(), before)
        self.assertEqual(sorted(serverip.load()["v4"]), [HOME, MOVED])

    def test_a_pool_of_addresses_is_capped(self):
        now = store.utc_now()
        for i in range(1, 8):
            self.tick(v4=trace(f"8.8.8.{i}"), now=now + timedelta(minutes=i))
        self.assertEqual(serverip.load()["v4"], ["8.8.8.7", "8.8.8.6", "8.8.8.5", "8.8.8.4"])

    def test_an_outage_keeps_only_the_newest_address_past_an_hour(self):
        now = store.utc_now()
        self.tick(v4=trace(HOME), now=now)
        self.tick(v4=trace(MOVED), now=now + timedelta(minutes=5))
        self.tick(now=now + timedelta(hours=5))
        self.assertEqual(serverip.load()["v4"], [MOVED])

    def test_a_failed_check_is_retried_soon(self):
        self.assertEqual(self.tick(v4=trace(HOME)), "updated")
        self.age_check(60)
        self.assertFalse(service.server_ip_due())
        self.assertEqual(self.tick(), "failed")
        self.assertFalse(service.server_ip_due())
        self.age_check(60)
        self.assertTrue(service.server_ip_due())

    def test_an_address_that_could_not_be_saved_is_named(self):
        self.tick(v4=trace(HOME))
        with mock.patch.object(service, "_store_server_ip", lambda addresses: "caddy is down"):
            self.tick(v4=trace(MOVED))
        info = service.server_ip_info()
        self.assertEqual((info["addresses"], info["unprotected"]), ([HOME], [MOVED]))
        self.tick(v4=trace(MOVED))
        self.assertEqual(service.server_ip_info()["unprotected"], [])

    def test_missing_ipv6_is_reported_only_where_visitors_can_have_one(self):
        self.tick(v4=trace(HOME))
        self.assertFalse(service.server_ip_info()["ipv6_missing"])
        proxied = profile.Profile(mode="cloudflare-proxied")
        with mock.patch.object(profile, "load_or_default", lambda *a, **k: proxied):
            self.assertTrue(service.server_ip_info()["ipv6_missing"])
        self.tick(v4=trace(HOME), v6=trace("2001:4860:1:2::5"))
        with mock.patch.object(profile, "load_or_default", lambda *a, **k: proxied):
            self.assertFalse(service.server_ip_info()["ipv6_missing"])

    def test_an_unchanged_address_writes_and_reloads_nothing(self):
        service.add_ban({"value": "203.0.113.9", "duration": "24h"}, ACTOR, None)
        self.tick(v4=trace(HOME))
        before = self.loads()
        self.assertEqual(self.tick(v4=trace(HOME)), "current")
        self.assertEqual(self.loads(), before)

    def test_a_failed_lookup_keeps_the_last_address_until_it_is_too_old(self):
        now = store.utc_now()
        self.tick(v4=trace(HOME), now=now)
        self.assertEqual(self.tick(now=now + timedelta(days=1)), "failed")
        self.assertEqual(serverip.load()["v4"], [HOME])
        info = service.server_ip_info()
        self.assertEqual(info["addresses"], [HOME])
        self.assertTrue(info["last_error"])
        self.assertEqual(self.tick(now=now + timedelta(days=8)), "updated")
        self.assertEqual(serverip.load()["v4"], [])

    def test_only_a_confirmation_of_the_stored_address_extends_it(self):
        now = store.utc_now()
        self.tick(v4=trace(HOME), now=now)
        with mock.patch.object(service, "_store_server_ip", lambda addresses: "caddy is down"):
            self.assertEqual(self.tick(v4=trace(MOVED), now=now + timedelta(days=6)), "failed")
        self.assertEqual(serverip.load()["v4"], [HOME])
        self.assertEqual(self.tick(now=now + timedelta(days=8)), "updated")
        self.assertEqual(serverip.load()["v4"], [])

    def test_an_address_with_no_confirmation_on_record_is_not_kept(self):
        self.tick(v4=trace(HOME))
        os.remove(service.SERVER_IP_CHECK_PATH)
        self.assertEqual(self.tick(), "updated")
        self.assertEqual(serverip.load()["v4"], [])

    def test_no_ipv6_is_normal_not_a_failure(self):
        self.assertEqual(self.tick(v4=trace(HOME)), "updated")
        self.assertIsNone(service.server_ip_info()["last_error"])

    def test_turning_it_off_removes_the_exemption_and_never_looks_up(self):
        service.add_ban({"value": "203.0.113.9", "duration": "24h"}, ACTOR, None)
        self.tick(v4=trace(HOME))
        with mock.patch.object(config, "BANS_PROTECT_SERVER_IP", False):
            session = Session(v4=trace(HOME))
            self.assertEqual(service.server_ip_tick(session=session), "disabled")
            self.assertEqual(session.calls, [])
            self.assertNotIn(HOME, exclusion(render.SOURCES["manual"].path))
            self.assertEqual(service.server_ip_info()["addresses"], [])
            self.assertFalse(service.server_ip_info()["enabled"])

    def test_checks_are_spaced_out_across_workers(self):
        session = Session(v4=trace(HOME))
        self.assertEqual(service.server_ip_tick(session=session), "updated")
        calls = len(session.calls)
        self.assertEqual(service.server_ip_tick(session=session), "current")
        self.assertEqual(len(session.calls), calls)

    def test_an_address_that_could_not_be_stored_is_retried_and_reported(self):
        self.caddy.down = True
        service.reset_caches()
        self.assertEqual(self.tick(v4=trace(HOME)), "failed")
        self.assertTrue(service.server_ip_info()["last_error"])
        self.caddy.down = False
        service.reset_caches()
        self.assertEqual(self.tick(v4=trace(HOME)), "updated")

    def test_status_reports_it(self):
        self.tick(v4=trace(HOME))
        body = service.status(None)
        self.assertEqual(body["server_ip"]["addresses"], [HOME])
        self.assertIn({"category": "server", "label": "This server's public IP", "values": [HOME]}, body["protected"])


class BlockedMarkerTest(unittest.TestCase):
    """CrowdSec drops 403s that carry the marker, so a ban never renews itself."""

    def test_every_managed_403_is_marked(self):
        from src.bans import addr
        for name, src in render.SOURCES.items():
            text = render.render_policy(src, [addr.canonical("203.0.113.9")], ["private_ranges"]).decode()
            self.assertIn(f"\tlog_append {render.BLOCKED_FIELD} {name}\n\trespond 403\n", text)

    def test_the_parser_reads_the_same_field_in_every_stack(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        def read(path):
            with open(os.path.join(root, path), encoding="utf-8") as f:
                return f.read()
        parser = read("crowdsec/parsers/s02-enrich/caddy-console-safe-fields.yaml")
        self.assertIn(f"'{render.BLOCKED_FIELD}'", parser)
        self.assertIn(f"'{render.PROTECTED_FIELD}'", parser)
        # CrowdSec skips a node's statics on lines its own whitelist does not
        # match, so the two must stay separate YAML documents.
        fields, ban_responses = parser.split("\n---\n")
        self.assertIn("\nstatics:\n", fields)
        self.assertNotIn("\nwhitelist:\n", fields)
        self.assertIn("\nwhitelist:\n", ban_responses)
        self.assertNotIn("\nstatics:\n", ban_responses)
        for stack in ("docker-compose.nas.crowdsec.yaml", "docker-compose.nas.crowdsec-plugin.yaml"):
            block = read(stack).split("caddy-console-safe-fields.yaml <<'PARSER'\n")[1].split("        PARSER\n")[0]
            embedded = "".join(l[8:] if l.strip() else "\n" for l in block.splitlines(True))
            self.assertEqual(embedded, parser, stack)


if __name__ == "__main__":
    unittest.main()

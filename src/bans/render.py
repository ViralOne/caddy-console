"""Render one source's effective bans into its own Caddy policy file (spec 1.3).

Each source owns a file, a vars marker and a matcher name, so sites can import
any combination and live detection can tell them apart after adaptation
(matcher names and comments do not survive it; the marker does)."""
import ipaddress
import os
from dataclasses import dataclass

from .. import config
from . import addr, lapi

# The access-log field on every 403 a managed file answers. The CrowdSec parser
# (crowdsec/parsers/s02-enrich/caddy-console-safe-fields.yaml) drops those lines:
# read as attacks, a banned client's retries would renew its ban forever.
BLOCKED_FIELD = "caddy_console_blocked"
# The access-log field on every request from a protected address, in the files
# that enforce CrowdSec's decisions. The same parser drops those lines, so
# CrowdSec never decides against an address that is never blocked anyway.
PROTECTED_FIELD = "caddy_console_protected"
# The access-log field with a site's CrowdSec sensitivity (detection.py).
RULES_FIELD = "caddy_console_rules"
HEADER = "# Managed by Caddy Console. Do not edit; changes are overwritten.\n"


@dataclass(frozen=True)
class PolicySource:
    name: str
    filename: str
    marker: str
    matcher: str

    @property
    def glob(self) -> str:
        return self.filename[: -len(".caddy")] + "*.caddy"

    @property
    def path(self) -> str:
        return os.path.join(config.BANS_DIR, self.filename)

    @property
    def import_line(self) -> str:
        return f"import {os.path.join(config.BANS_DIR, self.glob)}"


SOURCES = {
    "manual": PolicySource("manual", "bans-manual.caddy",
                           "caddy_console_manual_policy", "caddy_console_manual_banned"),
    "crowdsec": PolicySource("crowdsec", "bans-crowdsec.caddy",
                             "caddy_console_crowdsec_policy", "caddy_console_crowdsec_banned"),
}
# Import order between sources: the CrowdSec import goes after the manual import.
AFTER = {"crowdsec": ("manual",)}
# Phase 4 policies. Not ban sources: they hold no records. The country policy
# has a site import and a vars marker like a source (spec 4.3); the trusted
# proxies file is a global `servers` body, which cannot carry a marker.
COUNTRY = PolicySource("country", "geo.caddy", "caddy_console_country_policy", "caddy_console_country_denied")
PROFILE = PolicySource("cloudflare", "cloudflare-trusted-proxies.caddy", None, None)
COUNTRY_AFTER = ("manual", "crowdsec")
# CrowdSec origins that count as "local" for manual-ban priority (spec 2.5).
LOCAL_ORIGINS = ("crowdsec", "cscli")


def active_sources(state=None) -> dict:
    """The sources the console renders. Manual always. CrowdSec once it is
    configured (CROWDSEC_URL read as lapi.enabled() reads it), or once it left
    something behind: records, a recorded policy hash or the policy file itself.
    The file counts on its own so that, with CrowdSec off and bans.json corrupt,
    a recovery Reset still clears bans-crowdsec.caddy instead of leaving it
    enforcing bans nobody can see. An install that never used CrowdSec never
    gets bans-crowdsec.caddy."""
    out = {"manual": SOURCES["manual"]}
    cs = SOURCES["crowdsec"]
    if lapi.url() or os.path.exists(cs.path) or (state is not None and (
            any(r.source == "crowdsec" for r in state.records) or cs.filename in state.last_rendered_hashes)):
        out["crowdsec"] = cs
    return out


class CapacityError(Exception):
    def __init__(self, count: int, limit: int, by_source=None):
        super().__init__(f"{count} prefixes exceed the limit of {limit}")
        self.count, self.limit, self.by_source = count, limit, dict(by_source or {})


def check_capacity(by_source: dict, limit: int) -> None:
    """BANS_MAX is a total over every source rendered into stock Caddy (spec 2.5)."""
    total = sum(by_source.values())
    if total > limit:
        raise CapacityError(total, limit, by_source)


def is_local(record) -> bool:
    return record.source == "manual" or (record.origin or "").lower() in LOCAL_ORIGINS


def capacity_counts(records, now) -> dict:
    """Prefixes that count against BANS_MAX for a manual-side change: manual
    bans plus CrowdSec decisions of local origin. Non-local CrowdSec origins
    (CAPI, lists) never cause a manual ban to be refused (spec 2.5)."""
    local = [r for r in records if is_local(r)]
    return {"manual": len(effective_prefixes(local, now, "manual")),
            "crowdsec": len(effective_prefixes(local, now, "crowdsec"))}


def effective_prefixes(records, now, source_name: str) -> list:
    nets = [r.network for r in records if r.source == source_name and not r.expired(now)]
    return (list(ipaddress.collapse_addresses([n for n in nets if n.version == 4]))
            + list(ipaddress.collapse_addresses([n for n in nets if n.version == 6])))


def _protected_lines(matcher, exclusion_tokens) -> list:
    return [f"@{matcher} client_ip " + " ".join(exclusion_tokens) + "\n",
            f"log_append @{matcher} {PROTECTED_FIELD} 1\n"]


def _rules_lines(matcher, sites) -> list:
    """sites: {host: level}, validated by detection.py."""
    out = []
    for level in sorted(set((sites or {}).values())):
        hosts = sorted(h for h, v in sites.items() if v == level)
        out += [f"@{matcher}_{level} host " + " ".join(hosts) + "\n",
                f"log_append @{matcher}_{level} {RULES_FIELD} {level}\n"]
    return out


def render_policy(source: PolicySource, prefixes, exclusion_tokens, limit=None, sites=None) -> bytes:
    """limit=None skips the per-file check: the service gates capacity with
    check_capacity, which knows about every source (spec 2.5)."""
    if limit is not None and len(prefixes) > limit:
        raise CapacityError(len(prefixes), limit, {source.name: len(prefixes)})
    out = [HEADER, f"vars {source.marker} 1\n"]
    if source.name == "crowdsec":               # also without a ban: this is what prevents the first one
        out += _protected_lines("caddy_console_crowdsec_protected", exclusion_tokens)
        out += _rules_lines("caddy_console_crowdsec_rules", sites)
    if prefixes:
        out += [
            f"@{source.matcher} {{\n",
            "\tclient_ip " + " ".join(addr.token(p) for p in prefixes) + "\n",
            "\tnot client_ip " + " ".join(exclusion_tokens) + "\n",
            "}\n",
            f"handle @{source.matcher} {{\n",
            f"\tlog_append {BLOCKED_FIELD} {source.name}\n",
            "\trespond 403\n",
            "}\n",
        ]
    return "".join(out).encode("ascii")


@dataclass(frozen=True)
class PluginRoute:
    """The reusable protected route for plugin mode (spec 3.4). Not a ban
    source: it holds no records, only the protected set, and its state lives
    in BACKUP_DIR/plugin-policy.json (src/bans/pluginpolicy.py)."""
    filename: str = "crowdsec-plugin-protect.caddy"
    marker: str = "caddy_console_plugin_protect"
    matcher: str = "caddy_console_crowdsec_candidate"
    snippet: str = "protect_crowdsec"

    @property
    def glob(self) -> str:
        return self.filename[: -len(".caddy")] + "*.caddy"

    @property
    def path(self) -> str:
        return os.path.join(config.BANS_DIR, self.filename)

    @property
    def import_line(self) -> str:
        return f"import {os.path.join(config.BANS_DIR, self.glob)}"

    @property
    def site_import(self) -> str:
        return f"import {self.snippet}"


PLUGIN = PluginRoute()


def render_plugin_route(exclusion_tokens, sites=None) -> bytes:
    """The vars marker lets live JSON show which sites imported the snippet
    (matcher names do not survive adaptation); the matcher keeps every
    protected client away from the plugin, whatever LAPI decided."""
    return "".join([
        HEADER,
        f"({PLUGIN.snippet}) {{\n",
        f"\tvars {PLUGIN.marker} 1\n",
        *("\t" + line for line in _protected_lines("caddy_console_plugin_protected", exclusion_tokens)),
        *("\t" + line for line in _rules_lines("caddy_console_plugin_rules", sites)),
        f"\t@{PLUGIN.matcher} {{\n",
        "\t\tnot client_ip " + " ".join(exclusion_tokens) + "\n",
        "\t}\n",
        f"\tcrowdsec @{PLUGIN.matcher}\n",
        "}\n",
    ]).encode("ascii")

"""This server's own public address, never banned (docs/security.md#this-servers-own-public-ip).

At home, over a VPN that exits there, or from the server itself, a request to
the public hostname arrives from the server's own public address, so a ban of
it locks its owner out. A container cannot read that address from its own
interfaces behind NAT, so the console asks Cloudflare's trace endpoint. The
request carries nothing about the install. The answer is not trusted: it must
be one public address of the family asked for, and never one Cloudflare shares
between clients (WARP, Gateway).

BACKUP_DIR/server-ip.json is a transaction state file: written only through
txn.apply_locked(), with every policy that repeats the protected set. It is
derived data, so a damaged file protects nothing until the next lookup.
"""
import ipaddress
import json
import os

import requests

from ..config import BACKUP_DIR
from . import cfranges

PATH = os.path.join(BACKUP_DIR, "server-ip.json")
VERSION = 2                      # 1 held one address per family, or null
FAMILIES = ("v4", "v6")
# Literal addresses pick the family, and need no DNS.
URLS = {"v4": "https://1.1.1.1/cdn-cgi/trace", "v6": "https://[2606:4700:4700::1111]/cdn-cgi/trace"}
TIMEOUT = 5
MAX_BYTES = 4096
MAX_ADDRESSES = 4                # per family: more than one with several internet lines
# Behind one IPv6 connection every device has its own address in the same /64.
PREFIX = {"v4": 32, "v6": 64}
_EDGE = tuple(ipaddress.ip_network(n) for nets in cfranges.BUNDLED.values() for n in nets)


class LookupFailed(Exception):
    pass


def _network(value, family):
    """The stored value as a network, or ValueError."""
    net = ipaddress.ip_network(value)
    if net.version != int(family[1]) or net.prefixlen != PREFIX[family] or not net.is_global or net.is_multicast:
        raise ValueError("not a public address")
    if any(net.version == e.version and net.overlaps(e) for e in _EDGE):
        raise ValueError("an address Cloudflare shares between clients")
    return net


def parse(text, family) -> str:
    """The address in a trace answer: an IPv4 address or an IPv6 /64."""
    pairs = [line.partition("=")[::2] for line in text.splitlines()]
    ips = [v.strip() for k, v in pairs if k == "ip"]
    if len(ips) != 1:
        raise LookupFailed("the answer names no single address")
    if any(k in ("warp", "gateway") and v.strip() != "off" for k, v in pairs):
        raise LookupFailed("the server goes out through Cloudflare WARP, which shares its address")
    try:
        ip = ipaddress.ip_address(ips[0])
        net = _network(str(ipaddress.ip_network(f"{ip}/{PREFIX[family]}", strict=False)), family)
    except ValueError as e:
        raise LookupFailed(f"the answer is not usable ({str(e)[:80]})") from None
    return str(net.network_address) if family == "v4" else str(net)


def fetch(session, family) -> str:
    """Raises LookupFailed. Never called while caddyfile_lock() is held."""
    try:
        with session.get(URLS[family], stream=True, timeout=TIMEOUT, allow_redirects=False) as res:
            if res.status_code != 200:
                raise LookupFailed(f"the lookup answered HTTP {res.status_code}")
            body = b""
            for chunk in res.iter_content(1024):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise LookupFailed("the answer is too large")
    except requests.RequestException as e:
        raise LookupFailed(f"no answer over IP{family}: {type(e).__name__}") from None
    return parse(body.decode("ascii", "replace"), family)


def new_session():
    """An HTTP proxy from the environment would report its own address."""
    session = requests.Session()
    session.trust_env = False
    return session


def empty() -> dict:
    return {family: [] for family in FAMILIES}


def load() -> dict:
    try:
        with open(PATH, "rb") as f:
            doc = json.loads(f.read(MAX_BYTES).decode("utf-8"))
        if not isinstance(doc, dict) or doc.get("version") not in (1, VERSION):
            return empty()
        out = empty()
        for family in FAMILIES:
            values = doc.get(family)
            if doc["version"] == 1:
                values = [] if values is None else [values]
            if not isinstance(values, list) or len(values) > MAX_ADDRESSES or not all(isinstance(v, str) for v in values):
                return empty()
            for value in values:
                _network(value, family)
            out[family] = values
        return out
    except (OSError, ValueError, TypeError, RecursionError):
        return empty()


def dumps(addresses) -> bytes:
    return (json.dumps({"version": VERSION, **{f: addresses[f] for f in FAMILIES}}, sort_keys=True) + "\n").encode()


def networks(addresses) -> list:
    return [_network(value, f) for f in FAMILIES for value in addresses[f]]

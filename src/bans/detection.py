"""Per-site CrowdSec sensitivity: BACKUP_DIR/detection.json (docs/security.md#crowdsec-sensitivity-per-site).

Two CrowdSec rules ban ordinary visitors of busy apps: http-crawl-non_statics
(many different pages) and http-probing (many different errors). Both count per
site, so a level can apply to one site. The level goes into the access log
(render.RULES_FIELD); the CrowdSec files in crowdsec/ act on it. Every other
rule (password guessing, exploits, sensitive files) is unaffected.

A transaction state file, written only through txn.apply_locked() with the
policies that carry the levels. A damaged file means the standard rules.
"""
import json
import os
import re

from ..config import BACKUP_DIR

PATH = os.path.join(BACKUP_DIR, "detection.json")
VERSION = 1
LEVELS = ("relaxed", "off")                      # stored; "standard" is the absence of an entry
MAX_SITES = 500
MAX_BYTES = 256 * 1024
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")


class InputError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def valid_host(host) -> bool:
    """Only what a Caddy `host` matcher takes literally: it is written into a policy
    file. No wildcard: every site imports that file, so *.example.com would also
    relax admin.example.com, which has its own site and shows its own level."""
    return isinstance(host, str) and len(host) <= 253 and _HOST.fullmatch(host) is not None


def load() -> dict:
    """{host: level}"""
    try:
        with open(PATH, "rb") as f:
            doc = json.loads(f.read(MAX_BYTES).decode("utf-8"))
        sites = doc["sites"] if doc["version"] == VERSION else {}
        if len(sites) > MAX_SITES or not all(valid_host(h) and level in LEVELS for h, level in sites.items()):
            return {}
        return dict(sites)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return {}


def dumps(sites) -> bytes:
    return (json.dumps({"version": VERSION, "sites": sites}, sort_keys=True, indent=1) + "\n").encode()


def change(sites, payload) -> tuple:
    """(new sites, host, level) for PUT /api/security/detection. Raises InputError."""
    if not isinstance(payload, dict):
        raise InputError("invalid_request", "Send a JSON object.")
    host, level = payload.get("host"), payload.get("level")
    host = host.strip().lower() if isinstance(host, str) else host
    if not valid_host(host):
        raise InputError("invalid_host", "Sensitivity can only be set for a site with a plain hostname, not a wildcard.")
    if level != "standard" and level not in LEVELS:
        raise InputError("invalid_level", "Choose standard, relaxed or off.")
    out = {h: v for h, v in sites.items() if h != host}
    if level != "standard":
        out[host] = level
    if len(out) > MAX_SITES:
        raise InputError("too_many_sites", f"At most {MAX_SITES} sites can have their own sensitivity.")
    return out, host, level

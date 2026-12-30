#!/usr/bin/env python3
"""Pick the CI jobs a pull request needs from its changed files (one path per line on stdin).

Prints GITHUB_OUTPUT lines. An unknown path counts as app code, so a new kind of
file is tested, not skipped. Pushes to master do not use this: they run everything.
"""
import json
import sys

VARIANTS = ["crowdsec", "crowdsec-cloudflare"]


def jobs_for(files):
    """app: JS and stock/file-sync integration suites. variants: plugin images to build and test."""
    app = plugin = console = False
    for f in files:
        if f.startswith(".github/workflows/") or f == "dev/ci-jobs.py":
            app = plugin = True
        elif f.startswith("caddy-plugin/"):
            plugin = True
        elif f.startswith("docs/") or f.endswith(".md") or f == ".github/dependabot.yml":
            continue
        elif f.startswith("docker-compose."):
            app = True   # rendered by dev/check-compose.sh; the plugin suite has its own file
        else:
            app = console = True
    if not files:
        app = plugin = True
    # The plugin suite runs the console too, so app code needs one variant.
    return {"app": app, "variants": VARIANTS if plugin else VARIANTS[:1] if console else []}


if __name__ == "__main__":
    jobs = jobs_for([line.strip() for line in sys.stdin if line.strip()])
    print(f"app={json.dumps(jobs['app'])}")
    print(f"variants={json.dumps(jobs['variants'])}")

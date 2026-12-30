"""dev/ci-jobs.py decides which CI jobs a change needs."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("ci_jobs", ROOT / "dev" / "ci-jobs.py")
ci_jobs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_jobs)

BOTH = ["crowdsec", "crowdsec-cloudflare"]


class JobsForTest(unittest.TestCase):
    def check(self, files, app, variants):
        self.assertEqual(ci_jobs.jobs_for(files), {"app": app, "variants": variants})

    def test_plugin_modules_only_need_the_plugin_jobs(self):
        self.check(["caddy-plugin/crowdsec/go.mod", "caddy-plugin/crowdsec/go.sum"], False, BOTH)

    def test_app_code_also_runs_the_plugin_suite_that_uses_the_console(self):
        self.check(["src/bans/render.py"], True, ["crowdsec"])

    def test_compose_files_only_need_the_app_jobs(self):
        self.check(["docker-compose.nas.yaml", "docker-compose.nas.crowdsec.yaml"], True, [])

    def test_docs_and_dependabot_settings_need_no_docker_jobs(self):
        self.check(["docs/security.md", "README.md", ".github/dependabot.yml"], False, [])

    def test_mixed_change_runs_everything_it_touches(self):
        self.check(["docs/security.md", "src/app.py", "caddy-plugin/Dockerfile"], True, BOTH)

    def test_workflow_or_selector_change_runs_everything(self):
        self.check([".github/workflows/docker-publish.yml"], True, BOTH)
        self.check(["dev/ci-jobs.py"], True, BOTH)

    def test_unknown_or_empty_change_is_never_skipped(self):
        self.check(["something-new.txt"], True, ["crowdsec"])
        self.check([], True, BOTH)

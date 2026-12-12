import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "skills/start/scripts/project-setup.py"


class ProjectSetupTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name)
        self.database = root / "state" / "routes.sqlite3"
        self.project = root / "project"
        self.project.mkdir()

    def invoke(self, *arguments, project=None):
        return subprocess.run([
            sys.executable, "-B", str(SCRIPT), "--database", str(self.database),
            "--project", str(project or self.project), *arguments,
        ], text=True, capture_output=True, check=False)

    def route(self, *arguments, project=None):
        result = self.invoke(*arguments, project=project)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def enter(self, previous, step, *options):
        return self.route("enter", "--step", step, "--revision", previous["revision"], *options)

    def finish(self, active, step, result="done", note="Verified outcome"):
        return self.route("finish", "--step", step, "--revision", active["revision"], "--result", result, "--note", note)

    def test_single_step_finishes_without_creating_other_steps(self):
        self.assertEqual(self.route("status")["phase"], "new")
        self.assertFalse(self.database.exists())
        before = self.route("begin", "--publication", "none", "--steps", "application")
        self.assertEqual(before["next"], "application")
        active = self.enter(before, "application")
        final = self.finish(active, "application")
        self.assertEqual(final["phase"], "completed")
        self.assertEqual(list(final["steps"]), ["application"])
        self.assertIsNone(final["next"])
        self.assertEqual(final, self.route("status"))

    def test_waiting_release_keeps_site_pending_and_resumes_without_repeating_checks(self):
        state = self.route("begin", "--publication", "planned", "--steps", "server", "application", "libraries")
        for step in ("application", "server", "alerts", "libraries"):
            self.assertEqual(state["next"], step)
            state = self.finish(self.enter(state, step), step)
        self.assertEqual(state["phase"], "paused")
        self.assertIsNone(state["next"])
        self.assertEqual(state["resumable"], ["release"])
        self.assertNotEqual(self.invoke("enter", "--step", "release", "--revision", state["revision"]).returncode, 0)
        self.assertNotEqual(self.invoke("enter", "--step", "site", "--revision", state["revision"]).returncode, 0)
        resumed = self.enter(self.route("status"), "release", "--resume")
        after_release = self.finish(resumed, "release")
        self.assertEqual(after_release["next"], "site")
        self.assertEqual(self.finish(self.enter(after_release, "site"), "site")["phase"], "completed")

    def test_unfinished_app_holds_release_but_allows_an_independent_server_check(self):
        state = self.route("begin", "--publication", "planned", "--steps", "application", "server")
        later = self.finish(self.enter(state, "application"), "application", "later")
        self.assertEqual(later["next"], "server")
        after_server = self.finish(self.enter(later, "server"), "server")
        paused = self.finish(self.enter(after_server, "alerts"), "alerts", "skipped")
        self.assertEqual(paused["phase"], "paused")
        self.assertEqual(paused["resumable"], ["application"])
        self.assertEqual(paused["steps"]["release"]["status"], "waiting")

    def test_server_alerts_wait_for_access_then_resume_independently_of_the_site(self):
        state = self.route("begin", "--publication", "live", "--steps", "server")
        waiting = self.finish(self.enter(state, "server"), "server", "waiting", "Need access")
        self.assertEqual(waiting["next"], "site")
        site = self.finish(self.enter(waiting, "site"), "site")
        checked = self.finish(self.enter(site, "server", "--resume"), "server")
        self.assertEqual(checked["next"], "alerts")
        pending = self.finish(self.enter(checked, "alerts"), "alerts", "waiting", "Waiting for receipt")
        self.assertEqual(pending["resumable"], ["alerts"])
        final = self.finish(self.enter(self.route("status"), "alerts", "--resume"), "alerts")
        self.assertEqual(final["phase"], "completed")

    def test_skipping_server_skips_its_alerts(self):
        state = self.route("begin", "--publication", "none", "--steps", "server")
        final = self.finish(self.enter(state, "server"), "server", "skipped")
        self.assertEqual(final["steps"]["alerts"]["status"], "skipped")
        self.assertEqual(final["phase"], "completed")

    def test_skipping_an_inapplicable_release_also_closes_its_site_step(self):
        state = self.route("begin", "--publication", "planned")
        final = self.finish(self.enter(state, "release", "--resume"), "release", "skipped", "The site will remain private")
        self.assertEqual(final["phase"], "completed")
        self.assertEqual(final["steps"]["site"]["status"], "skipped")

    def test_an_interrupted_incident_holds_other_steps_and_a_stale_chat_cannot_finish_it(self):
        state = self.route("begin", "--publication", "live", "--steps", "incident")
        active = self.enter(state, "incident")
        resumed = self.enter(active, "incident", "--resume")
        stale = self.invoke("finish", "--step", "incident", "--revision", active["revision"],
                            "--result", "done", "--note", "Outdated chat")
        self.assertNotEqual(stale.returncode, 0)
        self.assertEqual(resumed, self.route("status"))
        waiting = self.finish(resumed, "incident", "waiting", "Restoration is still in progress")
        self.assertIsNone(waiting["next"])
        self.assertEqual(waiting["resumable"], ["incident"])

    def test_projects_share_storage_without_sharing_progress(self):
        failed = self.invoke("begin", "--publication", "none", "--steps", "application", "application")
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(self.route("status")["phase"], "new")
        original = self.route("begin", "--publication", "none", "--steps", "application")
        other = self.project.with_name("other")
        other.mkdir()
        self.assertEqual(self.route("status", project=other)["phase"], "new")
        self.route("begin", "--publication", "none", "--steps", "server", project=other)
        self.assertNotEqual(self.invoke("begin", "--publication", "live").returncode, 0)
        self.assertEqual(self.route("status"), original)

    def test_a_plan_requires_an_explicit_publication_state(self):
        failed = self.invoke("begin", "--steps", "application")
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("--publication", failed.stderr)
        self.assertEqual(self.route("status")["phase"], "new")

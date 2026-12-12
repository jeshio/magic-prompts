from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest


SKILLS = Path(__file__).resolve().parents[1] / "skills"
SCRIPT = SKILLS / "start/scripts/project-setup.py"
MONITOR = SKILLS / "dependency-monitor/scripts/dependency-monitor.py"


class ProtectionTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name).resolve()
        self.database = root / "state/routes.sqlite3"
        self.data = root / "dependencies"
        self.project = root / "shop"
        self.project.mkdir()

    def cli(self, *args, project=None, probe=None, success=True):
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--database", str(self.database), "--data-dir", str(self.data),
             "--project", str(project or self.project), *args],
            text=True, capture_output=True, input=json.dumps(probe) if probe else None,
        )
        self.assertEqual(result.returncode == 0, success, result.stderr or result.stdout)
        return json.loads(result.stdout) if success else result.stderr

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.project), "-c", "user.name=Test", "-c", "user.email=test@example.com",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
            capture_output=True, check=True, text=True,
        ).stdout

    def init_repo(self):
        self.git("init", "-q")
        (self.project / ".gitignore").write_text("cache/\n")
        (self.project / "main.py").write_text("print(1)\n")
        self.git("add", ".")
        self.git("commit", "-qm", "Initial")

    def mark(self, project=None):
        token = self.cli("changes", project=project)["snapshot"]
        self.cli("record-audit", "--snapshot", token, project=project)

    def test_read_only_first_launch_and_no_git_fallback(self):
        self.assertFalse(self.cli("dashboard")["known"])
        changes = self.cli("changes")
        self.assertEqual(changes["scope"], "full")
        self.assertIsNone(changes["snapshot"])
        self.assertFalse(self.database.exists())
        self.assertFalse(self.data.exists())
        self.assertEqual(list(self.project.iterdir()), [])

    def test_legacy_completed_route_does_not_imply_monitor_health(self):
        self.database.parent.mkdir()
        self.cli("begin", "--publication", "live", "--steps", "server", "application")
        previous = {"revision": "old", "steps": {name: {"status": "done"}
                    for name in ("application", "server", "site", "alerts", "libraries")}}
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("UPDATE routes SET route=?", (json.dumps(previous),))
        dashboard = self.cli("dashboard")
        self.assertEqual(dashboard["phase"], "completed")
        self.assertIsNone(dashboard["changes"])
        self.assertEqual(dashboard["sections"]["site"]["state"], "unknown")
        self.assertEqual(dashboard["sections"]["alerts"]["state"], "unknown")
        self.assertIn("libraries", dashboard["attention"])
        self.assertEqual(self.cli("status")["revision"], "old")

    def test_server_review_survives_route_replacement_and_can_be_invalidated(self):
        route = self.cli("begin", "--publication", "none", "--steps", "server")
        active = self.cli("enter", "--step", "server", "--revision", route["revision"])
        checked = self.cli("finish", "--step", "server", "--result", "done",
                           "--note", "ok", "--revision", active["revision"])
        self.cli("begin", "--publication", "none", "--steps", "application", "--replace", checked["revision"])
        server = self.cli("dashboard")["sections"]["server"]
        self.assertEqual(server["state"], "reviewed")
        self.assertIn("checked_at", server)
        self.cli("observe", "--check", "server", "--state", "unknown")
        self.assertEqual(self.cli("dashboard")["sections"]["server"]["state"], "unknown")

    def test_route_finish_is_atomic_and_ignores_outdated_review(self):
        self.init_repo()
        route = self.cli("begin", "--publication", "none", "--steps", "application")
        active = self.cli("enter", "--step", "application", "--revision", route["revision"])
        token = self.cli("changes")["snapshot"]
        finish = ["finish", "--step", "application", "--result", "done", "--note", "ok", "--snapshot"]
        self.cli(*finish, token, "--revision", route["revision"], success=False)
        self.assertEqual(self.cli("changes")["reason"], "no_baseline")
        (self.project / "new.py").write_text("print(2)\n")
        self.cli(*finish, token, "--revision", active["revision"], success=False)
        self.assertEqual(self.cli("status"), active)
        updated = self.cli("changes")
        done = self.cli(*finish, updated["snapshot"], "--revision", active["revision"])
        self.assertEqual(done["phase"], "completed")
        self.assertEqual(self.cli("dashboard")["changes"]["scope"], "none")
        self.cli("begin", "--publication", "none", "--steps", "server", "--replace", done["revision"])
        self.assertEqual(self.cli("dashboard")["sections"]["application"]["state"], "unchanged")
        self.assertEqual(self.git("status", "--porcelain"), "?? new.py\n")

    def test_dirty_review_commit_rename_ignored_new_and_deleted(self):
        self.init_repo()
        main = self.project / "main.py"
        main.write_text("changed_before_review\n")
        self.mark()
        self.assertNotIn(b"changed_before_review", self.database.read_bytes())
        self.git("commit", "-qam", "Already reviewed")
        self.assertEqual(self.cli("changes")["scope"], "none")
        self.git("mv", "main.py", "other.py")
        (self.project / "new file.txt").write_text("new\n")
        (self.project / "cache").mkdir()
        (self.project / "cache/output").write_text("excluded")
        diff = self.cli("changes")
        self.assertEqual(diff["scope"], "incremental")
        self.assertEqual(diff["files"], ["main.py", "new file.txt", "other.py"])
        summary = self.cli("dashboard")
        self.assertEqual(summary["changes"]["count"], 3)
        self.assertNotIn("files", summary["changes"])
        self.assertEqual(diff, self.cli("changes"))
        self.mark()
        self.cli("record-audit", "--snapshot", diff["snapshot"], success=False)
        (self.project / "new file.txt").unlink()
        self.assertEqual(self.cli("changes")["files"], ["new file.txt"])

    def test_changes_in_commits_index_and_working_tree(self):
        self.init_repo()
        self.mark()
        (self.project / "main.py").write_text("committed")
        self.git("commit", "-qam", "Updated")
        (self.project / "view.py").write_text("staged")
        self.git("add", "view.py")
        (self.project / "тест.py").write_text("local")
        self.assertEqual(self.cli("changes")["files"], ["main.py", "view.py", "тест.py"])
        self.mark()
        (self.project / "view.py").write_text("edited")
        self.assertEqual(self.cli("changes")["files"], ["view.py"])

    def test_subfolder_scope_distinct_reviews_shared_dependency_schedule(self):
        self.init_repo()
        app = self.project / "ui"
        app.mkdir()
        (app / "page.html").write_text("<script src='../main.py'></script>")
        self.mark(app)
        self.assertFalse(self.cli("dashboard")["known"])
        (self.project / "main.py").write_text("changed elsewhere")
        self.assertEqual(self.cli("changes", project=app)["outside_app"], 1)
        self.git("commit", "-qam", "Changed a shared module")
        self.assertEqual(self.cli("changes", project=app)["files"], ["main.py"])
        (app / "page.html").write_text("updated")
        self.assertEqual(self.cli("changes", project=app)["files"], ["main.py", "ui/page.html"])
        command = [sys.executable, "-B", str(MONITOR), "projects", "--data-dir", str(self.data)]
        subprocess.run([*command, "register", "--project", str(app)], capture_output=True, check=True)
        for folder in (app, self.project):
            self.assertEqual(self.cli("dashboard", project=folder)["sections"]["libraries"]["state"], "waiting")
        subprocess.run([*command, "pause", "--project", str(app)], capture_output=True, check=True)
        self.assertEqual(self.cli("dashboard")["sections"]["libraries"]["state"], "paused")

    def test_index_changes_even_if_working_tree_matches_head(self):
        self.init_repo()
        self.mark()
        main = self.project / "main.py"
        original = main.read_text()
        main.write_text("staged change")
        self.git("add", "main.py")
        main.write_text(original)
        changes = self.cli("changes")
        self.assertEqual(changes["files"], ["main.py"])
        self.assertEqual(changes["partial_staging"], ["main.py"])
        self.git("add", "main.py")
        self.cli("record-audit", "--snapshot", changes["snapshot"], success=False)

    def test_full_scope_for_risk_history_or_unreadable_inputs(self):
        self.init_repo()
        self.mark()
        (self.project / "auth.py").write_text("change")
        self.assertEqual(self.cli("changes")["reason"], "sensitive_area")
        (self.project / ".env").write_text("do_not_copy")
        changes = self.cli("changes")
        self.assertEqual(changes["scope"], "full")
        self.assertIsNone(changes["snapshot"])
        self.assertNotIn("do_not_copy", json.dumps(changes))
        (self.project / ".env").unlink()
        self.git("commit", "--amend", "-qm", "different history")
        self.assertEqual(self.cli("changes")["reason"], "history_changed")
        self.mark()
        for index in range(51):
            (self.project / f"view{index}").touch()
        self.assertEqual(self.cli("changes")["reason"], "large_change")

    def test_remote_probes_record_only_health_and_expire_without_claiming_an_outage(self):
        server = dict(installed=True, active=True, owner_matches=True, recent_check=True, last_success=int(time.time()),
                      scan_error=False, ssh_observed=True, delivery_pending=False, receipt="confirmed",
                      label="private-label", token="not-for-storage")
        site = dict(active=True, status="up", email_enabled=True, receipt="confirmed")
        for check, evidence in (("site", site), ("alerts", server)):
            self.cli("observe", "--check", check, "--status-stdin", probe=evidence)
        self.assertEqual(self.cli("dashboard")["attention"], [])
        self.assertNotIn(b"private-label", self.database.read_bytes())
        self.assertNotIn(b"not-for-storage", self.database.read_bytes())
        with closing(sqlite3.connect(self.database)) as connection, connection:
            entry = json.loads(connection.execute("SELECT data FROM protection").fetchone()[0])
            entry["site"]["state"] = "down"
            entry["site"]["refresh_after"] = "2000-01-01T10:00:00+00:00"
            connection.execute("UPDATE protection SET data=?", (json.dumps(entry),))
        state = self.cli("dashboard")
        self.assertEqual(state["sections"]["site"]["state"], "needs_refresh")
        self.assertEqual(state["sections"]["site"]["last_state"], "down")
        self.assertEqual(state["attention"], ["site"])
        for check, evidence, expected in (
            ("alerts", dict(server, owner_matches=False), "unknown"),
            ("alerts", dict(server, delivery_pending=True), "failed"),
            ("alerts", dict(server, heartbeat_error=True), "failed"),
            ("alerts", dict(server, recent_check=False), "overdue"),
            ("alerts", dict(server, active=False), "stopped"),
            ("site", dict(site, email_enabled=False), "delivery_disabled"),
            ("site", dict(site, receipt="awaiting_receipt"), "unconfirmed"),
            ("site", dict(site, status="down"), "down"),
        ):
            result = self.cli("observe", "--check", check, "--status-stdin", probe=evidence)
            self.assertEqual(result["state"], expected)
            self.assertIn(check, self.cli("dashboard")["attention"])

    def test_backups_use_completed_time_and_grace_and_pause(self):
        observe = ["observe", "--check", "backups"]
        now = datetime.now(timezone.utc)
        for hours, expected in ((25, "recent"), (27, "overdue")):
            last = (now - timedelta(hours=hours)).isoformat()
            self.cli(*observe, "--last-success", last, "--max-age-minutes", "1560")
            state = self.cli("dashboard")
            self.assertEqual(state["sections"]["backups"]["state"], expected)
            self.assertEqual("backups" in state["attention"], hours == 27)
        self.cli(*observe, "--last-success", (now + timedelta(days=1)).isoformat(),
                 "--max-age-minutes", "1560", success=False)
        self.cli(*observe, "--state", "paused")
        self.assertEqual(self.cli("dashboard")["attention"], [])

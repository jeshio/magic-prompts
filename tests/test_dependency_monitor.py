from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch


MONITOR = (
    Path(__file__).resolve().parents[1]
    / "skills/dependency-monitor/scripts/dependency-monitor.py"
)
SPEC = importlib.util.spec_from_file_location("dependency_monitor", MONITOR)
monitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(monitor)


def scan_result(severities, *, successful=True):
    rules = []
    results = []
    for advisory, score in severities.items():
        rule = {"id": advisory}
        if score is not None:
            rule["properties"] = {"security-severity": str(score)}
        rules.append(rule)
        results.append({
            "ruleId": advisory,
            "partialFingerprints": {
                "primaryLocationLineHash": hashlib.sha256(advisory.encode()).hexdigest(),
            },
            "message": {"text": "Example dependency in a test lockfile"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "package-lock.json"},
            }}],
        })
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "osv-scanner", "rules": rules}},
            "invocations": [{"executionSuccessful": successful}],
            "results": results,
        }],
    }


class DependencyMonitorTest(unittest.TestCase):
    def setUp(self):
        work_dir = tempfile.TemporaryDirectory()
        self.addCleanup(work_dir.cleanup)
        root = Path(work_dir.name)
        self.project = root / "project"
        self.project.mkdir()
        self.sarif = root / "scan.sarif"
        self.state = root / "state.json"
        self.report = root / "report.json"

    def scan(self, severities, *, successful=True, project=None, report=None, state=None):
        self.sarif.write_text(json.dumps(scan_result(severities, successful=successful)), encoding="utf-8")
        return subprocess.run([
            sys.executable, str(MONITOR), "--sarif", str(self.sarif),
            "--project", str(project or self.project),
            "--report", str(report or self.report), "--state", str(state or self.state),
        ], capture_output=True, text=True)

    def test_alert_thresholds_and_unscored_findings(self):
        process = self.scan({"example-low": 6.9, "example-high": 7, "example-critical": 9, "unknown": None})
        self.assertEqual(process.returncode, 0, process.stderr)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["unscored"], 1)
        self.assertEqual(
            {item["advisory"]: item["severity"] for item in report["findings"]},
            {"example-high": "high", "example-critical": "critical"},
        )
        self.assertTrue(all(item["new"] for item in report["findings"]))

    def test_an_unchanged_finding_does_not_notify_twice(self):
        self.assertEqual(self.scan({"example": 9}).returncode, 0)
        previous_state = self.state.read_bytes()
        self.assertEqual(self.scan({"example": 9}).returncode, 0)
        self.assertEqual(self.state.read_bytes(), previous_state)
        self.assertFalse(json.loads(self.report.read_text())["findings"][0]["new"])

    def test_a_resolved_finding_can_notify_if_reintroduced(self):
        self.assertEqual(self.scan({"example": 9}).returncode, 0)
        self.assertEqual(self.scan({}).returncode, 0)
        self.assertEqual(json.loads(self.state.read_text())["fingerprints"], [])
        self.assertEqual(self.scan({"example": 9}).returncode, 0)
        self.assertTrue(json.loads(self.report.read_text())["findings"][0]["new"])

    def test_a_failed_scan_keeps_the_previous_state(self):
        self.assertEqual(self.scan({"example": 9}).returncode, 0)
        previous_state = self.state.read_bytes()
        previous_report = self.report.read_bytes()
        process = self.scan({}, successful=False)
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(self.state.read_bytes(), previous_state)
        self.assertEqual(self.report.read_bytes(), previous_report)

    def test_rejects_a_report_and_history_from_another_project(self):
        self.assertEqual(self.scan({"example": 9}).returncode, 0)
        foreign = self.project.with_name("other")
        foreign.mkdir()
        previous_state = self.state.read_bytes()
        previous_report = self.report.read_bytes()
        own_report = self.report.with_name("foreign-report.json")
        own_state = self.state.with_name("foreign-state.json")

        for report, state in ((own_report, self.state), (self.report, own_state)):
            result = self.scan({"example": 9}, project=foreign, report=report, state=state)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("another project", result.stderr)
        self.assertEqual(self.state.read_bytes(), previous_state)
        self.assertEqual(self.report.read_bytes(), previous_report)
        self.assertFalse(own_report.exists())
        self.assertFalse(own_state.exists())

    def test_rebuilds_legacy_history_without_suppressing_current_findings(self):
        self.state.write_text(json.dumps({
            "schema": 1, "fingerprints": [hashlib.sha256(b"example").hexdigest()],
        }))
        self.assertEqual(self.scan({"example": 9}).returncode, 0)
        self.assertTrue(json.loads(self.report.read_text())["findings"][0]["new"])
        self.assertEqual(json.loads(self.state.read_text())["project"], monitor.project_info(self.project))


class ScheduledProjectsTest(unittest.TestCase):
    def setUp(self):
        work_dir = tempfile.TemporaryDirectory()
        self.addCleanup(work_dir.cleanup)
        self.base = Path(work_dir.name)
        self.data = self.base / "shared-monitor"
        self.project_a = self.base / "a" / "Frontend"
        self.project_b = self.base / "b" / "Frontend"
        for project in (self.project_a, self.project_b):
            project.mkdir(parents=True)

    def project_cli(self, command, project, *, script=MONITOR):
        process = subprocess.run([
            sys.executable, str(script), "projects", "--data-dir", str(self.data),
            command, "--project", str(project),
        ], check=False, capture_output=True, text=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        return json.loads(process.stdout)

    def run_registry(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = monitor.run_projects(self.data, None, None)
        events = [json.loads(line) for line in stdout.getvalue().splitlines()]
        return status, events, stderr.getvalue()

    def test_project_health_uses_registration_report_and_schedule_not_other_projects(self):
        project = self.project_cli("register", self.project_a)["project"]
        second = self.project_cli("register", self.project_b)["project"]
        path = self.data / "projects" / project["id"] / "project.json"
        old = time.time() - 49 * 3600
        os.utime(path, (old, old))
        self.assertEqual(monitor.project_health(self.data, project)["state"], "overdue")
        self.assertEqual(monitor.project_health(self.data, second)["state"], "waiting")
        with patch.object(monitor, "run_scan", return_value=scan_result({})):
            self.assertEqual(monitor.run_projects(self.data, Path("fake"), None), 0)
        self.assertEqual(monitor.project_health(self.data, project)["state"], "recent")
        report_path = path.with_name("report.json")
        report = json.loads(report_path.read_text())
        report["scanned_at"] = "2001-01-01T10:00:00+00:00"
        monitor.write_json(report_path, report)
        self.assertEqual(monitor.project_health(self.data, project)["state"], "overdue")
        monitor.write_json(path, {**json.loads(path.read_text()), "mode": "desktop"})
        desktop = Mock()
        desktop.status.return_value = {"active": False}
        self.assertEqual(monitor.project_health(self.data, project, desktop)["state"], "stopped")
        self.assertEqual(monitor.project_health(self.data, second, desktop)["state"], "recent")
        self.project_cli("pause", self.project_a)
        self.assertEqual(monitor.project_health(self.data, project, desktop)["state"], "paused")

    def test_notify_once_per_outage_and_keep_new_findings_until_delivered(self):
        project = self.project_cli("register", self.project_a)["project"]
        notify = Mock()
        delivery = Mock(side_effect=[ValueError("offline"), ValueError("offline"), None])

        def run():
            return monitor.run_projects(self.data, Path("scanner"), delivery, health_notifier=notify)

        with redirect_stderr(io.StringIO()), patch.object(monitor, "run_scan", return_value=scan_result({"x": 9})):
            self.assertEqual(run(), 1)
            self.assertEqual(run(), 1)
            notify.assert_called_once_with(project)
            failed = monitor.project_health(self.data, project)
            self.assertEqual(failed["state"], "failed")
            self.assertEqual(failed["findings"], 1)
            self.assertEqual(run(), 0)
            self.assertEqual(monitor.project_health(self.data, project)["state"], "recent")
            with patch.object(monitor, "run_scan", side_effect=ValueError("offline")):
                self.assertEqual(run(), 1)
            self.assertEqual(notify.call_count, 2)

    def test_heartbeat_private_separate_and_only_on_success(self):
        project = self.project_cli("register", self.project_a)["project"]
        self.project_cli("register", self.project_b)
        token = "private-test-signal"
        url = f"https://enterno.io/api/heartbeat/{token}"

        def watch(folder, endpoint):
            process = subprocess.run(
                [sys.executable, "-B", str(MONITOR), "projects", "--data-dir", str(self.data),
                 "watch", "--project", str(folder), "--free-plan-verified"],
                input=endpoint, check=False, capture_output=True, text=True)
            self.assertNotIn(token, process.stdout + process.stderr)
            return process.returncode

        self.assertNotEqual(watch(self.project_a, url.replace("enterno.io", "example.com")), 0)
        self.assertEqual(watch(self.project_a, url), 0)
        self.assertEqual(watch(self.project_a, url), 0)
        self.assertNotEqual(watch(self.project_b, url), 0)
        self.assertNotIn(token, json.dumps(monitor.project_health(self.data, project)))
        with patch.object(monitor, "HTTPSConnection") as https, redirect_stderr(io.StringIO()) as errors:
            with patch.object(monitor, "run_scan", side_effect=ValueError("error")):
                self.assertEqual(monitor.run_projects(self.data, Path("fake"), None), 1)
                https.assert_not_called()
            with patch.object(monitor, "run_scan", return_value=scan_result({})):
                https.return_value.getresponse.return_value.status = 302
                self.assertEqual(monitor.run_projects(self.data, Path("fake"), None), 1)
                self.assertEqual(monitor.project_health(self.data, project)["state"], "failed")
                https.return_value.getresponse.return_value.status = 204
                self.assertEqual(monitor.run_projects(self.data, Path("fake"), None), 0)
                self.assertEqual(https.call_count, 2)
                https.return_value.request.assert_called_with("GET", f"/api/heartbeat/{token}")
                self.project_cli("unwatch", self.project_a)
                self.assertEqual(monitor.run_projects(self.data, Path("fake"), None), 0)
                self.assertEqual(https.call_count, 2)
            self.assertNotIn(token, errors.getvalue())

    def test_two_plugin_copies_share_a_registry_and_projects_get_separate_alerts(self):
        second_install = self.base / "second-plugin.py"
        shutil.copyfile(MONITOR, second_install)
        registered = self.project_cli("register", self.project_a)
        self.assertEqual(registered, self.project_cli("register", self.project_a, script=second_install))
        self.project_cli("register", self.project_b, script=second_install)
        self.assertEqual(len(list((self.data / "projects").glob("*/project.json"))), 2)

        with patch.object(monitor, "download_scanner", return_value=Path("fake")) as download:
            with patch.object(monitor, "run_scan", return_value=scan_result({"example": 9})) as scan:
                status, events, _ = self.run_registry()
                self.assertEqual(status, 0)
                self.assertEqual(scan.call_count, 2)
                download.assert_called_once()
                self.assertEqual(self.run_registry()[:2], (0, []))

        ids = {event["project"]["id"] for event in events}
        self.assertEqual(ids, {monitor.project_info(self.project_a)["id"], monitor.project_info(self.project_b)["id"]})
        self.assertEqual(len({event["report_path"] for event in events}), 2)
        for event in events:
            self.assertEqual(json.loads(Path(event["report_path"]).read_text())["project"], event["project"])

    def test_failed_delivery_retries_only_the_undelivered_project(self):
        self.project_cli("register", self.project_a)
        self.project_cli("register", self.project_b)
        with patch.object(monitor, "download_scanner", return_value=Path("fake")):
            with patch.object(monitor, "run_scan", return_value=scan_result({"example": 9})):
                with patch.object(monitor, "deliver_findings", side_effect=[ValueError("offline"), None]) as send:
                    status, _, errors = self.run_registry()
                    self.assertEqual(status, 1)
                    self.assertIn("offline", errors)
                    self.assertEqual(send.call_count, 2)
                    undelivered = send.call_args_list[0].args[0]["project"]["id"]
                status, events, _ = self.run_registry()
        self.assertEqual(status, 0)
        self.assertEqual([event["project"]["id"] for event in events], [undelivered])

    def test_paused_projects_and_overlapping_runs_do_not_start_a_scan(self):
        self.project_cli("register", self.project_a)
        self.assertFalse(self.project_cli("pause", self.project_a)["enabled"])
        with patch.object(monitor, "download_scanner") as download:
            self.assertEqual(self.run_registry()[:2], (0, []))
            self.project_cli("register", self.project_a)
            with monitor.runner_lock(self.data / "run.lock") as acquired:
                self.assertTrue(acquired)
                status, events, errors = self.run_registry()
                self.assertEqual((status, events), (0, []))
                self.assertIn("already in progress", errors)
            download.assert_not_called()

    @unittest.skipUnless(shutil.which("git"), "git is required for this test")
    def test_registers_the_git_root_from_a_subdirectory(self):
        subprocess.run(["git", "-C", str(self.project_a), "init", "-q"], check=True)
        subdir = self.project_a / "src"
        subdir.mkdir()
        self.assertEqual(self.project_cli("register", subdir), self.project_cli("status", self.project_a))

    def test_different_case_for_the_same_folder_keeps_one_registration(self):
        alias = self.project_a.with_name("frontend")
        if not alias.is_dir():
            self.skipTest("this filesystem uses case-sensitive paths")
        self.assertEqual(self.project_cli("register", alias), self.project_cli("register", self.project_a))
        self.assertEqual(len(list((self.data / "projects").glob("*/project.json"))), 1)


if __name__ == "__main__":
    unittest.main()

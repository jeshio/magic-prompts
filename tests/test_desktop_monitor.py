import hashlib
import importlib.util
import json
from pathlib import Path
import plistlib
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPTS = Path(__file__).resolve().parents[1] / "skills/dependency-monitor/scripts"


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


desktop = load_module("native_desktop", "desktop.py")
monitor = load_module("monitor_with_desktop", "dependency-monitor.py")


class DesktopEnableTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self.root / "data"
        self.project = monitor.project_info(self.root)
        self.config = self.data / "projects" / self.project["id"] / "project.json"
        self.native = Mock()
        self.backend = SimpleNamespace(
            DesktopMonitor=Mock(return_value=self.native), desktop_supported=lambda: True,
            project_label=lambda project: project["name"],
        )

    def test_enable_prepares_notifications_and_reuses_the_installation(self):
        self.native.status.return_value = {"active": True}
        self.native.install.return_value = {"active": True, "id": "make-safe-test"}
        with patch.dict(sys.modules, {"desktop": self.backend}), patch.object(monitor, "prepare_desktop_scanner"):
            first = monitor.enable_desktop(self.data, self.project, self.config)
            second = monitor.enable_desktop(self.data, self.project, self.config)
        self.assertEqual(first, second)
        self.assertTrue(json.loads(self.config.read_text())["enabled"])
        self.native.notify.assert_called_once()

    def test_failed_schedule_registration_does_not_enable_the_project(self):
        self.native.status.return_value = {"active": False}
        self.native.install.side_effect = ValueError("scheduler refused registration")
        with patch.dict(sys.modules, {"desktop": self.backend}), patch.object(monitor, "prepare_desktop_scanner"):
            with self.assertRaisesRegex(ValueError, "scheduler refused"):
                monitor.enable_desktop(self.data, self.project, self.config)
        self.assertFalse(self.config.exists())

    def test_reuses_the_verified_scanner_for_later_projects(self):
        content = b"fixture binary"
        checksum = hashlib.sha256(content).hexdigest()
        destination = self.root / "osv-scanner"

        def download(directory):
            path = directory / "fixture"
            path.write_bytes(content)
            return path

        with patch.object(monitor, "scanner_asset", return_value=("fixture", checksum)):
            with patch.object(monitor, "download_scanner", side_effect=download) as fetch:
                monitor.prepare_desktop_scanner(destination)
                monitor.prepare_desktop_scanner(destination)
                fetch.assert_called_once()
        self.assertEqual(destination.read_bytes(), content)


class DesktopScheduleTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_mac_job_uses_a_stable_runner_and_one_daily_calendar_trigger(self):
        calls = []
        loaded = False

        def execute(argv, **kwargs):
            nonlocal loaded
            calls.append(argv)
            if argv[1] == "bootstrap":
                loaded = True
            return SimpleNamespace(
                returncode=113 if argv[1] == "print" and not loaded else 0,
                stdout="", stderr="",
            )

        with patch.object(desktop.sys, "platform", "darwin"), patch.object(desktop.os, "getuid", return_value=501, create=True):
            service = desktop.DesktopMonitor(self.root / "data", launch_agents=self.root)
            with patch.object(desktop, "execute", side_effect=execute):
                first = service.install()
                second = service.install()
            job = plistlib.loads(service.plist.read_bytes())

        self.assertEqual(first, second)
        self.assertTrue(first["active"])
        self.assertEqual(job["StartCalendarInterval"], {"Hour": 10, "Minute": 0})
        self.assertEqual(job["LimitLoadToSessionType"], "Aqua")
        self.assertEqual(job["ProgramArguments"][-2:], ["run", "--desktop"])
        self.assertEqual(sum(argv[1] == "bootstrap" for argv in calls), 1)

    def test_mac_failed_bootstrap_removes_the_pending_plist(self):
        def execute(argv, **kwargs):
            if argv[1] == "bootstrap":
                raise ValueError("bootstrap failed")
            return SimpleNamespace(returncode=113, stdout="", stderr="")

        with patch.object(desktop.sys, "platform", "darwin"), patch.object(desktop.os, "getuid", return_value=501, create=True):
            service = desktop.DesktopMonitor(self.root / "data", launch_agents=self.root)
            with patch.object(desktop, "execute", side_effect=execute):
                with self.assertRaisesRegex(ValueError, "bootstrap failed"):
                    service.ensure_mac()
            self.assertFalse(service.plist.exists())

    def test_windows_passes_paths_and_notice_as_data(self):
        data = self.root / "Каталог задач"
        with patch.object(desktop.sys, "platform", "win32"):
            service = desktop.DesktopMonitor(data)
            service.stage(SCRIPTS / "dependency-monitor.py")
            with patch.object(desktop, "execute", return_value=SimpleNamespace(stdout='{"active":true}')) as execute:
                service.notify('Проект «Магазин» & проверка', prepare=True)
                self.assertTrue(service.install()["active"])
        requests = [
            json.loads(call.kwargs["env"]["MAKE_SAFE_DESKTOP_REQUEST"])
            for call in execute.call_args_list
        ]
        self.assertEqual([request["mode"] for request in requests], ["notify", "schedule", "status"])
        self.assertEqual(requests[0]["message"], 'Проект «Магазин» & проверка')
        self.assertIn(f'"{service.runner}"', requests[1]["arguments"])
        self.assertTrue(requests[1]["arguments"].endswith("run --desktop"))
        self.assertEqual(requests[1]["taskName"], requests[2]["taskName"])


if __name__ == "__main__":
    unittest.main()

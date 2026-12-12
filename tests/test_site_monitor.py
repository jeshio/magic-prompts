import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "skills/site-monitor/scripts/site-monitor.py"
SPEC = importlib.util.spec_from_file_location("site_monitor", SCRIPT)
monitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(monitor)
URL = "https://site.example.com/"
LIVE_MONITOR = {"id": 42, "url": URL, "check_type": "http", "is_active": True, "notify_email": True, "last_status": "up"}


class BackupSignalTest(unittest.TestCase):
    def test_requires_completed_backup_verified_storage_and_fixed_destination(self):
        spec = importlib.util.spec_from_file_location("backup_signal", SCRIPT.with_name("backup-signal.py"))
        backup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(backup)
        token = "https://enterno.io/api/heartbeat/private_backup_1"
        with patch.object(backup, "HTTPSConnection") as https:
            secret = io.StringIO(token)
            self.assertFalse(backup.send_after_backup(1, True, secret))
            self.assertFalse(backup.send_after_backup(0, False, secret))
            self.assertEqual(secret.tell(), 0)
            with self.assertRaises(ValueError):
                backup.send_after_backup(0, True, io.StringIO(token.replace("enterno.io", "example.net")))
            https.assert_not_called()
            https.return_value.getresponse.return_value.status = 204
            self.assertTrue(backup.send_after_backup(0, True, secret))
            https.assert_called_once_with("enterno.io", timeout=10)
            https.return_value.request.assert_called_once_with("GET", "/api/heartbeat/private_backup_1")
            https.return_value.getresponse.return_value.status = 301
            self.assertFalse(backup.send_after_backup(0, True, io.StringIO(token)))
            self.assertEqual(https.return_value.close.call_count, 2)


class SiteMonitorTest(unittest.TestCase):
    def test_inspection_is_read_only_and_requires_the_same_site_and_receipt(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            monitor, "enterno_request", return_value={"data": LIVE_MONITOR}
        ) as api:
            state = Path(temporary) / "receipt.json"
            self.assertEqual(monitor.inspect_http("key", URL, 42, state)["receipt"], "not_tested")
            self.assertFalse(state.exists())
            for number, receipt in ((24, "not_tested"), (42, "confirmed")):
                state.write_text(json.dumps({"phase": "confirmed", "monitor_id": number, "test_id": "a" * 32}))
                info = monitor.inspect_http("key", URL, 42, state)
                self.assertEqual(info["receipt"], receipt)
                self.assertEqual(info["status"], "up")
            with self.assertRaises(monitor.SetupError):
                monitor.inspect_http("key", "https://other.example.com/", 42, state)
            self.assertEqual({call.args[1] for call in api.call_args_list}, {"GET"})

    def test_offer_choice_is_remembered_for_one_site(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_dir = Path(temporary) / "state"

            def status(command, url):
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), "--data-dir", str(data_dir), command, "--url", url],
                    capture_output=True, check=True, text=True,
                )
                return json.loads(result.stdout)

            self.assertFalse(status("status", URL)["handled"])
            self.assertFalse(data_dir.exists())
            self.assertTrue(status("remember", URL)["handled"])
            self.assertEqual(status("status", "https://SITE.example.com:443"), {
                "handled": True, "email_test": {"phase": "not_tested"},
            })
            self.assertFalse(status("status", f"{URL}another-project/")["handled"])

    def test_local_and_credential_urls_are_rejected(self):
        for url in (
            "https://user:password@site.example.com/", "https://site.example.com/?token=secret",
            "https://127.0.0.1/", "https://127.0.1/", "https://[::1]/", "https://dev.local/",
        ):
            with self.subTest(url=url), self.assertRaises(monitor.SetupError):
                monitor.public_url(url)

    def test_enabling_uses_the_free_interval_and_reuses_an_existing_check(self):
        with patch.object(monitor, "enterno_request", side_effect=[
            {"data": []}, {"data": {"id": 42}}, {"data": {"monitor": LIVE_MONITOR}},
            {"data": [LIVE_MONITOR]}, {"data": LIVE_MONITOR},
        ]) as request:
            self.assertTrue(monitor.http_monitor(URL, "test-key")["created"])
            self.assertEqual(monitor.http_monitor(URL, "test-key"), {
                "id": 42, "created": False, "active": True, "status": "up", "email_enabled": True,
            })

        self.assertEqual([call.args[1] for call in request.call_args_list], ["GET", "POST", "GET", "GET", "GET"])
        self.assertEqual(request.call_args_list[1].args[3], {
            "url": URL, "check_type": "http", "interval_minutes": 5, "expected_code": 200, "notify_email": True,
        })
        self.assertIn(monitor.site_key(URL), request.call_args_list[1].args[4])

    def test_enabling_email_on_an_existing_check_requires_the_option(self):
        existing = dict(LIVE_MONITOR, notify_email=False)
        with patch.object(monitor, "enterno_request", side_effect=[
            {"data": [existing]}, {"data": existing},
            {"data": [existing]}, {"data": existing}, {"data": LIVE_MONITOR}, {"data": LIVE_MONITOR},
        ]) as request:
            self.assertFalse(monitor.http_monitor(URL, "test-key")["email_enabled"])
            self.assertTrue(monitor.http_monitor(URL, "test-key", enable_existing_email=True)["email_enabled"])

        self.assertEqual(request.call_args_list[-2].args[1:], (
            "PUT", monitor.monitor_path(42), {"notify_email": True},
        ))

    def test_free_quota_and_incomplete_list_both_prevent_writes(self):
        full_list = [{"id": index, "url": f"https://site{index}.example.com/"} for index in range(10)]
        for response in ({"data": full_list}, {"data": [], "meta": {"pagination": {"pages": 2}}}):
            with self.subTest(response=response), patch.object(monitor, "enterno_request", return_value=response) as request:
                with self.assertRaises(monitor.SetupError):
                    monitor.http_monitor(URL, "test-key")
                self.assertEqual(request.call_count, 1)

    def test_enable_requires_explicit_free_plan_verification(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "enable-http", "--url", URL], capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--free-plan-verified", result.stderr)


class AlertTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(temporary) / "email-tests" / "state.json"
        self.monitors = {42: dict(LIVE_MONITOR)}
        self.time = 0
        self.keep_up = False
        self.drop_probe_query = False
        self.fail_delete = False
        self.request = self.enterContext(patch.object(monitor, "enterno_request", side_effect=self.enterno))
        self.enterContext(patch.object(monitor, "monotonic", side_effect=lambda: self.time))
        self.enterContext(patch.object(monitor, "sleep", side_effect=self.advance))

    def advance(self, seconds):
        self.time += seconds

    def enterno(self, key, method, path, payload=None, idempotency_key=None):
        self.assertEqual(key, "test-key")
        if method == "POST":
            self.assertNotIn(43, self.monitors)
            self.assertIn(f"{URL}?make_safe_alert_test=", payload["url"])
            self.assertEqual(payload["interval_minutes"], 5)
            self.assertTrue(payload["notify_email"])
            self.assertFalse(payload["notify_telegram"])
            self.assertFalse(payload["show_on_status_page"])
            self.monitors[43] = dict(payload, id=43, is_active=True)
            if self.drop_probe_query:
                self.monitors[43]["url"] = URL
            return {"data": {"id": 43}}
        if path.endswith("?per_page=100"):
            return {"data": list(self.monitors.values())}
        monitor_id = int(path.split("?id=")[1])
        current = self.monitors[monitor_id]
        if method == "GET":
            if monitor_id == 43:
                current["last_status"] = "up" if current["expected_code"] == 200 or self.keep_up else "down"
            return {"data": dict(current)}
        self.assertEqual(monitor_id, 43)
        if method == "PUT":
            current.update(payload)
            return {"data": current}
        self.assertEqual(method, "DELETE")
        self.assertFalse(current["is_active"])
        if self.fail_delete:
            raise monitor.SetupError("Temporary provider failure")
        del self.monitors[43]
        return {"data": None}

    def command(self, command, **options):
        return monitor.alert_command(SimpleNamespace(command=command, **options), "test-key", URL, self.path)

    def start(self):
        return self.command("test-email", monitor_id=42, repeat=False)

    def test_cleaned_outage_waits_for_the_owners_confirmation(self):
        result = self.start()
        self.assertEqual(result["phase"], "awaiting_receipt")
        self.assertTrue(result["test_name"].startswith("Make Safe email test "))
        self.assertGreaterEqual(self.time, monitor.FAILURE_WINDOW)
        self.assertEqual(self.monitors, {42: LIVE_MONITOR})
        self.assertEqual(self.start(), result)
        writes = [call.args[1:3] for call in self.request.call_args_list if call.args[1] != "GET"]
        self.assertEqual(writes, [
            ("POST", monitor.MONITORS_PATH), ("PUT", monitor.monitor_path(43)),
            ("PUT", monitor.monitor_path(43)), ("DELETE", monitor.monitor_path(43)),
        ])
        self.assertEqual(self.command("confirm-email", result="received")["phase"], "confirmed")

    def test_missing_email_keeps_working_site_check_and_marks_delivery_unconfirmed(self):
        self.start()
        self.assertEqual(self.command("confirm-email", result="missing")["phase"], "unconfirmed")
        self.assertEqual(self.monitors, {42: LIVE_MONITOR})

    def test_no_verified_outage_means_no_receipt_can_be_recorded(self):
        self.keep_up = True
        with self.assertRaisesRegex(monitor.SetupError, "before the deadline"):
            self.start()
        self.assertEqual(monitor.alert_state(self.path)["phase"], "unconfirmed")
        self.assertEqual(self.monitors, {42: LIVE_MONITOR})
        with self.assertRaisesRegex(monitor.SetupError, "no completed outage test"):
            self.command("confirm-email", result="received")

    def test_failed_cleanup_can_resume_without_another_test(self):
        self.fail_delete = True
        with self.assertRaisesRegex(monitor.SetupError, "Temporary provider failure"):
            self.start()
        self.assertEqual(monitor.alert_state(self.path)["phase"], "running")
        self.assertFalse(self.monitors[43]["is_active"])

        self.fail_delete = False
        self.assertEqual(self.command("cleanup-email-test")["phase"], "unconfirmed")
        self.assertEqual(self.monitors, {42: LIVE_MONITOR})
        self.assertEqual(sum(call.args[1] == "POST" for call in self.request.call_args_list), 1)

    def test_cleanup_uses_the_created_monitor_identity_if_provider_strips_the_query(self):
        self.drop_probe_query = True
        with self.assertRaisesRegex(monitor.SetupError, "separate test monitor"):
            self.start()
        self.assertEqual(monitor.alert_state(self.path)["phase"], "unconfirmed")
        self.assertEqual(self.monitors, {42: LIVE_MONITOR})

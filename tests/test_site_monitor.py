import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "skills/site-monitor/scripts/site-monitor.py"
SPEC = importlib.util.spec_from_file_location("site_monitor", SCRIPT)
monitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(monitor)
URL = "https://site.example.com/"


class SiteMonitorTest(unittest.TestCase):
    def test_offer_choice_is_remembered_for_one_site(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_dir = Path(temporary) / "state"

            def handled(command, url):
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), "--data-dir", str(data_dir), command, "--url", url],
                    capture_output=True, check=True, text=True,
                )
                return json.loads(result.stdout)["handled"]

            self.assertFalse(handled("status", URL))
            self.assertFalse(data_dir.exists())
            self.assertTrue(handled("remember", URL))
            self.assertTrue(handled("status", "https://SITE.example.com:443"))
            self.assertFalse(handled("status", f"{URL}another-project/"))

    def test_local_and_credential_urls_are_rejected(self):
        for url in (
            "https://user:password@site.example.com/", "https://site.example.com/?token=secret",
            "https://127.0.0.1/", "https://127.0.1/", "https://[::1]/", "https://dev.local/",
        ):
            with self.subTest(url=url), self.assertRaises(monitor.SetupError):
                monitor.public_url(url)

    def test_enabling_uses_the_free_interval_and_reuses_an_existing_check(self):
        existing = {"id": 42, "url": URL, "is_active": True, "notify_email": True}
        with patch.object(monitor, "enterno_request", side_effect=[
            {"data": []}, {"data": existing}, {"data": [existing]},
        ]) as request:
            self.assertTrue(monitor.http_monitor(URL, "test-key")["created"])
            self.assertEqual(monitor.http_monitor(URL, "test-key"), {
                "id": 42, "created": False, "active": True, "email_enabled": True,
            })

        self.assertEqual([call.args[1] for call in request.call_args_list], ["GET", "POST", "GET"])
        self.assertEqual(request.call_args_list[1].args[3], {
            "url": URL, "check_type": "http", "interval_minutes": 5, "expected_code": 200, "notify_email": True,
        })
        self.assertIn(monitor.site_key(URL), request.call_args_list[1].args[4])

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

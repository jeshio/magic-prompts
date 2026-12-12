import importlib.util
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "skills/vps/scripts/security-alerts.py"
SPEC = importlib.util.spec_from_file_location("security_alerts", SCRIPT)
alerts = importlib.util.module_from_spec(SPEC)
if os.name == "posix":
    SPEC.loader.exec_module(alerts)
CONFIG = {
    "label": "Магазин", "channel": "rusender", "token": "private-token",
    "from": "server@example.com", "to": "owner@example.com",
}


def entry(timestamp, message):
    return {"__REALTIME_TIMESTAMP": str(timestamp * 1_000_000), "MESSAGE": message}


@unittest.skipUnless(os.name == "posix", "The server monitor uses POSIX file locks.")
class SecurityAlertsTest(unittest.TestCase):
    def setUp(self):
        resources = ExitStack()
        self.addCleanup(resources.close)
        temp = resources.enter_context(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        resources.enter_context(patch.object(alerts, "ROOT", self.root))
        units = self.root / "systemd"
        units.mkdir()
        resources.enter_context(patch.object(alerts, "UNITS", units))

    def test_detects_privilege_key_config_firewall_and_port_changes_without_storing_values(self):
        home = self.root / "user"
        (home / ".ssh").mkdir(parents=True)
        (self.root / "group").write_text("sudo:x:27:\n")
        (self.root / "passwd").write_text(f"sample:x:1000:1000:Sample:{home}:/bin/sh\n")
        (self.root / "sudoers").write_text("initial")
        bindings = "tcp LISTEN 0 128 127.0.0.1:8000 0.0.0.0:*\nudp UNCONN 0 0 [::1]:53 [::]:*\n"
        with patch.object(alerts, "command", return_value=bindings) as command, \
                patch.object(alerts, "firewall", side_effect=["ufw", None]):
            before = alerts.snapshot(self.root)
            (self.root / "group").write_text("sudo:x:27:sample\n")
            (home / ".ssh/authorized_keys").write_text("ssh-ed25519 synthetic-key\n")
            (self.root / "sudoers").write_text("changed")
            command.return_value += "tcp LISTEN 0 128 [::]:8080 [::]:*\n"
            after = alerts.snapshot(self.root)
        self.assertEqual(before["ports"], [])
        self.assertEqual(after["ports"], ["tcp/8080"])
        self.assertEqual(alerts.differences(before, after), {"admin", "key", "settings", "port", "firewall"})
        self.assertEqual(alerts.differences(after, after), set())
        for value in ("synthetic-key", "sample", "changed"):
            self.assertNotIn(value, json.dumps(after))

    def test_logins_are_deduplicated_and_failure_bursts_can_span_two_runs(self):
        state = {"through": 1000, "addresses": {}, "failures": []}
        failed = "Failed password for invalid user someone from 192.0.2.1 port 50000 ssh2"
        accepted = "Accepted publickey for alice from 2001:db8::1 port 60000 ssh2"
        first = [entry(1000, accepted)] + [entry(1210 + i, failed) for i in range(19)]
        self.assertFalse(alerts.login_events(state, first, 1300))
        second = [entry(1320, failed), entry(1321, accepted)]
        self.assertEqual(alerts.login_events(state, second, 1600), {"login", "failures"})
        self.assertFalse(alerts.login_events(state, [entry(1640, accepted)], 1900))
        self.assertNotIn("2001:db8", json.dumps(state))
        self.assertNotIn("alice", json.dumps(state))

    def test_journal_without_ssh_evidence_is_not_reported_as_verified(self):
        state = {}
        with patch.object(alerts, "snapshot", return_value={"firewall": None}), \
                patch.object(alerts, "command", side_effect=['{"_COMM":"systemd"}', ""]):
            alerts.collect(state, 1100)
        self.assertFalse(state["ssh_observed"])
        alerts.login_events(state, [entry(1150, "Accepted publickey for alice from 192.0.2.1 port 50000 ssh2")], 1200)
        self.assertTrue(state["ssh_observed"])

    def test_different_login_addresses_inside_five_minutes_both_trigger_notifications(self):
        state = {"receipt": "confirmed"}
        with patch.object(alerts, "collect", return_value={"login"}), patch.object(alerts, "deliver") as mail:
            alerts.run_check(state, CONFIG, 2100)
            alerts.run_check(state, CONFIG, 2300)
            self.assertEqual(mail.call_count, 2)

    def test_retry_preserves_identity_and_queues_other_changes(self):
        state = {"receipt": "confirmed"}
        with patch.object(alerts, "collect", side_effect=[{"key"}, {"admin"}, set(), set()]), \
                patch.object(alerts, "deliver", side_effect=[OSError(), None, None]) as mail:
            with self.assertRaises(OSError):
                alerts.run_check(state, CONFIG, 2000)
            pending = alerts.read("state.json")["pending"]
            alerts.run_check(alerts.read("state.json"), CONFIG, 2110)
            self.assertEqual(mail.call_count, 1)
            alerts.run_check(alerts.read("state.json"), CONFIG, 2300)
            self.assertEqual(mail.call_args.args[1], pending)
            alerts.run_check(alerts.read("state.json"), CONFIG, 2600)
            self.assertEqual(mail.call_args.args[1]["events"], ["admin"])
            self.assertNotIn("pending", alerts.read("state.json"))

    def test_mail_has_no_raw_journal_data_and_a_blocked_recipient_is_not_success(self):
        alert = alerts.new_alert({"login", "port"}, 1000)
        with patch.object(alerts, "HTTPSConnection") as https:
            response = https.return_value.getresponse.return_value
            response.status = 202
            response.read.return_value = b'{"ok":true,"data":{"recipients":[{"status":"suppressed"}]}}'
            with self.assertRaises(alerts.MonitorError):
                alerts.deliver(CONFIG, alert)
            response.read.return_value = b'{"ok":true,"data":{"recipients":[{"status":"queued"}]}}'
            alerts.deliver(CONFIG, alert)
            method, path, body, headers = https.return_value.request.call_args.args
            self.assertEqual((method, path), ("POST", "/api/v1/public/emails"))
            self.assertEqual(headers["Idempotency-Key"], alert["id"])
            self.assertNotIn(CONFIG["token"].encode(), body)
            self.assertIn("Разобраться со сбоем", json.loads(body)["data"]["text"])
            self.assertTrue(https.return_value.close.called)

    def test_local_mail_uses_only_the_chosen_recipient(self):
        config = dict(CONFIG, channel="sendmail")
        with patch.object(alerts.subprocess, "run") as process:
            alerts.deliver(config, alerts.new_alert({"test"}, 1000))
        self.assertEqual(process.call_args.args[0], [str(alerts.SENDMAIL), "-i", "-t"])
        message = process.call_args.kwargs["input"]
        self.assertIn(b"To: owner@example.com", message)
        self.assertNotIn(CONFIG["token"].encode(), message)
        with self.assertRaises(alerts.MonitorError):
            alerts.validate_config(dict(CONFIG, to="owner@example.com\nBcc: other@example.com"))

    def test_one_timer_per_host_and_confirmation_requires_the_matching_test(self):
        enabled = False

        def systemctl(program, action, *options, **kwargs):
            nonlocal enabled
            self.assertEqual(program, "systemctl")
            if action == "start":
                alerts.execute(SimpleNamespace(command="check"))
            if action in ("enable", "disable"):
                enabled = action == "enable"

        def is_running(*args, **kwargs):
            return SimpleNamespace(returncode=0 if enabled else 1)

        def install(config):
            with patch.object(sys, "stdin", io.StringIO(json.dumps(config))):
                return alerts.execute(SimpleNamespace(command="enable", replace_delivery=False))

        with patch.object(alerts, "command", side_effect=systemctl), \
                patch.object(alerts.subprocess, "run", side_effect=is_running), \
                patch.object(alerts, "collect", return_value=set()), patch.object(alerts, "deliver") as mail:
            initial = install(CONFIG)
            self.assertTrue(initial["active"])
            self.assertTrue(initial["recent_check"])
            self.assertEqual(initial["receipt"], "awaiting_receipt")
            self.assertEqual(install(CONFIG), initial)
            self.assertEqual(mail.call_count, 1)
            self.assertEqual(len(list(alerts.UNITS.glob("*.timer"))), 1)
            self.assertEqual((self.root / "config.json").stat().st_mode & 0o777, 0o600)
            self.assertNotIn(CONFIG["token"], json.dumps(initial))
            self.assertNotIn(CONFIG["to"], json.dumps(initial))
            self.assertTrue(alerts.status(CONFIG["to"])["owner_matches"])
            self.assertFalse(alerts.status("other@example.com")["owner_matches"])
            with self.assertRaises(alerts.MonitorError):
                install(dict(CONFIG, to="other@example.com"))
            with self.assertRaises(alerts.MonitorError):
                alerts.execute(SimpleNamespace(command="confirm", result="received", test_id="stale"))
            missing = alerts.execute(SimpleNamespace(command="confirm", result="missing", test_id=initial["test_id"]))
            self.assertEqual(missing["receipt"], "unconfirmed")
            with patch.object(alerts, "collect", return_value={"key"}):
                alerts.execute(SimpleNamespace(command="check"))
            self.assertEqual(mail.call_count, 1)
            self.assertEqual(alerts.read("state.json")["waiting"], ["key"])
            new = alerts.execute(SimpleNamespace(command="retest"))
            confirmed = alerts.execute(SimpleNamespace(command="confirm", result="received", test_id=new["test_id"]))
            self.assertEqual(confirmed["receipt"], "confirmed")
            self.assertFalse(alerts.execute(SimpleNamespace(command="pause"))["active"])
            self.assertTrue(install(CONFIG)["active"])
            self.assertEqual(mail.call_count, 3)
            self.assertEqual(mail.call_args.args[1]["events"], ["key"])
            alerts.atomic_write(self.root / "config.json", json.dumps(dict(CONFIG, to="changed@example.com")))
            self.assertEqual(alerts.status()["receipt"], "not_tested")
            with self.assertRaises(alerts.MonitorError):
                alerts.execute(SimpleNamespace(command="check"))
            self.assertEqual(mail.call_count, 3)

    def test_scan_failure_keeps_baseline_and_suppresses_repeated_warnings_and_heartbeat(self):
        config = dict(CONFIG, heartbeat="https://enterno.io/api/heartbeat/probe")
        alerts.save({"baseline": {"firewall": "ufw"}, "through": 100, "receipt": "confirmed",
                     "delivery_id": alerts.delivery_id(config)})
        alerts.atomic_write(self.root / "config.json", json.dumps(config))
        with patch.object(alerts, "collect", side_effect=[OSError(), OSError(), set()]), \
                patch.object(alerts, "deliver") as mail, patch.object(alerts, "heartbeat") as heartbeat:
            for _ in range(2):
                alerts.execute(SimpleNamespace(command="check"))
            self.assertEqual(mail.call_count, 1)
            self.assertEqual(mail.call_args.args[1]["events"], ["unavailable"])
            self.assertEqual(alerts.read("state.json")["through"], 100)
            heartbeat.assert_not_called()
            alerts.execute(SimpleNamespace(command="check"))
            heartbeat.assert_called_once_with(config["heartbeat"])

    def test_heartbeat_waits_for_receipt_and_reports_error_and_recovery(self):
        config = dict(CONFIG, heartbeat="https://enterno.io/api/heartbeat/probe")
        alerts.save({"baseline": {}, "receipt": "awaiting_receipt", "delivery_id": alerts.delivery_id(config)})
        alerts.atomic_write(self.root / "config.json", json.dumps(config))
        with patch.object(alerts, "collect", return_value=set()), \
                patch.object(alerts, "heartbeat", side_effect=[OSError(), None]) as heartbeat, \
                patch.object(alerts.subprocess, "run", return_value=SimpleNamespace(returncode=0)):
            alerts.execute(SimpleNamespace(command="check"))
            heartbeat.assert_not_called()
            alerts.save({**alerts.read("state.json"), "receipt": "confirmed"})
            with self.assertRaises(OSError):
                alerts.execute(SimpleNamespace(command="check"))
            self.assertTrue(alerts.status()["heartbeat_error"])
            alerts.execute(SimpleNamespace(command="check"))
            self.assertFalse(alerts.status()["heartbeat_error"])
            self.assertEqual(heartbeat.call_count, 2)

    def test_failed_install_allows_approved_channel_correction_for_the_same_owner(self):
        def systemctl(program, action, *options, **kwargs):
            if action == "start":
                alerts.execute(SimpleNamespace(command="check"))

        with patch.object(alerts, "command", side_effect=systemctl), \
                patch.object(alerts, "collect", return_value=set()), \
                patch.object(alerts, "deliver", side_effect=[OSError(), None]) as mail, \
                patch.object(alerts.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as process:
            with self.assertRaises(OSError):
                alerts.enable(CONFIG)
            self.assertFalse(alerts.status()["active"])
            corrected = dict(CONFIG, token="replacement")
            with self.assertRaises(alerts.MonitorError):
                alerts.enable(corrected)
            with self.assertRaises(alerts.MonitorError):
                alerts.enable(dict(corrected, to="other@example.com"), replace_delivery=True)

            def activate(program, action, *options, **kwargs):
                systemctl(program, action, *options, **kwargs)
                if action == "enable":
                    process.return_value.returncode = 0

            with patch.object(alerts, "command", side_effect=activate):
                result = alerts.enable(corrected, replace_delivery=True)
            self.assertEqual(result["receipt"], "awaiting_receipt")
            self.assertTrue(result["active"])
            self.assertEqual(mail.call_count, 2)

    def test_explicit_free_channel_check_is_required(self):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "enable"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--free-channel-verified", result.stderr)

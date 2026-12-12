#!/usr/bin/env python3
"""Set up an Enterno HTTP monitor and verify outage emails separately."""

import argparse
import hashlib
from http.client import HTTPSConnection, HTTPException
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
from runpy import run_path
import signal
import sys
from time import monotonic, sleep
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4


STATE_DIR = Path.home() / ".make-safe" / "site-monitor"
MONITORS_PATH = "/api/v4/monitors.php"
HOSTNAME = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
PRIVATE_SUFFIXES = (".local", ".localhost", ".internal", ".test", ".invalid", ".example", ".onion", ".home.arpa")
STATE_HELPERS = Path(__file__).resolve().parents[2] / "dependency-monitor/scripts/dependency-monitor.py"
POLL_INTERVAL = 30
CHECK_INTERVAL = 5 * 60
FAILURE_WINDOW = 2 * CHECK_INTERVAL + 30


class SetupError(ValueError):
    """An error whose message can be shown without leaking setup data."""


def public_url(value):
    if not value.isprintable() or any(character in value for character in " ?#\\"):
        raise SetupError("Use the site's public HTTPS address without a query or fragment.")
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username is not None:
        raise SetupError("Use the site's public HTTPS address without credentials.")
    host = url.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    try:
        address = ip_address(host)
    except ValueError:
        if not HOSTNAME.fullmatch(host) or host.endswith(PRIVATE_SUFFIXES) or host.split(".")[-1].isdigit():
            raise SetupError("A public site address is required.") from None
    else:
        if not address.is_global or address.is_multicast or "%" in host:
            raise SetupError("A public site address is required.")
        host = f"[{address}]" if address.version == 6 else str(address)
    if url.port is not None and url.port != 443:
        host = f"{host}:{url.port}"
    return urlunsplit(("https", host, url.path or "/", "", ""))


def site_key(url):
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def enterno_request(key, method, path, payload=None, idempotency_key=None):
    headers = {"X-API-Key": key, "Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if idempotency_key is not None:
        headers["X-Idempotency-Key"] = idempotency_key
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    connection = HTTPSConnection("enterno.io", timeout=10)
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        if not 200 <= response.status < 300:
            raise SetupError(f"Enterno returned HTTP {response.status}. Check access and the free plan limits.")
        if method == "DELETE":
            return {"data": None}
        result = json.loads(response.read(1_048_576))
        if not isinstance(result, dict) or "data" not in result:
            raise SetupError("Enterno did not return monitor data.")
        return result
    finally:
        connection.close()


def list_monitors(key):
    response = enterno_request(key, "GET", f"{MONITORS_PATH}?per_page=100")
    monitors = response["data"]
    if not isinstance(monitors, list) or not all(isinstance(monitor, dict) for monitor in monitors):
        raise SetupError("Enterno did not return a monitor list.")
    pagination = response.get("meta", {}).get("pagination", {})
    if len(monitors) >= 100 or pagination.get("pages", 1) > 1:
        raise SetupError("Could not check the entire monitor list. Verify the free account and existing checks.")
    return monitors


def monitor_path(monitor_id):
    if type(monitor_id) is not int or monitor_id < 1:
        raise SetupError("The monitor ID was not verified.")
    return f"{MONITORS_PATH}?id={monitor_id}"


def get_monitor(key, monitor_id):
    data = enterno_request(key, "GET", monitor_path(monitor_id))["data"]
    monitor = data.get("monitor", data) if isinstance(data, dict) else None
    if not isinstance(monitor, dict) or positive_int(monitor.get("id")) != monitor_id:
        raise SetupError("Enterno did not confirm the monitor's settings.")
    return monitor


def create_http_monitor(key, url, request_id, *, test_name=None):
    options = {"name": test_name, "notify_telegram": False, "show_on_status_page": False} if test_name else {}
    response = enterno_request(
        key, "POST", MONITORS_PATH,
        {"url": url, "check_type": "http", "interval_minutes": CHECK_INTERVAL // 60,
         "expected_code": 200, "notify_email": True, **options},
        request_id,
    )
    return monitor_info(response["data"], created=True)["id"]


def http_monitor(url, key, *, enable_existing_email=False):
    monitors = list_monitors(key)

    for monitor in monitors:
        if monitor.get("check_type", "http") not in ("http", "https"):
            continue
        try:
            existing_url = public_url(monitor.get("url", ""))
        except (AttributeError, ValueError):
            continue
        if existing_url == url:
            monitor_id = monitor_info(monitor, created=False)["id"]
            current = get_site_monitor(key, monitor_id, url)
            if enable_existing_email and api_bool(current.get("is_active")) is True and api_bool(current.get("notify_email")) is not True:
                enterno_request(key, "PUT", monitor_path(monitor_id), {"notify_email": True})
                current = get_site_monitor(key, monitor_id, url)
            return monitor_info(current, created=False)

    if len(monitors) >= 10:
        raise SetupError("The free monitor limit is reached. Reuse an existing check or stop setup.")
    monitor_id = create_http_monitor(key, url, f"make-safe-http-{site_key(url)}")
    return monitor_info(get_site_monitor(key, monitor_id, url), created=True)


def get_site_monitor(key, monitor_id, url):
    current = get_monitor(key, monitor_id)
    if public_url(current.get("url", "")) != url or current.get("check_type", "http") not in ("http", "https"):
        raise SetupError("The monitor belongs to another site.")
    return current


def positive_int(value):
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        value = int(value)
    return value if type(value) is int and value > 0 else None


def api_bool(value):
    if value in (0, "0", "false"):
        return False
    if value in (1, "1", "true"):
        return True
    return None


def check_status(monitor):
    status = monitor.get("last_status") or monitor.get("status")
    return status if status in ("up", "down") else "unknown"


def monitor_info(monitor, *, created):
    monitor_id = positive_int(monitor.get("id"))
    if monitor_id is None:
        raise SetupError("The monitor ID was not verified. Check the account before retrying.")
    return {
        "id": monitor_id,
        "created": created,
        "active": api_bool(monitor.get("is_active")),
        "status": check_status(monitor),
        "email_enabled": api_bool(monitor.get("notify_email")),
    }


def alert_state(path):
    if not path.is_file():
        return None
    state = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(state, dict) or state.get("phase") not in ("running", "awaiting_receipt", "confirmed", "unconfirmed"):
        raise SetupError("The alert test record is invalid.")
    test_id = state.get("test_id")
    monitor_id = state.get("monitor_id")
    if not isinstance(test_id, str) or not re.fullmatch(r"[0-9a-f]{32}", test_id) or type(monitor_id) is not int or monitor_id < 1:
        raise SetupError("The alert test record has no valid monitor identity.")
    probe_id = state.get("probe_id")
    if "probe_id" in state and (type(probe_id) is not int or probe_id < 1 or probe_id == monitor_id):
        raise SetupError("The temporary monitor identity is invalid.")
    return state


def test_url(url, state):
    return f'{url}?make_safe_alert_test={state["test_id"]}'


def test_name(state):
    return f'Make Safe email test {state["test_id"][:8]}'


def alert_result(state, url):
    if state is None:
        return {"phase": "not_tested"}
    result = {"phase": state["phase"], "monitor_id": state["monitor_id"]}
    if state["phase"] in ("running", "awaiting_receipt"):
        result.update(test_url=test_url(url, state), test_name=test_name(state))
    return result


def require_email_setup(key, monitor_id, url):
    current = get_site_monitor(key, monitor_id, url)
    if api_bool(current.get("is_active")) is not True or api_bool(current.get("notify_email")) is not True:
        raise SetupError("The site monitor and its email notifications must be enabled before the test.")
    if check_status(current) != "up":
        raise SetupError("Wait for a successful check from the site monitor before verifying outage emails.")


def get_probe(key, probe_id, url):
    probe = get_monitor(key, probe_id)
    if probe.get("url") != url or api_bool(probe.get("is_active")) is not True or api_bool(probe.get("notify_email")) is not True:
        raise SetupError("Enterno did not verify the separate test monitor and its email settings.")
    if api_bool(probe.get("notify_telegram")) is not False:
        raise SetupError("Enterno did not confirm that Telegram is disabled for the test monitor.")
    if api_bool(probe.get("show_on_status_page")) is True:
        raise SetupError("The test monitor is visible on the public status page.")
    return probe


def remove_probe(key, url, state):
    target = test_url(url, state)
    saved_id = state.get("probe_id")
    candidates = [
        monitor for monitor in list_monitors(key)
        if monitor.get("url") == target or (saved_id is not None and positive_int(monitor.get("id")) == saved_id)
    ]
    if not candidates:
        return
    if len(candidates) != 1:
        raise SetupError("Multiple test monitors match. Check them in Enterno before retrying.")
    probe = candidates[0]
    probe_id = monitor_info(probe, created=False)["id"]
    if probe_id == state["monitor_id"] or (saved_id is not None and saved_id != probe_id):
        raise SetupError("The test monitor could not be distinguished from the site monitor.")
    if probe.get("url") != target and probe.get("name") != test_name(state):
        raise SetupError("The temporary monitor's identity changed. Check it in Enterno before retrying.")
    enterno_request(key, "PUT", monitor_path(probe_id), {"is_active": False})
    enterno_request(key, "DELETE", monitor_path(probe_id))
    if any(positive_int(monitor.get("id")) == probe_id or monitor.get("url") == target for monitor in list_monitors(key)):
        raise SetupError("The temporary test monitor is still listed in Enterno.")


def wait_for_probe(key, probe_id, url, *, expected, timeout, down_window=0):
    deadline = monotonic() + timeout
    first_down = None
    while True:
        probe = get_probe(key, probe_id, url)
        if positive_int(probe.get("expected_code")) != expected:
            raise SetupError("Enterno did not save the test monitor's expected HTTP status.")
        status = check_status(probe)
        now = monotonic()
        if expected == 200 and status == "up":
            return
        if expected != 200 and status == "down":
            if first_down is None:
                first_down = now
            if now >= first_down + down_window:
                return
        else:
            first_down = None
        if now >= deadline:
            raise SetupError("Enterno did not show the expected test checks before the deadline.")
        sleep(min(POLL_INTERVAL, deadline - now))


def run_alert_test(key, url, monitor_id, state_path, write_json):
    require_email_setup(key, monitor_id, url)
    existing = list_monitors(key)
    if len(existing) >= 10:
        raise SetupError("There is no free slot for a temporary email test monitor.")

    state = {"phase": "running", "monitor_id": monitor_id, "test_id": uuid4().hex}
    write_json(state_path, state)
    target = test_url(url, state)
    completed = False
    try:
        probe_id = create_http_monitor(key, target, f'make-safe-alert-{state["test_id"]}', test_name=test_name(state))
        if probe_id == monitor_id or any(positive_int(monitor.get("id")) == probe_id for monitor in existing):
            raise SetupError("Enterno did not create a separate monitor for the email test.")
        state["probe_id"] = probe_id
        write_json(state_path, state)
        wait_for_probe(key, probe_id, target, expected=200, timeout=CHECK_INTERVAL + 90)
        enterno_request(key, "PUT", monitor_path(probe_id), {"expected_code": 204})
        wait_for_probe(key, probe_id, target, expected=204, timeout=3 * CHECK_INTERVAL + 120, down_window=FAILURE_WINDOW)
        completed = True
    finally:
        remove_probe(key, url, state)
        state["phase"] = "awaiting_receipt" if completed else "unconfirmed"
        write_json(state_path, state)
    return alert_result(state, url)


def alert_command(args, key, url, state_path):
    state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    helpers = run_path(str(STATE_HELPERS))
    write_json = helpers["write_json"]
    with helpers["runner_lock"](state_path.with_suffix(".lock")) as acquired:
        if not acquired:
            raise SetupError("An alert test is already running for this site.")
        state = alert_state(state_path)
        if state and state["phase"] == "running":
            remove_probe(key, url, state)
            state["phase"] = "unconfirmed"
            write_json(state_path, state)
        if args.command == "cleanup-email-test":
            return alert_result(state, url)
        if args.command == "test-email":
            if state and state["monitor_id"] == args.monitor_id and state["phase"] in ("awaiting_receipt", "confirmed") and not args.repeat:
                return alert_result(state, url)
            return run_alert_test(key, url, args.monitor_id, state_path, write_json)
        if not state or state["phase"] != "awaiting_receipt":
            raise SetupError("There is no completed outage test awaiting an email confirmation.")
        if args.result == "received":
            require_email_setup(key, state["monitor_id"], url)
        state["phase"] = "confirmed" if args.result == "received" else "unconfirmed"
        write_json(state_path, state)
        return alert_result(state, url)


def inspect_http(key, url, monitor_id, state_path):
    info = monitor_info(get_site_monitor(key, monitor_id, url), created=False)
    test = alert_state(state_path)
    info["receipt"] = test["phase"] if test and test["monitor_id"] == monitor_id else "not_tested"
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=STATE_DIR)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("status", "remember", "inspect-http", "enable-http", "test-email", "confirm-email", "cleanup-email-test"):
        options = commands.add_parser(command)
        options.add_argument("--url", required=True)
        if command in ("enable-http", "test-email"):
            options.add_argument("--free-plan-verified", required=True, action="store_true")
        if command == "enable-http":
            options.add_argument("--enable-existing-email", action="store_true")
        if command in ("test-email", "inspect-http"):
            options.add_argument("--monitor-id", type=int, required=True)
        if command == "test-email":
            options.add_argument("--repeat", action="store_true")
        if command == "confirm-email":
            options.add_argument("--result", choices=("received", "missing"), required=True)
    args = parser.parse_args()

    try:
        url = public_url(args.url)
        slug = site_key(url)
        state_path = args.data_dir / "email-tests" / f"{slug}.json"
        if args.command in ("status", "remember"):
            marker = args.data_dir / slug
            if args.command == "remember":
                marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                marker.touch(mode=0o600, exist_ok=True)
            result = {"handled": marker.is_file(), "email_test": alert_result(alert_state(state_path), url)}
        else:
            key = os.environ.get("ENTERNO_API_KEY", "").strip()
            if not key:
                raise SetupError("Enterno credentials are missing from the process environment.")
            if args.command == "inspect-http":
                result = inspect_http(key, url, args.monitor_id, state_path)
            elif args.command == "enable-http":
                result = http_monitor(url, key, enable_existing_email=args.enable_existing_email)
            else:
                if args.command == "test-email":
                    def interrupt(*_):
                        raise KeyboardInterrupt

                    signal.signal(signal.SIGTERM, interrupt)
                result = alert_command(args, key, url, state_path)
    except KeyboardInterrupt:
        print("The alert test was interrupted. Check its saved status before retrying.", file=sys.stderr)
        return 1
    except SetupError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, HTTPException, ValueError, TypeError, AttributeError):
        # Never print provider response bodies, raw URLs or secret headers on failure.
        print("Could not read monitoring state or verify the provider response.", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())

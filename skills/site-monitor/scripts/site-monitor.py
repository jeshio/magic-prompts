#!/usr/bin/env python3
"""Remember the monitoring offer locally and set up an Enterno HTTP monitor."""

import argparse
import hashlib
from http.client import HTTPSConnection, HTTPException
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit, urlunsplit


STATE_DIR = Path.home() / ".make-safe" / "site-monitor"
MONITORS_PATH = "/api/v4/monitors.php"
HOSTNAME = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
PRIVATE_SUFFIXES = (".local", ".localhost", ".internal", ".test", ".invalid", ".example", ".onion", ".home.arpa")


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
        result = json.loads(response.read(1_048_576))
        if not isinstance(result, dict) or "data" not in result:
            raise SetupError("Enterno did not return monitor data.")
        return result
    finally:
        connection.close()


def http_monitor(url, key):
    response = enterno_request(key, "GET", f"{MONITORS_PATH}?per_page=100")
    monitors = response["data"]
    if not isinstance(monitors, list):
        raise SetupError("Enterno did not return a monitor list.")
    pagination = response.get("meta", {}).get("pagination", {})
    if len(monitors) >= 100 or pagination.get("pages", 1) > 1:
        raise SetupError("Could not check the entire monitor list. Verify the free account and existing checks.")

    for monitor in monitors:
        if monitor.get("check_type", "http") not in ("http", "https"):
            continue
        try:
            existing_url = public_url(monitor.get("url", ""))
        except (AttributeError, ValueError):
            continue
        if existing_url == url:
            return monitor_info(monitor, created=False)

    if len(monitors) >= 10:
        raise SetupError("The free monitor limit is reached. Reuse an existing check or stop setup.")
    response = enterno_request(
        key, "POST", MONITORS_PATH,
        {"url": url, "check_type": "http", "interval_minutes": 5, "expected_code": 200, "notify_email": True},
        f"make-safe-http-{site_key(url)}",
    )
    return monitor_info(response["data"], created=True)


def monitor_info(monitor, *, created):
    monitor_id = monitor.get("id")
    if isinstance(monitor_id, str) and monitor_id.isascii() and monitor_id.isdecimal():
        monitor_id = int(monitor_id)
    if type(monitor_id) is not int or monitor_id < 1:
        raise SetupError("The monitor ID was not verified. Check the account before retrying.")
    active = monitor.get("is_active")
    email_enabled = monitor.get("notify_email")
    return {
        "id": monitor_id,
        "created": created,
        "active": bool(active) if active in (0, 1) else None,
        "email_enabled": bool(email_enabled) if email_enabled in (0, 1) else None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=STATE_DIR)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("status", "remember", "enable-http"):
        options = commands.add_parser(command)
        options.add_argument("--url", required=True)
        if command == "enable-http":
            options.add_argument("--free-plan-verified", required=True, action="store_true")
    args = parser.parse_args()

    try:
        url = public_url(args.url)
        if args.command == "enable-http":
            key = os.environ.get("ENTERNO_API_KEY", "").strip()
            if not key:
                raise SetupError("Enterno credentials are missing from the process environment.")
            result = http_monitor(url, key)
        else:
            marker = args.data_dir / site_key(url)
            if args.command == "remember":
                marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                marker.touch(mode=0o600, exist_ok=True)
            result = {"handled": marker.is_file()}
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

#!/usr/bin/env python3
"""A post-success hook for a verified backup. No schedule or backup access."""

import argparse
from http.client import HTTPException, HTTPSConnection
import re
import sys


def send_after_backup(exit_code, storage_verified, secret):
    if exit_code != 0 or not storage_verified:
        return False
    url = secret.readline(512).strip()
    match = re.fullmatch(r"https://enterno\.io(/api/heartbeat/[A-Za-z0-9_-]+)", url)
    if not match:
        raise ValueError("Invalid heartbeat address.")
    connection = HTTPSConnection("enterno.io", timeout=10)
    try:
        connection.request("GET", match.group(1))
        return 200 <= connection.getresponse().status < 300
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-exit-code", required=True, type=int)
    parser.add_argument("--storage-verified", action="store_true")
    args = parser.parse_args()
    try:
        if send_after_backup(args.backup_exit_code, args.storage_verified, sys.stdin):
            return 0
    except (OSError, HTTPException, ValueError):
        pass
    print("Could not confirm a successful backup signal.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

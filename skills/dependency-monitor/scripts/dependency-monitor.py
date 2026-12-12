#!/usr/bin/env python3
"""Run a read-only dependency scan and report new high-severity findings."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from urllib.request import Request, urlopen


SCANNER_VERSION = "2.7.1"
PROJECT_SCHEMA = 2
MAX_DELAY = 48 * 3600
DEFAULT_DATA_DIR = Path.home() / ".make-safe" / "dependency-monitor"
SCAN_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, subprocess.TimeoutExpired)
# Digests published with https://github.com/google/osv-scanner/releases/tag/v2.7.1
CHECKSUMS = {
    "darwin_amd64": "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
    "darwin_arm64": "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
    "linux_amd64": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
    "linux_arm64": "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
    "windows_amd64.exe": "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800",
    "windows_arm64.exe": "5f3998b55c9268f8468502bbcb60645038fd5b145ee5e685e6ae2a32e923afc7",
}


def scanner_asset():
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
    suffix = ".exe" if system == "windows" else ""
    target = f"{system}_{arch}{suffix}"
    checksum = CHECKSUMS.get(target)
    if checksum is None:
        raise ValueError("No scanner is bundled for this platform. Supply --scanner.")
    return f"osv-scanner_{target}", checksum


def file_checksum(path):
    with path.open("rb") as output:
        return hashlib.file_digest(output, "sha256").hexdigest()


def download_scanner(directory):
    asset, checksum = scanner_asset()
    binary = directory / asset
    url = f"https://github.com/google/osv-scanner/releases/download/v{SCANNER_VERSION}/{binary.name}"
    request = Request(url, headers={"User-Agent": "Make-Safe-Dependency-Monitor"})
    with urlopen(request, timeout=45) as response, binary.open("wb") as output:
        shutil.copyfileobj(response, output)
    if file_checksum(binary) != checksum:
        raise ValueError("OSV-Scanner download did not match the expected checksum.")
    binary.chmod(0o700)
    return binary


def prepare_desktop_scanner(destination):
    _, checksum = scanner_asset()
    if destination.is_file() and file_checksum(destination) == checksum:
        return
    with TemporaryDirectory(prefix="scanner-install-", dir=destination.parent) as directory:
        os.replace(download_scanner(Path(directory)), destination)


def run_scan(root, scanner):
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    result = subprocess.run(
        [str(scanner), "scan", "source", "--recursive", "--format", "sarif", "."],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        **options,
    )
    if result.returncode not in (0, 1):
        message = f"OSV-Scanner returned {result.returncode}."
        if result.returncode == 128:
            message += " No supported packages were found."
        raise ValueError(message)
    return json.loads(result.stdout)


def project_info(path, *, git_root=False):
    root = path.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"Project is not a directory: {root}")
    if git_root and shutil.which("git"):
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            check=False,
            capture_output=True,
            timeout=5,
        )
        if result.returncode == 0 and result.stdout:
            root = Path(os.fsdecode(result.stdout.rstrip(b"\r\n"))).resolve(strict=True)
    if sys.platform == "darwin":
        # APFS can accept several spellings of a directory with different case.
        import fcntl
        if hasattr(fcntl, "F_GETPATH"):
            descriptor = os.open(root, os.O_RDONLY)
            try:
                physical_path = fcntl.fcntl(descriptor, fcntl.F_GETPATH, bytes(1024))
                root = Path(os.fsdecode(physical_path.split(b"\0", 1)[0]))
            finally:
                os.close(descriptor)
    project_id = hashlib.sha256(os.fsencode(os.path.normcase(str(root)))).hexdigest()
    return {"id": project_id, "root": str(root), "name": root.name or str(root)}


def parse_sarif(sarif):
    runs = sarif.get("runs")
    if sarif.get("version") != "2.1.0" or not runs:
        raise ValueError("Expected a SARIF 2.1.0 scan with at least one run.")

    findings = {}
    unscored = 0
    for run in runs:
        driver = run["tool"]["driver"]
        if driver["name"] != "osv-scanner":
            raise ValueError("Expected results from OSV-Scanner.")
        if any(item.get("executionSuccessful") is False for item in run.get("invocations", [])):
            raise ValueError("The SARIF report indicates a failed scan.")
        rules = {rule["id"]: rule for rule in driver.get("rules", [])}
        for result in run.get("results", []):
            rule = rules[result["ruleId"]]
            severity = rule.get("properties", {}).get("security-severity")
            if severity is None:
                unscored += 1
                continue
            score = float(severity)
            if not math.isfinite(score) or not 0 <= score <= 10:
                raise ValueError("Unexpected CVSS score in OSV-Scanner report.")
            if score < 7:
                continue
            fingerprint = result["partialFingerprints"]["primaryLocationLineHash"]
            if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
                raise ValueError("Missing or invalid dependency finding fingerprint.")
            location = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            findings[fingerprint] = {
                "fingerprint": fingerprint,
                "advisory": rule["id"],
                "severity": "critical" if score >= 9 else "high",
                "score": score,
                "description": result["message"]["text"],
                "source": location,
            }
    return findings, unscored


def write_json(path, data):
    # Keep the previous complete file if writing or replacing it fails.
    with NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
    try:
        temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def read_project_file(path, project, field, kind):
    if path is None or not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data.get(field), kind):
        raise ValueError(f"Unexpected dependency monitor file format: {path}")
    if data.get("schema") == 1 and "project" not in data:
        # An older file has no project identity. Start a fresh history once.
        return None
    if data.get("schema") != PROJECT_SCHEMA or data.get("project", {}).get("id") != project["id"]:
        raise ValueError(f"Dependency monitor file belongs to another project or format: {path}")
    return data


def scan_project(project, report_path, state_path, *, scanner=None, sarif=None, on_findings=None):
    read_project_file(report_path, project, "findings", list)
    state = read_project_file(state_path, project, "fingerprints", list)
    fingerprints = state["fingerprints"] if state else []
    if not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) for value in fingerprints):
        raise ValueError("Invalid fingerprint in dependency monitor state.")
    previous = set(fingerprints)

    if sarif is not None:
        scan = json.loads(sarif.read_text(encoding="utf-8"))
    elif scanner is not None:
        scan = run_scan(project["root"], scanner)
    else:
        with TemporaryDirectory(prefix="make-safe-scan-") as directory:
            scan = run_scan(project["root"], download_scanner(Path(directory)))

    findings, unscored = parse_sarif(scan)
    active = set(findings)
    new = active - previous
    report = {
        "schema": PROJECT_SCHEMA,
        "project": project,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "findings": [dict(findings[key], new=key in new) for key in sorted(active)],
        "unscored": unscored,
    }
    write_json(report_path, report)
    if new and on_findings is not None:
        on_findings(report)
    if state_path is not None and (state is None or active != previous):
        write_json(state_path, {
            "schema": PROJECT_SCHEMA, "project": project, "fingerprints": sorted(active),
        })
    return report


@contextmanager
def runner_lock(path):
    # The OS releases this lock if the runner exits or is interrupted.
    with path.open("a+b") as lock:
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK):
                raise
            yield False
        else:
            yield True


def deliver_findings(report, report_path, notifier):
    project = report["project"]
    findings = [finding for finding in report["findings"] if finding["new"]]
    event = {
        "type": "new_vulnerabilities",
        "project": project,
        "report_path": str(report_path),
        "findings": findings,
    }
    payload = json.dumps(event, ensure_ascii=True)
    if callable(notifier):
        notifier(event)
    elif notifier is None:
        print(payload, flush=True)
    else:
        result = subprocess.run(
            [str(notifier)], input=payload + "\n", text=True, encoding="utf-8",
            capture_output=True, check=False, timeout=30,
        )
        if result.returncode != 0:
            raise ValueError(f"Notification delivery failed with exit code {result.returncode}.")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def age(value):
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None:
        raise ValueError("Missing timezone in monitor timestamp.")
    return (datetime.now(timezone.utc) - timestamp).total_seconds()


def project_health(data_dir, project, desktop=None, schedule=None):
    directory = data_dir / "projects" / project["id"]
    path = directory / "project.json"
    config = read_project_file(path, project, "enabled", bool)
    if not config:
        return {"state": "not_configured"}
    if not config["enabled"]:
        return {"state": "paused"}
    report = read_project_file(directory / "report.json", project, "findings", list)
    health = read_project_file(directory / "health.json", project, "ok", bool)
    last = report["scanned_at"] if report else None
    info = {"last_scan": last, "findings": len(report["findings"]) if report else None,
            "last_attempt": health["attempt"] if health else None,
            "heartbeat_configured": (directory / "heartbeat.json").is_file()}
    if health and not health["ok"]:
        info["state"] = "failed"
    elif last:
        delay = age(last)
        info["state"] = "overdue" if delay > MAX_DELAY else "recent"
        if delay < -300:
            info["state"] = "unknown"
    else:
        info["state"] = "overdue" if datetime.now().timestamp() - path.stat().st_mtime > MAX_DELAY else "waiting"
    if config.get("mode") == "desktop" or ("mode" not in config and (data_dir / "desktop").exists()):
        info["schedule"] = "unknown"
        if desktop is not None:
            active = (schedule or desktop.status())["active"] and desktop.runner.is_file() and desktop.scanner.is_file()
            info["schedule"] = "active" if active else "stopped"
            if not active:
                info["state"] = "stopped"
            elif "mode" not in config:
                info["runner_update"] = desktop.runner.read_bytes() != Path(__file__).read_bytes()
    return info


def heartbeat_token(value):
    match = re.fullmatch(r"https://enterno\.io/api/heartbeat/([A-Za-z0-9_-]+)", value)
    if not match:
        raise ValueError("Invalid Enterno heartbeat URL.")
    return match.group(1)


def send_heartbeat(path, project):
    config = read_project_file(path, project, "url", str)
    if not config:
        return
    token = heartbeat_token(config["url"])
    connection = HTTPSConnection("enterno.io", timeout=10)
    try:
        connection.request("GET", "/api/heartbeat/" + token)
        if not 200 <= connection.getresponse().status < 300:
            raise ValueError("Heartbeat rejected.")
    except (HTTPException, OSError):
        raise ValueError("Could not send the dependency check heartbeat.") from None
    finally:
        connection.close()


def record_health(path, project, ok, notify):
    previous = read_project_file(path, project, "ok", bool) or {}
    warned = not ok and previous.get("warned", False)
    state = {"schema": PROJECT_SCHEMA, "project": project, "ok": ok, "attempt": utc_now(), "warned": warned}
    write_json(path, state)
    if not ok and not warned and notify:
        notify(project)
        write_json(path, {**state, "warned": True})


def run_projects(data_dir, scanner, notifier, *, record_run=False, health_notifier=None):
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with runner_lock(data_dir / "run.lock") as acquired:
        if not acquired:
            print("A dependency monitor run is already in progress.", file=sys.stderr)
            return 0

        errors = []
        download_failed = False
        with TemporaryDirectory(prefix="make-safe-scan-") as directory:
            for config_path in sorted((data_dir / "projects").glob("*/project.json")):
                label = config_path.parent.name
                owner = None
                ok = False
                try:
                    config = json.loads(config_path.read_text(encoding="utf-8"))
                    if config["enabled"] is False:
                        continue
                    if config["schema"] != PROJECT_SCHEMA or config["project"]["id"] != label:
                        raise ValueError("Invalid project registration.")
                    owner = config["project"]
                    label = config["project"]["root"]
                    project = project_info(Path(label))
                    if project["id"] != config_path.parent.name:
                        raise ValueError("Project registration no longer matches its directory.")
                    if config["enabled"] is not True:
                        raise ValueError("Invalid project registration.")
                    if scanner is None:
                        if download_failed:
                            raise ValueError("Scanner unavailable.")
                        try:
                            scanner = download_scanner(Path(directory))
                        except (OSError, ValueError) as error:
                            download_failed = True
                            raise ValueError(f"Could not prepare the dependency scanner: {error}") from None
                    report_path = config_path.with_name("report.json")
                    scan_project(
                        project, report_path, config_path.with_name("state.json"), scanner=scanner,
                        on_findings=lambda report: deliver_findings(report, report_path, notifier),
                    )
                    send_heartbeat(config_path.with_name("heartbeat.json"), project)
                    ok = True
                except SCAN_ERRORS as error:
                    errors.append(f"Dependency monitor failed for {label}: {error}")
                if owner:
                    try:
                        record_health(config_path.with_name("health.json"), owner, ok, health_notifier)
                    except SCAN_ERRORS as error:
                        errors.append(f"Could not record monitor health for {label}: {error}")
        for error in errors:
            print(error, file=sys.stderr)
        if record_run:
            write_json(data_dir / "last-run.json", {
                "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "ok": not errors,
                "errors": [error[:500] for error in errors],
            })
    return int(bool(errors))


def enable_desktop(data_dir, project, config_path):
    from desktop import DesktopMonitor, desktop_supported, project_label

    if not desktop_supported():
        raise ValueError("Use a native macOS or Windows session to enable desktop monitoring.")
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with runner_lock(data_dir / "setup.lock") as acquired:
        if not acquired:
            raise ValueError("Another Make Safe installation is in progress. Try again when it finishes.")
        config = read_project_file(config_path, project, "enabled", bool)
        desktop = DesktopMonitor(data_dir)
        desktop.stage(Path(__file__))
        prepare_desktop_scanner(desktop.scanner)
        if not config or not config["enabled"] or not desktop.status()["active"]:
            label = project_label(project)
            desktop.notify(f"Проверка доставки уведомлений для {label}.", prepare=True)
        schedule = desktop.install()
        if not config or not config["enabled"] or config.get("mode") != "desktop":
            config_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write_json(config_path, {"schema": PROJECT_SCHEMA, "project": project, "enabled": True, "mode": "desktop"})
        return schedule


def project_command(argv):
    parser = argparse.ArgumentParser(prog="dependency-monitor.py projects")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR, help="Shared per-user monitor data.")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("register", "status", "pause", "enable", "test-notification", "watch", "unwatch"):
        arguments = commands.add_parser(command)
        arguments.add_argument("--project", type=Path, default=Path.cwd())
        if command == "status":
            arguments.add_argument("--desktop", action="store_true", help="Check the native scheduled task too.")
        if command == "watch":
            arguments.add_argument("--free-plan-verified", required=True, action="store_true")
    run = commands.add_parser("run")
    run.add_argument("--scanner", type=Path, help="Use an existing OSV-Scanner executable.")
    delivery = run.add_mutually_exclusive_group()
    delivery.add_argument("--notify", type=Path, help="Pass each new finding batch as JSON to this executable.")
    delivery.add_argument("--desktop", action="store_true", help="Show system notifications without an external notifier.")
    args = parser.parse_args(argv)
    data_dir = args.data_dir.resolve()
    if args.command == "run":
        notifier = args.notify.resolve() if args.notify else None
        scanner = args.scanner.resolve() if args.scanner else None
        health_notifier = None
        if args.desktop:
            from desktop import DesktopMonitor, desktop_supported, project_label
            if not desktop_supported():
                raise ValueError("Desktop notifications require macOS or Windows.")
            desktop = DesktopMonitor(data_dir)
            notifier = desktop.notify_findings
            scanner = scanner or desktop.scanner

            def health_notifier(project):
                desktop.notify(f"{project_label(project)}. Сбой проверки библиотек или оповещений. "
                               "Откройте Make Safe → «Управление защитой».")
        return run_projects(
            data_dir, scanner, notifier, record_run=args.desktop, health_notifier=health_notifier,
        )

    project = project_info(args.project, git_root=True)
    if args.command == "test-notification":
        from desktop import DesktopMonitor, project_label
        desktop = DesktopMonitor(data_dir)
        if not desktop.status()["active"]:
            raise ValueError("Enable the desktop monitor before testing notifications.")
        desktop.notify(f"Проверка доставки уведомлений для {project_label(project)}.", prepare=True)
        print("The test notification was submitted to the OS.")
        return 0
    project_dir = data_dir / "projects" / project["id"]
    config_path = project_dir / "project.json"
    config = read_project_file(config_path, project, "enabled", bool)
    report_path = project_dir / "report.json"
    report = read_project_file(report_path, project, "findings", list)
    enabled = config["enabled"] if config else False
    schedule = None
    heartbeat = project_dir / "heartbeat.json"
    if args.command == "watch":
        if not enabled:
            raise ValueError("Enable dependency checks first.")
        url = sys.stdin.readline(512).strip()
        heartbeat_token(url)
        with runner_lock(data_dir / "setup.lock") as acquired:
            if not acquired:
                raise ValueError("Another Make Safe installation is in progress.")
            for existing in (data_dir / "projects").glob("*/heartbeat.json"):
                saved = json.loads(existing.read_text(encoding="utf-8"))
                if existing != heartbeat and saved["url"] == url:
                    raise ValueError("Use a separate heartbeat per project.")
                if existing == heartbeat and saved["url"] != url:
                    raise ValueError("Disconnect the previous heartbeat first.")
            write_json(heartbeat, {"schema": PROJECT_SCHEMA, "project": project, "url": url})
    elif args.command == "unwatch":
        heartbeat.unlink(missing_ok=True)
    elif args.command == "enable":
        schedule = enable_desktop(data_dir, project, config_path)
        enabled = True
    elif args.command == "register" and not enabled:
        data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        project_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_json(config_path, {"schema": PROJECT_SCHEMA, "project": project, "enabled": True, "mode": "external"})
        enabled = True
    elif args.command == "pause" and enabled:
        write_json(config_path, {**config, "enabled": False})
        enabled = False
    info = {
        "project": project,
        "enabled": enabled,
        "report_path": str(report_path) if report else None,
        "last_scan": report["scanned_at"] if report else None,
    }
    if args.command == "status" and args.desktop:
        from desktop import DesktopMonitor
        desktop = DesktopMonitor(data_dir)
        schedule = desktop.status()
        info["health"] = project_health(data_dir, project, desktop, schedule)
    elif args.command in ("watch", "unwatch"):
        info["heartbeat_configured"] = heartbeat.is_file()
    if schedule is not None:
        info["schedule"] = schedule
        status_path = data_dir / "last-run.json"
        info["last_desktop_run"] = json.loads(status_path.read_text(encoding="utf-8")) if status_path.exists() else None
    print(json.dumps(info, ensure_ascii=True))
    return 0


def scan_command(argv):
    parser = argparse.ArgumentParser(description=__doc__, epilog="For scheduled projects, use projects --help.")
    parser.add_argument("--project", type=Path, default=Path.cwd(), help="Project directory to scan.")
    parser.add_argument("--report", type=Path, required=True, help="Path for the compact JSON report.")
    parser.add_argument("--state", type=Path, help="Optional fingerprint state for scheduled runs.")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--scanner", type=Path, help="Use an existing OSV-Scanner executable.")
    inputs.add_argument("--sarif", type=Path, help="Process a previously completed OSV-Scanner scan.")
    args = parser.parse_args(argv)

    outputs = [path.resolve() for path in (args.report, args.state) if path]
    if len(outputs) != len(set(outputs)) or (args.sarif and args.sarif.resolve() in outputs):
        parser.error("Use distinct paths for the scan input, report and state.")

    report = scan_project(
        project_info(args.project), args.report, args.state,
        scanner=args.scanner.resolve() if args.scanner else None, sarif=args.sarif,
    )
    findings = report["findings"]
    new_count = sum(finding["new"] for finding in findings)
    print(f"Scan completed. High or critical findings {len(findings)}, new {new_count}, unscored {report['unscored']}.")
    return 0


def main():
    argv = sys.argv[1:]
    try:
        if argv[:1] == ["projects"]:
            return project_command(argv[1:])
        return scan_command(argv)
    except SCAN_ERRORS as error:
        print(f"Dependency scan failed ({error}).", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

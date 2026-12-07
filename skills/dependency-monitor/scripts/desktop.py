"""Install the per-user schedule and submit local OS notifications."""

import base64
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
from tempfile import NamedTemporaryFile


NAME = "Make Safe Dependency Monitor"
HOUR = 10
MAC_NOTIFY = """
on run argv
    display notification (item 2 of argv) with title (item 1 of argv)
end run
"""


def desktop_supported():
    return sys.platform in ("darwin", "win32")


def atomic_write(path, content):
    if path.is_file() and path.read_bytes() == content:
        return
    with NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(content)
            output.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def execute(command, *, check=True, env=None):
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    result = subprocess.run(
        command, env=env, capture_output=True, encoding="utf-8", errors="replace",
        timeout=45, check=False, **options,
    )
    if check and result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ValueError(f"{Path(command[0]).name} exited with {result.returncode}. {detail}")
    return result


def project_label(project):
    root = Path(project["root"])
    name = f"{root.parent.name}/{root.name}" if root.parent.name else project["name"]
    return "".join(character for character in name if character.isprintable())[:120]


class DesktopMonitor:
    def __init__(self, data_dir, *, launch_agents=None):
        self.data_dir = data_dir.resolve()
        self.install_dir = self.data_dir / "desktop"
        self.runner = self.install_dir / "dependency-monitor.py"
        self.scanner = self.install_dir / ("osv-scanner.exe" if sys.platform == "win32" else "osv-scanner")
        key = hashlib.sha256(os.fsencode(os.path.normcase(str(self.data_dir)))).hexdigest()[:16]
        self.label = f"com.jeshio.make-safe.dependencies.{key}"
        self.task_name = f"{NAME} {key}"
        if sys.platform == "darwin":
            self.domain = f"gui/{os.getuid()}"
            self.service = f"{self.domain}/{self.label}"
            launch_agents = launch_agents or Path.home() / "Library" / "LaunchAgents"
            self.plist = launch_agents / f"{self.label}.plist"

    def runner_arguments(self):
        python = Path(sys.executable)
        if sys.platform == "win32" and python.with_name("pythonw.exe").is_file():
            python = python.with_name("pythonw.exe")
        return [
            str(python), "-B", str(self.runner), "projects", "--data-dir",
            str(self.data_dir), "run", "--desktop",
        ]

    def stage(self, source):
        self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.install_dir.mkdir(mode=0o700, exist_ok=True)
        atomic_write(self.install_dir / "desktop.py", Path(__file__).read_bytes())
        if sys.platform == "win32":
            helper = Path(__file__).with_name("windows-monitor.ps1")
            atomic_write(self.install_dir / helper.name, helper.read_bytes())
        atomic_write(self.runner, source.read_bytes())

    def status(self):
        if sys.platform == "darwin":
            return {
                "scheduler": "launchd", "id": self.label, "local_hour": HOUR,
                "active": self.plist.is_file() and self.mac_loaded() and not self.mac_disabled(),
            }
        if sys.platform == "win32":
            result = self.windows("status", installed=False)
            return {
                "scheduler": "Task Scheduler", "id": self.task_name, "local_hour": HOUR,
                "active": json.loads(result.stdout)["active"],
            }
        return {"scheduler": None, "active": False}

    def mac_loaded(self):
        return execute(["/bin/launchctl", "print", self.service], check=False).returncode == 0

    def mac_disabled(self):
        result = execute(["/bin/launchctl", "print-disabled", self.domain], check=False)
        return any(
            line.partition("=>")[0].strip().strip('"') == self.label
            and line.partition("=>")[2].strip().strip('",') in ("disabled", "true")
            for line in result.stdout.splitlines()
        )

    def mac_job(self):
        return plistlib.dumps({
            "Label": self.label,
            "ProgramArguments": self.runner_arguments(),
            "StartCalendarInterval": {"Hour": HOUR, "Minute": 0},
            "LimitLoadToSessionType": "Aqua",
            "ProcessType": "Background",
        })

    def ensure_mac(self):
        self.plist.parent.mkdir(parents=True, exist_ok=True)
        desired = self.mac_job()
        previous = self.plist.read_bytes() if self.plist.exists() else None
        was_loaded = self.mac_loaded()
        was_disabled = self.mac_disabled()
        if previous is not None:
            job = plistlib.loads(previous)
            argv = job.get("ProgramArguments", [])
            if job.get("Label") != self.label or str(self.runner) not in argv:
                raise ValueError(f"Existing LaunchAgent belongs to another job: {self.plist}")
            planned = plistlib.loads(desired)
            if argv[1:] == planned["ProgramArguments"][1:] and Path(argv[0]).is_file():
                planned["ProgramArguments"][0] = argv[0]
                desired = plistlib.dumps(planned)
            if previous == desired and was_loaded and not was_disabled:
                return
        elif was_loaded:
            raise ValueError(f"LaunchAgent identifier is already in use: {self.label}")

        stopped = False
        loaded = False
        try:
            if was_loaded:
                execute(["/bin/launchctl", "bootout", self.service])
                stopped = True
            atomic_write(self.plist, desired)
            if was_disabled:
                execute(["/bin/launchctl", "enable", self.service])
            execute(["/bin/launchctl", "bootstrap", self.domain, str(self.plist)])
            loaded = True
            if not self.mac_loaded() or self.mac_disabled():
                raise ValueError("Make Safe LaunchAgent is inactive after registration.")
        except (OSError, ValueError, subprocess.TimeoutExpired):
            if loaded:
                execute(["/bin/launchctl", "bootout", self.service], check=False)
            if previous is None:
                self.plist.unlink(missing_ok=True)
            elif stopped:
                atomic_write(self.plist, previous)
                execute(["/bin/launchctl", "bootstrap", self.domain, str(self.plist)], check=False)
            else:
                atomic_write(self.plist, previous)
            if was_disabled:
                execute(["/bin/launchctl", "disable", self.service], check=False)
            raise

    def windows(self, mode, *, installed=True, **params):
        source = self.install_dir / "windows-monitor.ps1" if installed else Path(__file__).with_name("windows-monitor.ps1")
        encoded = base64.b64encode(source.read_text(encoding="utf-8").encode("utf-16le")).decode("ascii")
        argv = self.runner_arguments()
        payload = {
            "mode": mode,
            "taskName": self.task_name,
            "appId": self.label,
            "execute": argv[0],
            "arguments": subprocess.list2cmdline(argv[1:]),
            "runner": str(self.runner),
            "hour": HOUR,
            **params,
        }
        system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        return execute(
            [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            env={**os.environ, "MAKE_SAFE_DESKTOP_REQUEST": json.dumps(payload, ensure_ascii=True)},
        )

    def install(self):
        if sys.platform == "darwin":
            self.ensure_mac()
        elif sys.platform == "win32":
            self.windows("schedule")
        else:
            raise ValueError("Desktop scheduling is available on macOS and Windows.")
        state = self.status()
        if not state["active"]:
            raise ValueError("The system scheduler did not activate the Make Safe task.")
        return state

    def notify(self, message, *, prepare=False):
        if sys.platform == "darwin":
            execute(["/usr/bin/osascript", "-e", MAC_NOTIFY, "--", "Make Safe", message])
        elif sys.platform == "win32":
            self.windows("notify", prepare=prepare, title="Make Safe", message=message)
        else:
            raise ValueError("Desktop notifications are available on macOS and Windows.")

    def notify_findings(self, event):
        project = project_label(event["project"])
        count = len(event["findings"])
        self.notify(
            f"{project}. Новых серьёзных уязвимостей: {count}. "
            "Откройте Make Safe → «Уязвимости в библиотеках»."
        )

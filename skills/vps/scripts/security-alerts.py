#!/usr/bin/env python3
"""One short local check per Linux host. The owner opts in through Make Safe."""

import argparse
import contextlib
from datetime import datetime, timezone
from email.message import EmailMessage
import fcntl
import hashlib
from http.client import HTTPSConnection, HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile
import time
from uuid import uuid4


ROOT = Path("/var/lib/make-safe-security")
UNITS = Path("/etc/systemd/system")
NAME = "make-safe-security"
SENDMAIL = Path("/usr/sbin/sendmail")
MAX_LOGINS = 1000
SSH_SOURCES = ("_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth")
FAILURE_THRESHOLD = 20
WINDOW = 300
MESSAGES = {
    "admin": "Появилась новая учётная запись с правами администратора.",
    "key": "Добавлен ключ для входа по SSH.",
    "firewall": "Проверка перестала видеть ранее действовавшую сетевую защиту.",
    "settings": "Изменились настройки входа по SSH или прав администратора.",
    "login": "На сервер вошли по SSH с нового для этой проверки адреса.",
    "port": "Программа начала принимать подключения на новом сетевом порту.",
    "failures": "За пять минут произошло не менее 20 неудачных попыток входа по SSH.",
    "gap": "Проверка охватила только часть записей о входах. Проверьте журнал сервера.",
    "unavailable": "Проверка безопасности не смогла прочитать данные сервера.",
    "test": "Это проверка доставки уведомлений о безопасности. Действия не требуются.",
}
SERVICE = """[Unit]
Description=Make Safe server security check
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B /var/lib/make-safe-security/monitor.py check
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
ProtectSystem=full
TimeoutStartSec=90
Nice=10
"""
TIMER = """[Unit]
Description=Check server security every five minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
AccuracySec=15s

[Install]
WantedBy=timers.target
"""


class MonitorError(Exception):
    """Only fixed messages may be shown in the journal or in chat."""


def command(*args, timeout=10):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=True)
    return result.stdout.decode("utf-8", errors="replace")


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def delivery_id(config):
    return digest(json.dumps(config, sort_keys=True))


def atomic_write(path, content):
    output = NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temp = Path(output.name)
    try:
        with output:
            output.write(content)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def save(state):
    atomic_write(ROOT / "state.json", json.dumps(state))


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def public_bindings(output):
    bindings = set()
    for line in output.splitlines():
        protocol, _, _, _, local, *_ = line.split()
        address, port = local.rsplit(":", 1)
        address = address.strip("[]").split("%", 1)[0]
        if address != "*":
            ip = ipaddress.ip_address(address)
            if ip.is_loopback or ip.is_link_local:
                continue
        bindings.add(f"{protocol}/{port}")
    return sorted(bindings)


def firewall():
    # Check the active manager first. A listener alone does not establish reachability.
    if shutil.which("ufw") and command("ufw", "status").startswith("Status: active"):
        return "ufw"
    if shutil.which("firewall-cmd") and unit_active("firewalld.service"):
        return "firewalld"
    if shutil.which("nft"):
        rules = json.loads(command("nft", "-j", "list", "chains"))["nftables"]
        if any(item.get("chain", {}).get("hook") == "input" for item in rules):
            return "nft-input"
    return None


def access_info(etc):
    admins, groups, keys = set(), set(), set()
    for entry in (etc / "group").read_text().splitlines():
        group, _, gid, members = entry.split(":")
        if group in ("sudo", "wheel"):
            groups.add(gid)
            admins.update(filter(None, members.split(",")))
    for entry in (etc / "passwd").read_text().splitlines():
        user, _, uid, gid, _, home, _ = entry.split(":")
        if uid == "0" or gid in groups:
            admins.add(user)
        if not home.startswith("/") or home in ("/", "/nonexistent"):
            continue
        directory = Path(home) / ".ssh"
        if directory.is_symlink() or directory.parent.is_symlink():
            continue
        path = directory / "authorized_keys"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        with os.fdopen(fd, encoding="utf-8", errors="replace") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1_048_576:
                raise MonitorError("Cannot safely check an authorized_keys file.")
            for line in stream:
                line = line.strip()
                if line and not line.startswith("#"):
                    keys.add(digest(user + "\0" + line))
    return sorted(map(digest, admins)), sorted(keys)


def snapshot(etc=Path("/etc")):
    admins, keys = access_info(etc)
    settings = hashlib.sha256()
    for pattern in ("ssh/sshd_config", "ssh/sshd_config.d/*.conf", "sudoers", "sudoers.d/*"):
        for path in sorted(etc.glob(pattern)):
            if path.is_file():
                settings.update(str(path).encode() + b"\0" + path.read_bytes())
    return {
        "admins": admins, "keys": keys, "settings": settings.hexdigest(),
        "ports": public_bindings(command("ss", "-H", "-lntu")), "firewall": firewall(),
    }


def differences(before, after):
    events = set()
    for key, event in (("admins", "admin"), ("keys", "key"), ("ports", "port")):
        if set(after[key]).difference(before[key]):
            events.add(event)
    if before["settings"] != after["settings"]:
        events.add("settings")
    if before["firewall"] and before["firewall"] != after["firewall"]:
        events.add("firewall")
    return events


def ssh_entries(start, end):
    output = command(
        "journalctl", "--quiet", "--no-pager", "--output=json", "--output-fields=MESSAGE",
        "--since", f"@{start}", "--until", f"@{end}", "-n", str(MAX_LOGINS + 1),
        *SSH_SOURCES,
    )
    return [json.loads(line) for line in output.splitlines() if line.strip()]


def login_events(state, entries, end):
    events = set()
    known = state["addresses"]
    failures = state["failures"]
    if len(entries) > MAX_LOGINS:
        events.add("gap")
    for entry in entries:
        timestamp = int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000
        if timestamp <= state["through"] or timestamp > end:
            continue
        message = entry.get("MESSAGE")
        if not isinstance(message, str):
            continue
        success = re.match(r"^Accepted \S+ for .+ from (\S+) port \d+", message)
        if success:
            try:
                fingerprint = digest(str(ipaddress.ip_address(success[1])))
            except ValueError:
                continue
            if fingerprint not in known:
                events.add("login")
            state["ssh_observed"] = True
            known[fingerprint] = timestamp
        if message.startswith("Failed ") and " from " in message:
            state["ssh_observed"] = True
            failures = [stamp for stamp in failures if stamp > timestamp - WINDOW]
            failures.append(timestamp)
            if len(failures) >= FAILURE_THRESHOLD:
                events.add("failures")
                failures = failures[-(FAILURE_THRESHOLD - 1):]
    state["failures"] = [stamp for stamp in failures if stamp > end - WINDOW]
    recent = sorted(known, key=known.get, reverse=True)[:256]
    state["addresses"] = {address: known[address] for address in recent if known[address] > end - 30 * 86400}
    state["through"] = end
    return events


def collect(state, now):
    current = snapshot()
    end = now - 2
    if not command("journalctl", "--no-pager", "-q", "-n", "1", "-o", "json", "--output-fields=_COMM").strip():
        raise MonitorError("The system journal is unavailable.")
    if "baseline" not in state:
        recent = command("journalctl", "--quiet", "--no-pager", "-n", "50", "-o", "json",
                         "--output-fields=MESSAGE", *SSH_SOURCES)
        state["ssh_observed"] = any(
            str(json.loads(line).get("MESSAGE", "")).startswith(("Accepted ", "Failed "))
            for line in recent.splitlines() if line.strip()
        )
        state.update(baseline=current, through=end, addresses={}, failures=[])
        return set()
    if end <= state["through"]:
        return set()
    entries = ssh_entries(state["through"], end)
    events = login_events(state, entries, end)
    events.update(differences(state["baseline"], current))
    state["baseline"] = current
    return events


def validate_config(config):
    if not isinstance(config, dict) or config.get("channel") not in ("sendmail", "rusender"):
        raise MonitorError("Choose an available mail channel.")
    if not re.fullmatch(r"[\w .-]{1,60}", config.get("label", "")):
        raise MonitorError("Use a short public server label.")
    for field in ("to", "from"):
        if not re.fullmatch(r"[a-zA-Z0-9._+%-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", config.get(field, "")):
            raise MonitorError("A single sender and owner email address are required.")
    if config["channel"] == "rusender" and not re.fullmatch(r"[!-~]{1,4096}", config.get("token", "")):
        raise MonitorError("The RuSender token is missing or invalid.")
    if config["channel"] == "sendmail" and not os.access(SENDMAIL, os.X_OK):
        raise MonitorError("No sendmail-compatible mailer is configured.")
    if "heartbeat" in config and not re.fullmatch(r"https://enterno\.io/api/heartbeat/[A-Za-z0-9_-]+", config["heartbeat"]):
        raise MonitorError("Invalid Enterno heartbeat URL.")


def heartbeat(url):
    connection = HTTPSConnection("enterno.io", timeout=10)
    try:
        connection.request("GET", url.removeprefix("https://enterno.io"))
        if not 200 <= connection.getresponse().status < 300:
            raise MonitorError("The security check heartbeat failed.")
    finally:
        connection.close()


def mail_content(config, alert):
    sent_at = datetime.fromtimestamp(alert["time"], timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
    title = "Проверьте безопасность сервера"
    if alert["events"] == ["test"]:
        title = "Проверка уведомлений " + alert["id"][:8]
    subject = f'Make Safe · {config["label"]} · {title}'
    lines = [config["label"], sent_at, ""]
    lines.extend(MESSAGES[event] for event in alert["events"])
    if "test" not in alert["events"]:
        lines.extend(["", "Если изменения вам незнакомы, откройте Make Safe и выберите «Разобраться со сбоем»."])
    return subject, "\n".join(lines)


def deliver(config, alert):
    subject, body = mail_content(config, alert)
    if config["channel"] == "sendmail":
        message = EmailMessage()
        message["From"] = config["from"]
        message["To"] = config["to"]
        message["Subject"] = subject
        message["Message-ID"] = f'<{alert["id"]}@make-safe.local>'
        message.set_content(body, cte="quoted-printable")
        subprocess.run([str(SENDMAIL), "-i", "-t"], input=message.as_bytes(), capture_output=True,
                       check=True, timeout=15)
        return
    data = {"from": {"email": config["from"]}, "to": {"email": config["to"]}, "subject": subject, "text": body}
    headers = {"Authorization": "Bearer " + config["token"], "Idempotency-Key": alert["id"],
               "Content-Type": "application/json"}
    connection = HTTPSConnection("api.rusender.ru", timeout=12)
    try:
        connection.request("POST", "/api/v1/public/emails", json.dumps({"data": data}).encode(), headers)
        response = connection.getresponse()
        if response.status != 202:
            raise MonitorError(f"RuSender rejected the message (HTTP {response.status}).")
        result = json.loads(response.read(65536))
        recipients = result["data"]["recipients"]
        if not result.get("ok") or len(recipients) != 1 or recipients[0]["status"] != "queued":
            raise MonitorError("RuSender did not accept the recipient.")
    finally:
        connection.close()


def new_alert(events, now):
    return {"id": uuid4().hex, "time": now, "events": sorted(events)}


def run_check(state, config, now):
    try:
        events = collect(state, now)
        state["last_success"] = now
        state["scan_error"] = False
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, MonitorError):
        if "baseline" not in state:
            raise
        events = {"unavailable"}
        state["scan_error"] = True

    # Keep one immutable delivery for retries and one bounded set of later events.
    waiting = set(state.get("waiting", []))
    for event in events:
        # A second key or a different login address is a new event, even within five minutes.
        if event not in ("failures", "gap", "unavailable"):
            waiting.add(event)
            continue
        last_sent = state.get("sent", {}).get(event)
        if last_sent is None or now - last_sent >= 3600:
            waiting.add(event)
    if "pending" not in state and waiting and state.get("receipt") == "confirmed":
        state["pending"] = new_alert(waiting, now)
        waiting.clear()
    pending = state.get("pending")
    if pending:
        waiting.difference_update(set(pending["events"]) & {"failures", "gap", "unavailable"})
    state["waiting"] = sorted(waiting)
    save(state)
    if not pending or now < state.get("retry_at", 0):
        return
    try:
        deliver(config, pending)
    except (OSError, ValueError, KeyError, TypeError, HTTPException, subprocess.SubprocessError, MonitorError):
        state["retry_delay"] = min(3600, state.get("retry_delay", 150) * 2)
        state["retry_at"] = now + state["retry_delay"]
        save(state)
        raise
    if pending["events"] == ["test"]:
        state["receipt"] = "awaiting_receipt"
        state["test_id"] = pending["id"][:8]
    else:
        state.setdefault("sent", {}).update(dict.fromkeys(pending["events"], now))
    for field in ("pending", "retry_at", "retry_delay"):
        state.pop(field, None)
    save(state)


def unit_active(unit):
    return subprocess.run(["systemctl", "is-active", "--quiet", unit],
                          capture_output=True, timeout=10).returncode == 0


def status(owner=None):
    if not (ROOT / "state.json").exists() or not (ROOT / "config.json").exists():
        return {"installed": False}
    state = read("state.json")
    config = read("config.json")
    same_delivery = state.get("delivery_id") == delivery_id(config)
    timer = NAME + ".timer"
    enabled = subprocess.run(["systemctl", "is-enabled", "--quiet", timer],
                             capture_output=True, timeout=10).returncode == 0
    return {
        "installed": True, "channel": config["channel"], "label": config["label"],
        "active": enabled and unit_active(timer),
        "last_success": state.get("last_success", 0),
        "recent_check": 0 <= time.time() - state.get("last_success", 0) < 2 * WINDOW + 60,
        "scan_error": state.get("scan_error", False),
        "ssh_observed": state.get("ssh_observed", False),
        "owner_matches": config["to"] == owner if owner is not None else None,
        "delivery_pending": "pending" in state or bool(state.get("waiting")),
        "receipt": state.get("receipt", "not_tested") if same_delivery else "not_tested",
        "test_id": state.get("test_id") if same_delivery else None,
        "firewall": state.get("baseline", {}).get("firewall"),
        "heartbeat_configured": "heartbeat" in config,
        "heartbeat_error": "heartbeat" in config and state.get("heartbeat_error", False),
    }


def enable(config, replace_delivery=False):
    validate_config(config)
    existing = status()
    previous = read("config.json") if (ROOT / "config.json").exists() else None
    if previous and config != previous:
        if previous["to"] != config["to"] or previous["label"] != config["label"]:
            raise MonitorError("This host already has a different owner or label.")
        if existing.get("active") or not replace_delivery:
            raise MonitorError("Pause the timer and explicitly select the new delivery channel.")
    units = {UNITS / (NAME + ".service"): SERVICE, UNITS / (NAME + ".timer"): TIMER}
    for path, content in units.items():
        if path.is_symlink() or (path.exists() and path.read_text() != content):
            raise MonitorError("An existing systemd unit conflicts with the requested setup.")
    program = ROOT / "monitor.py"
    source = Path(__file__).read_text()
    if program.exists() and program.read_text() != source:
        raise MonitorError("A different monitor version is installed. Check it before upgrading.")
    if existing.get("active"):
        return existing
    with locked("check.lock"):
        if not existing["installed"]:
            state = {"pending": new_alert(["test"], int(time.time()))}
            collect(state, int(time.time()))
        else:
            state = read("state.json")
            if previous != config or state.get("delivery_id") != delivery_id(config):
                # Preserve undelivered security events across an approved transport change.
                queued = set(state.get("waiting", []))
                queued.update(state.get("pending", {}).get("events", []))
                state["waiting"] = sorted(queued - {"test"})
                state["pending"] = new_alert(["test"], int(time.time()))
                state.pop("receipt", None)
                state.pop("test_id", None)
            state.pop("retry_at", None)
            state.pop("retry_delay", None)
        state["delivery_id"] = delivery_id(config)
        atomic_write(ROOT / "config.json", json.dumps(config))
        save(state)
    atomic_write(program, source)
    for path, content in units.items():
        atomic_write(path, content)
        path.chmod(0o644)
    command("systemctl", "daemon-reload")
    # Exercise the installed service, including its sandbox and real mail transport.
    command("systemctl", "start", NAME + ".service", timeout=100)
    if status()["receipt"] == "not_tested":
        raise MonitorError("Test delivery is pending. Check the mail channel before resuming.")
    try:
        command("systemctl", "enable", "--now", NAME + ".timer", timeout=30)
        result = status()
        if not result["active"]:
            raise MonitorError("The security timer did not start.")
    except (OSError, subprocess.SubprocessError, MonitorError):
        command("systemctl", "disable", "--now", NAME + ".timer")
        raise
    return result


@contextlib.contextmanager
def locked(name):
    with (ROOT / name).open("a") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MonitorError("A check is already in progress. Read status before retrying.") from None
        yield


def execute(args):
    if args.command == "status":
        return status(sys.stdin.readline().strip() if args.owner_stdin else None)
    if args.command == "probe":
        state = {}
        collect(state, int(time.time()))
        return {"sendmail": os.access(SENDMAIL, os.X_OK), "firewall": state["baseline"]["firewall"],
                "ssh_observed": state["ssh_observed"],
                "existing": status()}
    if args.command == "enable":
        config = json.load(sys.stdin)
        validate_config(config)
        ROOT.mkdir(mode=0o700, exist_ok=True)
        with locked("setup.lock"):
            return enable(config, args.replace_delivery)
    if args.command == "pause":
        with locked("setup.lock"):
            command("systemctl", "disable", "--now", NAME + ".timer")
            return status()
    with locked("check.lock"):
        state = read("state.json")
        config = read("config.json")
        if state.get("delivery_id") != delivery_id(config):
            raise MonitorError("The delivery settings changed. Pause and verify the channel again.")
        if args.command == "confirm":
            if state.get("receipt") != "awaiting_receipt" or args.test_id != state["test_id"]:
                raise MonitorError("No matching test email is awaiting confirmation.")
            state["receipt"] = "confirmed" if args.result == "received" else "unconfirmed"
            save(state)
            return status()
        validate_config(config)
        if args.command == "retest":
            if "pending" in state:
                raise MonitorError("A notification is already pending.")
            state["receipt"] = "not_tested"
            state["pending"] = new_alert(["test"], int(time.time()))
            save(state)
        run_check(state, config, int(time.time()))
        if args.command == "check":
            if ("heartbeat" in config and not state["scan_error"] and "pending" not in state
                    and not state.get("waiting") and state.get("receipt") == "confirmed"):
                try:
                    heartbeat(config["heartbeat"])
                except (OSError, HTTPException, MonitorError):
                    state["heartbeat_error"] = True
                    save(state)
                    raise
                if state.pop("heartbeat_error", False):
                    save(state)
            return None
        return status()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("probe", "check", "pause", "retest"):
        commands.add_parser(name)
    commands.add_parser("status").add_argument("--owner-stdin", action="store_true")
    install = commands.add_parser("enable")
    install.add_argument("--free-channel-verified", required=True, action="store_true")
    install.add_argument("--replace-delivery", action="store_true")
    confirm = commands.add_parser("confirm")
    confirm.add_argument("--test-id", required=True)
    confirm.add_argument("--result", required=True, choices=["received", "missing"])
    args = parser.parse_args()
    os.umask(0o077)
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    try:
        if sys.platform != "linux" or os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
            raise MonitorError("A Linux VPS with systemd and authorized administrator access is required.")
        if ROOT.is_symlink() or (ROOT.exists() and (ROOT.stat().st_uid != 0 or ROOT.stat().st_mode & 0o077)):
            raise MonitorError("The security monitor directory must be private and owned by root.")
        result = execute(args)
    except MonitorError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, HTTPException, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        print("Could not verify the local check, timer or mail channel. Check status before retrying.", file=sys.stderr)
        return 1
    if result is not None:
        print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

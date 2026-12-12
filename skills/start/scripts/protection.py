"""Reduce local review history and sanitized observations to a project overview."""

from datetime import datetime, timezone, timedelta
from pathlib import Path
from runpy import run_path
import json
import subprocess
import sys


from changes import compare


OBSERVATIONS = ("site", "alerts", "backups", "server")


def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse_date(value):
    date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not date.tzinfo or date > now() + timedelta(minutes=5):
        raise ValueError("Expected a past timestamp with a timezone.")
    return date.astimezone(timezone.utc)


def load(connection, project_id):
    if not connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='protection'").fetchone():
        return {}
    row = connection.execute("SELECT data FROM protection WHERE project=?", (project_id,)).fetchone()
    return json.loads(row[0]) if row else {}


def save(connection, project_id, data):
    connection.execute("CREATE TABLE IF NOT EXISTS protection (project TEXT PRIMARY KEY, data TEXT NOT NULL)")
    connection.execute("INSERT OR REPLACE INTO protection (project, data) VALUES (?, ?)",
                       (project_id, json.dumps(data)))


def record_review(root, data, snapshot):
    comparison, evidence = compare(root, data.get("review"))
    if not snapshot or comparison["snapshot"] != snapshot or evidence is None:
        raise ValueError("The reviewed files or baseline changed. Check changes again before recording.")
    data["review"] = {**evidence, "checked_at": now().isoformat()}
    return {"checked_at": data["review"]["checked_at"], "head": evidence["head"]}


def server_alerts(probe):
    if probe.get("installed") is False:
        return "stopped"
    if probe.get("owner_matches") is not True:
        return "unknown"
    if probe.get("active") is False:
        return "stopped"
    if any(probe.get(key) is True for key in ("scan_error", "delivery_pending", "heartbeat_error")):
        return "failed"
    if probe.get("recent_check") is False:
        return "overdue"
    if probe.get("receipt") != "confirmed":
        return "unconfirmed"
    if (all(probe.get(key) is True for key in ("installed", "active", "recent_check", "ssh_observed"))
            and all(probe.get(key) is False for key in ("scan_error", "delivery_pending"))):
        return "recent"
    return "unknown"


def site_alerts(probe):
    if probe.get("active") is False:
        return "stopped"
    if probe.get("status") == "down":
        return "down"
    if probe.get("email_enabled") is False:
        return "delivery_disabled"
    if probe.get("active") is not True or probe.get("status") != "up":
        return "unknown"
    if probe.get("email_enabled") is not True or probe.get("receipt") != "confirmed":
        return "unconfirmed"
    return "reported_up"


def observation(args):
    checked = now()
    result = {"checked_at": checked.isoformat()}
    if args.status_stdin and args.check in ("alerts", "site"):
        probe = json.loads(sys.stdin.read(65536))
        if not isinstance(probe, dict):
            raise ValueError("Expected monitor status.")
        result["state"] = server_alerts(probe) if args.check == "alerts" else site_alerts(probe)
        if args.check == "alerts" and probe.get("owner_matches") is True:
            result["heartbeat_configured"] = probe.get("heartbeat_configured") is True
        minutes = 11 if args.check == "alerts" else 15
        expires = checked + timedelta(minutes=minutes)
        if args.check == "alerts" and result["state"] == "recent" and "last_success" in probe:
            success = datetime.fromtimestamp(probe["last_success"], timezone.utc)
            if success > checked + timedelta(minutes=5):
                raise ValueError("Server clock mismatch.")
            expires = min(expires, success + timedelta(minutes=minutes))
            if expires <= checked:
                result["state"] = "overdue"
        result["refresh_after"] = expires.isoformat()
    elif args.state in ("failed", "paused", "unknown", "waiting"):
        result["state"] = args.state
    elif args.check == "server" and args.state == "reviewed":
        result["state"] = "reviewed"
    elif args.check == "backups" and args.last_success and args.max_age_minutes:
        if not 1 <= args.max_age_minutes <= 525600:
            raise ValueError("Expected the configured backup interval including grace, in minutes.")
        success = parse_date(args.last_success)
        expires = success + timedelta(minutes=args.max_age_minutes)
        result.update(state="recent" if checked < expires else "overdue",
                      last_success=success.isoformat(), refresh_after=expires.isoformat())
    else:
        raise ValueError("Provide a monitor status or the last completed backup and its maximum age.")
    return result


def library_status(helper, root, directory):
    try:
        project = helper["project_info"](root, git_root=True)
        desktop = run_path(str(Path(helper["__file__"]).with_name("desktop.py")))
        native = desktop["DesktopMonitor"](directory) if desktop["desktop_supported"]() else None
        return helper["project_health"](directory, project, native)
    except (OSError, ValueError, KeyError, AttributeError, TypeError, subprocess.SubprocessError):
        return {"state": "unknown"}


def dashboard(root, route, data, libraries):
    steps = route["steps"]
    sections = {}
    attention = []
    review = data.get("review")
    changes = compare(root, review)[0] if review else None
    if changes:
        changes.pop("snapshot")
    for name in ("application", "server", "libraries", "site", "alerts", "backups"):
        step = steps.get(name, {})
        item = {"state": "unknown" if step else "not_checked"}
        if step:
            item["step"] = step["status"]
            if "finished_at" in step:
                item["finished_at"] = step["finished_at"]
        if name == "application" and review:
            item.update(checked_at=review["checked_at"],
                        state={"none": "unchanged", "incremental": "changed", "full": "review_needed"}[changes["scope"]])
        elif name == "server" and name not in data and step.get("status") == "done":
            item["state"] = "reviewed"
        elif name == "libraries":
            item.update(libraries)
        elif name in data:
            item.update(data[name])
            if (item.get("refresh_after") and now() >= datetime.fromisoformat(item["refresh_after"])
                    and (name != "backups" or item["state"] == "recent")):
                item["last_state"] = item["state"]
                item["state"] = "needs_refresh"
        if (item["state"] in ("stopped", "failed", "overdue", "down", "delivery_disabled",
                             "unconfirmed", "needs_refresh") or item.get("findings") or item.get("runner_update")
                or (item["state"] == "unknown" and (name in data or name == "libraries"))
                or (item["state"] == "not_configured" and step.get("status") == "done")):
            attention.append(name)
        sections[name] = item
    return {"phase": route["phase"], "revision": route["revision"], "next": route["next"],
            "resumable": route["resumable"], "sections": sections, "changes": changes,
            "known": bool(steps or data or libraries["state"] != "not_configured"), "attention": attention}

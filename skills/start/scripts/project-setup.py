#!/usr/bin/env python3
"""Keep Make Safe's agreed project route and progress on this computer."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
from runpy import run_path
import sqlite3
import sys
from uuid import uuid4

import protection


DATABASE = Path.home() / ".make-safe" / "guide" / "routes.sqlite3"
PROJECT_HELPER = Path(__file__).resolve().parents[2] / "dependency-monitor/scripts/dependency-monitor.py"
CHECKS = ("incident", "application", "server", "alerts", "libraries")
ORDER = (*CHECKS, "release", "site")
PUBLICATION_STEPS = {"none": (), "planned": ("release", "site"), "live": ("site",)}
FINISHED = ("done", "skipped")
RESUMABLE = ("waiting", "later")


def load_route(connection, project_id):
    row = connection.execute("SELECT route FROM routes WHERE project = ?", (project_id,)).fetchone()
    return json.loads(row[0]) if row else None


def can_enter(name, steps):
    if name != "incident" and "incident" in steps and steps["incident"]["status"] not in FINISHED:
        return False
    if name == "release":
        return all(steps[previous]["status"] in FINISHED for previous in ("application", "server") if previous in steps)
    if name == "alerts" and "server" in steps:
        return steps["server"]["status"] == "done"
    if name == "site" and "release" in steps:
        return steps["release"]["status"] == "done"
    return True


def route_status(route):
    if route is None:
        return {"phase": "new", "revision": None, "next": None, "resumable": [], "steps": {}}

    steps = route["steps"]
    active = next((name for name, step in steps.items() if step["status"] == "active"), None)
    if active:
        return {**route, "phase": "active", "next": None, "resumable": [active]}

    available = [name for name in steps if can_enter(name, steps)]
    upcoming = next((name for name in available if steps[name]["status"] == "pending"), None)
    resumable = [name for name in available if steps[name]["status"] in RESUMABLE]
    phase = "ready" if upcoming else "paused"
    if all(step["status"] in FINISHED for step in steps.values()):
        phase = "completed"
    return {**route, "phase": phase, "next": upcoming, "resumable": resumable}


def begin_route(previous, args):
    old_revision = previous["revision"] if previous else None
    if old_revision != args.replace:
        raise ValueError("The project route already exists or changed. Read status before replacing it.")
    if len(args.steps) != len(set(args.steps)):
        raise ValueError("Each step can appear only once in a project route.")
    included = set(args.steps).union(PUBLICATION_STEPS[args.publication])
    if "server" in included:
        included.add("alerts")
    if not included:
        raise ValueError("The project route needs at least one step.")
    steps = {name: {"status": "pending"} for name in ORDER if name in included}
    if "release" in steps:
        steps["release"] = {"status": "waiting", "note": "Сайт ждёт первой публикации или разрешения на выпуск."}
    return {"steps": steps}


def change_step(route, args):
    if route is None or args.revision != route["revision"]:
        raise ValueError("The project route changed. Read status before continuing.")
    steps = route["steps"]
    step = steps.get(args.step)
    if step is None:
        raise ValueError("This step is outside the agreed project route.")

    if args.command == "enter":
        status = route_status(route)
        allowed = status["resumable"] if args.resume else [status["next"]]
        if args.step not in allowed:
            raise ValueError("This step is not available. Finish or resume the current step first.")
        step["status"] = "active"
    else:
        if step["status"] != "active":
            raise ValueError("Start the current step before recording a result.")
        note = " ".join(args.note.split())
        if not 1 <= len(note) <= 320:
            raise ValueError("Record one short outcome or reason, up to 320 characters.")
        step.update(status=args.result, note=note, finished_at=protection.now().isoformat())
        if args.step == "server" and args.result == "skipped" and "alerts" in steps:
            steps["alerts"] = {"status": "skipped", "note": "Пропущено вместе с проверкой сервера."}
        if args.step == "release" and args.result == "skipped" and "site" in steps:
            steps["site"] = {"status": "skipped", "note": "Публикация исключена из маршрута."}
    return route


def read_status(database, project_id):
    if not database.exists():
        return route_status(None)
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
        if connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'routes'").fetchone() is None:
            return route_status(None)
        return route_status(load_route(connection, project_id))


def read_protection(database, project_id):
    if not database.exists():
        return {}
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
        return protection.load(connection, project_id)


def write_status(database, project_id, args):
    if args.command == "observe":
        observation = protection.observation(args)
    database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.close(os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        pass
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("CREATE TABLE IF NOT EXISTS routes (project TEXT PRIMARY KEY, route TEXT NOT NULL)")
        connection.execute("BEGIN IMMEDIATE")
        route = load_route(connection, project_id)
        if args.command in ("record-audit", "observe") or getattr(args, "snapshot", None) is not None:
            data = protection.load(connection, project_id)
            if args.command == "observe":
                data[args.check] = observation
                protection.save(connection, project_id, data)
                return observation
            if args.command == "finish" and (args.step != "application" or args.result != "done"):
                raise ValueError("Only a completed application review can advance the baseline.")
            if args.command == "record-audit" and route and route_status(route)["phase"] == "active":
                raise ValueError("Finish the active project step before recording a separate audit.")
            result = protection.record_review(args.project, data, args.snapshot)
            protection.save(connection, project_id, data)
            if args.command == "record-audit":
                return result
        if args.command == "begin":
            route = begin_route(route, args)
        else:
            route = change_step(route, args)
            if args.command == "finish" and args.step == "server" and args.result == "done":
                data = protection.load(connection, project_id)
                data["server"] = {"state": "reviewed", "checked_at": route["steps"]["server"]["finished_at"]}
                protection.save(connection, project_id, data)
        route["revision"] = uuid4().hex
        connection.execute(
            "INSERT OR REPLACE INTO routes (project, route) VALUES (?, ?)",
            (project_id, json.dumps(route, ensure_ascii=False)),
        )
    return route_status(route)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path.cwd())
    parser.add_argument("--database", type=Path, default=DATABASE)
    parser.add_argument("--data-dir", type=Path, help="Override the dependency monitor data directory.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    commands.add_parser("dashboard")
    commands.add_parser("changes")
    commands.add_parser("record-audit").add_argument("--snapshot", required=True)
    observe = commands.add_parser("observe")
    observe.add_argument("--check", choices=protection.OBSERVATIONS, required=True)
    evidence = observe.add_mutually_exclusive_group(required=True)
    evidence.add_argument("--status-stdin", action="store_true")
    evidence.add_argument("--state", choices=("failed", "paused", "unknown", "waiting", "reviewed"))
    evidence.add_argument("--last-success")
    observe.add_argument("--max-age-minutes", type=int)
    begin = commands.add_parser("begin")
    begin.add_argument("--publication", choices=PUBLICATION_STEPS, required=True)
    begin.add_argument("--steps", choices=CHECKS, nargs="+", default=[])
    begin.add_argument("--replace")
    for command in ("enter", "finish"):
        step = commands.add_parser(command)
        step.add_argument("--step", choices=ORDER, required=True)
        step.add_argument("--revision", required=True)
        if command == "enter":
            step.add_argument("--resume", action="store_true")
        else:
            step.add_argument("--result", choices=(*FINISHED, *RESUMABLE), required=True)
            step.add_argument("--note", required=True)
            step.add_argument("--snapshot")

    args = parser.parse_args()
    try:
        helper = run_path(str(PROJECT_HELPER))
        project = helper["project_info"](args.project)
        args.project = Path(project["root"])
        database = args.database.resolve()
        if args.command == "status":
            state = read_status(database, project["id"])
        elif args.command in ("dashboard", "changes"):
            data = read_protection(database, project["id"])
            if args.command == "changes":
                state = protection.compare(args.project, data.get("review"), details=True)[0]
            else:
                libraries = protection.library_status(helper, args.project, args.data_dir or helper["DEFAULT_DATA_DIR"])
                state = protection.dashboard(args.project, read_status(database, project["id"]), data, libraries)
        else:
            state = write_status(database, project["id"], args)
    except (OSError, ValueError, TypeError, OverflowError, sqlite3.Error) as error:
        print(f"Could not access the Make Safe project route. {error}", file=sys.stderr)
        return 1
    print(json.dumps(state))
    return 0


if __name__ == "__main__":
    sys.exit(main())

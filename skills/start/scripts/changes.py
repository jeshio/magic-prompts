"""Compare a selected app with its last verified Git tree, including local edits."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess


RISK = re.compile(
    r"auth|permissions?|access[-_]?control|middleware|polic(?:y|ies)|migrations?|payments?|"
    r"billing|webhooks?|sessions?|oauth|security|password|roles?|rbac|tenant|secrets?|"
    r"dockerfile|compose\.ya?ml|\.github/workflows/|terraform|infrastructure|\.gitmodules",
    re.I,
)
SENSITIVE = re.compile(
    r"(^|/)(\.env($|\.)|\.ssh/|\.aws/|\.npmrc$|\.netrc$|id_(rsa|ed25519)|credentials\b|secrets?\.)"
    r"|\.(pem|key|p12|pfx|sqlite3?|db|dump)$", re.I,
)
MAX_DIRTY = 400
MAX_BYTES = 16 * 1024 * 1024


def git(root, *args):
    return subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(root), *args],
        capture_output=True, check=True, timeout=10,
    ).stdout


def paths(root, *args):
    return {os.fsdecode(name) for name in git(root, *args).split(b"\0") if name}


def diff(root, commit):
    return paths(root, "diff", "--relative", "--no-renames", "--no-ext-diff", "--no-textconv",
                 "--ignore-submodules=none", "--name-only", "-z", commit, "--", ".")


def partial_staging(root):
    # A staged change can even be undone in the working tree while remaining in the index.
    raw = git(root, "diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "--no-ext-diff",
              "--no-textconv", "-z", "HEAD", "--", ".").split(b"\0")
    if not raw[0]:
        return {}
    unstaged = paths(root, "diff", "--no-renames", "--no-ext-diff", "--no-textconv", "--name-only", "-z", "--", ".")
    return {os.fsdecode(name): entry.decode("ascii") for entry, name in zip(raw[::2], raw[1::2])
            if os.fsdecode(name) in unstaged}


def fingerprints(root, names):
    # Only the dirty subset requires local content hashes. Never follow a symlink.
    if len(names) > MAX_DIRTY:
        raise ValueError("too_many_local_files")
    result = {}
    remaining = MAX_BYTES
    for name in names:
        relative = Path(name)
        if relative.anchor or ".." in relative.parts or SENSITIVE.search(name):
            raise ValueError("sensitive_or_unsafe_path")
        path = root / relative
        if path.parent.resolve() != path.parent:
            raise ValueError("linked_directory")
        try:
            info = path.lstat()
        except (FileNotFoundError, NotADirectoryError):
            result[name] = "deleted"
            continue
        if stat.S_ISLNK(info.st_mode):
            data = os.fsencode(os.readlink(path))
        elif stat.S_ISREG(info.st_mode) and info.st_size <= remaining:
            with path.open("rb") as stream:
                data = stream.read(remaining + 1)
        else:
            raise ValueError("large_or_special_file")
        remaining -= len(data)
        if remaining < 0:
            raise ValueError("large_or_special_file")
        result[name] = f"{info.st_mode}:{hashlib.sha256(data).hexdigest()}"
    return result


def compare(root, previous, *, details=False):
    result = {"scope": "full", "reason": "no_baseline", "count": None, "snapshot": None}
    try:
        # Keep separate baselines per app, but include shared files from the repository.
        app = root
        root = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").rstrip(b"\r\n"))).resolve()
        prefix = app.relative_to(root).as_posix()
        if prefix != ".":
            result["app_prefix"] = prefix
        head = git(root, "rev-parse", "--verify", "HEAD").decode("ascii").strip()
        untracked = paths(root, "ls-files", "--others", "--exclude-standard", "-z", "--", ".")
        dirty = diff(root, head) | untracked
        staged = partial_staging(root)
        current = {"head": head, "local": fingerprints(root, dirty), "staged": staged}
        if staged:
            result["partial_staging"] = sorted(staged) if details else len(staged)
        encoded = json.dumps([str(app), previous, current], sort_keys=True).encode()
        result["snapshot"] = hashlib.sha256(encoded).hexdigest()
        result["head"] = head
        if not previous:
            return result, current
        base = previous["head"]
        if not re.fullmatch(r"[a-f0-9]{40,64}", base):
            raise ValueError("invalid_baseline")
        try:
            git(root, "merge-base", "--is-ancestor", base, head)
        except subprocess.CalledProcessError:
            result["reason"] = "history_changed"
            return result, current
        old = previous["local"]
        names = (diff(root, base) | untracked) if base != head else dirty
        # A local edit may have been committed, discarded or deleted since review.
        for name, value in fingerprints(root, old).items():
            if old[name] == value:
                names.discard(name)
            else:
                names.add(name)
        prior_index = previous.get("staged", {})
        names.update(name for name in set(staged) | set(prior_index) if staged.get(name) != prior_index.get(name))
        if prefix != ".":
            result["outside_app"] = sum(not name.startswith(prefix + "/") for name in names)
        result.update(base=base, count=len(names))
        if not names:
            result.update(scope="none", reason="unchanged")
        elif len(names) > 50:
            result["reason"] = "large_change"
        elif any(RISK.search(name) and (prefix == "." or name.startswith(prefix + "/")) for name in names):
            result["reason"] = "sensitive_area"
        else:
            result.update(scope="incremental", reason="changed")
        if details and len(names) <= 50:
            result["files"] = sorted(names)
        return result, current
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        reason = str(error) if type(error) is ValueError else "git_unavailable"
        return {"scope": "full", "reason": reason, "count": None, "snapshot": None}, None

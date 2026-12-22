"""Finds the playbooks in the repository. Imported only by the worker."""

import hashlib
import re
import shutil
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import Playbook

FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml")
SKIP = shutil.ignore_patterns("__pycache__", "*.pyc", ".git")


class Loader(yaml.SafeLoader):
    """Reads YAML and ignores Ansible's own tags, such as !vault."""


Loader.add_multi_constructor("!", lambda loader, suffix, node: f"<{suffix}>")


@dataclass
class Entry:
    name: str
    title: str
    description: str = ""
    hosts: str = ""
    warnings: list[str] = field(default_factory=list)
    problem: str | None = None


def snapshot(ansible_dir: Path, target: Path) -> str:
    """Copy the Ansible folder and return the copy's digest.

    Runs use the copy, so a "git pull" during a run can't change it halfway.
    """
    shutil.copytree(ansible_dir, target, symlinks=True, ignore=SKIP)
    return folder_digest(target)


def folder_digest(folder: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            content = b"link " + str(path.readlink()).encode()
        elif path.is_file():
            content = b"file " + hashlib.sha256(path.read_bytes()).digest()
        else:
            continue
        name = str(path.relative_to(folder)).encode()
        digest.update(b"%d:%s%d:%s" % (len(name), name, len(content), content))
    return digest.hexdigest()


def read_catalog(ansible_dir: Path) -> list[Entry]:
    entries = []
    for path in sorted((ansible_dir / "playbooks").glob("*.y*ml")):
        if FILE_NAME.fullmatch(path.name) and path.is_file():
            entry = read_playbook(path)
            if entry:
                entries.append(entry)
    return entries


def find_playbook(ansible_dir: Path, name: str) -> Entry | None:
    return next((entry for entry in read_catalog(ansible_dir) if entry.name == name), None)


def sync_catalog(session: Session, entries: list[Entry]) -> None:
    known = {playbook.name: playbook for playbook in session.scalars(select(Playbook))}
    for entry in entries:
        playbook = known.get(entry.name) or Playbook(name=entry.name)
        for key in ("title", "description", "hosts", "warnings", "problem"):
            setattr(playbook, key, getattr(entry, key))
        session.add(playbook)
    session.execute(delete(Playbook).where(Playbook.name.not_in([e.name for e in entries])))


def read_playbook(path: Path) -> Entry | None:
    """Describe one playbook, or return None when it is marked as hidden."""
    try:
        source = path.read_text()
        comment = _leading_comment(source)
        if "webgui: hidden" in comment:
            return None
        plays = yaml.load(source, Loader)  # noqa: S506 - a subclass of SafeLoader
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return Entry(path.name, path.name, problem="This file could not be read as YAML.")
    if not isinstance(plays, list) or not all(isinstance(play, dict) for play in plays):
        return Entry(path.name, path.name, problem="This file is not a playbook.")

    titles = [str(play["name"]) for play in plays if play.get("name")]
    entry = Entry(
        path.name,
        titles[0] if titles else path.name,
        description=" ".join(comment),
        hosts=", ".join(dict.fromkeys(_text(play["hosts"]) for play in plays if "hosts" in play)),
    )
    if any(play.get("vars_prompt") for play in plays):
        entry.problem = "It asks questions while it runs (vars_prompt)."
    ignores_check, unreadable = _examine(path)
    if ignores_check:
        entry.warnings.append(
            "Some tasks set check_mode: false, so they make real changes even in check mode."
        )
    if unreadable:
        entry.warnings.append(
            "Some included files could not be examined, so check mode may still make changes."
        )
    return entry


def _leading_comment(source: str) -> list[str]:
    lines = []
    for line in source.splitlines():
        if line.startswith("#"):
            lines.append(line.lstrip("# ").rstrip())
        elif line.strip() not in ("", "---"):
            break
    return [line for line in lines if line]


def _text(value: Any) -> str:
    return ", ".join(map(str, value)) if isinstance(value, list) else str(value)


# --- Looking for tasks that ignore check mode ---------------------------------

FILE_KEYS = {"import_playbook", "import_tasks", "include_tasks", "include", "tasks_from"}


def _examine(playbook: Path) -> tuple[bool, bool]:
    """Return (a task ignores check mode, some file could not be read)."""
    ansible_dir = playbook.parent.parent
    ignores_check = unreadable = False
    todo, done = [playbook], set()
    while todo:
        path = todo.pop()
        if path in done:
            continue
        done.add(path)
        try:
            content = yaml.load(path.read_text(), Loader)  # noqa: S506
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            unreadable = True
            continue
        for key, value in _walk(content):
            short = key.rsplit(".", 1)[-1]
            if short == "check_mode" and str(value).lower() not in ("true", "yes"):
                ignores_check = True
            elif short in FILE_KEYS - {"tasks_from"}:
                name = value.get("file") if isinstance(value, dict) else value
                found = _find([path.parent, playbook.parent], name)
                todo += found
                unreadable |= not found
            elif short in ("import_role", "include_role", "roles"):
                for role in value if isinstance(value, list) else [value]:
                    name = role.get("role", role.get("name")) if isinstance(role, dict) else role
                    folder = _find([ansible_dir / "roles", playbook.parent / "roles"], name)
                    unreadable |= not folder
                    for part in ("tasks", "handlers", "meta"):
                        todo += [f for d in folder for f in (d / part).rglob("*.y*ml")]
    return ignores_check, unreadable


def _find(folders: list[Path], name: Any) -> list[Path]:
    if not isinstance(name, str) or "{{" in name:
        return []
    return [folder / name for folder in folders if (folder / name).exists()][:1]


def _walk(content: Any) -> Iterator[tuple[str, Any]]:
    if isinstance(content, dict):
        for key, value in content.items():
            yield str(key), value
            yield from _walk(value)
    elif isinstance(content, list):
        for item in content:
            yield from _walk(item)

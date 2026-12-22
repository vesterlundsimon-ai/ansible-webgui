"""Stores what a check found. Used for real servers and for mock data."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import SEVERITY_RANK, HostStatus, JobHost, JobKind, Node, now


@dataclass
class HostResult:
    host: str
    # "ok", "unreachable" or "failed"
    outcome: str
    message: str = ""
    status: dict[str, Any] | None = None


def sync_inventory(session: Session, hosts: dict[str, list[str]]) -> None:
    """Make the node list match the inventory. Removed servers are hidden, not deleted."""
    nodes = {node.name: node for node in session.scalars(select(Node))}
    for name, groups in hosts.items():
        node = nodes.get(name)
        if node is None:
            session.add(Node(name=name, groups=groups))
        else:
            node.groups, node.active = groups, True
    session.execute(update(Node).where(Node.name.not_in(hosts)).values(active=False))
    session.flush()


def store_results(session: Session, job_id: int, kind: JobKind, results: list[HostResult]) -> None:
    nodes = {node.name: node for node in session.scalars(select(Node).where(Node.active))}
    for result in results:
        node = nodes.get(result.host)
        if node is None:
            continue
        _store_online(node, result)
        if kind == JobKind.COLLECT:
            _store_status(node, result)
            session.add(
                JobHost(
                    job_id=job_id, node_id=node.id, status=result.outcome, message=result.message
                )
            )


def _store_online(node: Node, result: HostResult) -> None:
    current = now()
    # A failed task still proves that the server answered.
    node.online = result.outcome != "unreachable"
    node.online_checked_at = current
    if node.online:
        node.last_seen_at = current


def _store_status(node: Node, result: HostResult) -> None:
    if result.outcome != "ok" or result.status is None:
        # Keep the old values. The GUI shows how old they are.
        node.check_error = result.message or "The check returned no data."
        return

    status = result.status
    updates, advisories = status["updates"], status["advisories"]
    node.last_check_at, node.check_error = now(), None
    node.os_name = status["os"]["name"]
    node.os_version = status["os"]["version"]
    node.kernel = status["kernel"]
    node.pending_updates = None if updates is None else len(updates)
    node.security_advisories = None if advisories is None else len(advisories)
    node.worst_severity = worst_severity(advisories or [])
    node.updates = updates or []
    node.advisories = sort_advisories(advisories or [])
    node.updates_error = status["updates_error"]
    node.repo_warnings = status["repo_warnings"]
    node.newest_advisory_at = _parse_time(status["newest_advisory"])
    reasons = status["reboot_reasons"]
    node.reboot_required = None if reasons is None else bool(reasons)
    node.reboot_reasons = reasons or []


def sort_advisories(advisories: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Worst first, with every severity together."""
    return sorted(
        advisories,
        key=lambda a: (-SEVERITY_RANK.get(a["severity"], 0), a["severity"], a["id"]),
    )


def worst_severity(advisories: list[dict[str, Any]]) -> str | None:
    if not advisories:
        return None
    return max((a["severity"] for a in advisories), key=lambda s: SEVERITY_RANK.get(s, 0))


def _parse_time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def store_run(
    session: Session,
    job_id: int,
    stats: dict[str, dict[str, int]],
    messages: dict[str, str] | None = None,
) -> None:
    """Save Ansible's recap for the servers that it has just worked on."""
    for item in session.scalars(
        select(JobHost).where(JobHost.job_id == job_id, JobHost.status == HostStatus.RUNNING)
    ):
        counts = stats.get(item.node.name)
        if not counts:
            continue  # finish() or interrupt() decides what this means.
        item.at, item.stats = now(), counts
        item.message = (messages or {}).get(item.node.name, "")
        if counts.get("dark"):
            item.status = HostStatus.UNREACHABLE
        elif counts.get("failures"):
            item.status = HostStatus.FAILED
        else:
            item.status = HostStatus.CHANGED if counts.get("changed") else HostStatus.OK

"""Decides which servers need attention, and filters and sorts the list."""

from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta

from app.config import get_settings
from app.models import SEVERITY_RANK, Node, now

# Higher sorts first. A server we know too little about ranks above moderate
# findings, because it could be missing anything.
LEVELS = {"critical": 6, "important": 5, "unknown": 4, "moderate": 3, "low": 2, "reboot": 1}
SORTS = {
    "severity": "Severity",
    "name": "Name",
    "updates": "Pending updates",
    "checked": "Oldest check",
}


@dataclass
class NodeView:
    node: Node
    level: int
    stale: bool
    notes: list[str] = field(default_factory=list)

    @property
    def needs_attention(self) -> bool:
        return self.level > 0


def view(node: Node) -> NodeView:
    limit = timedelta(seconds=2 * get_settings().collect_interval)
    stale = node.last_check_at is not None and now() - node.last_check_at > limit
    notes = []
    if node.online is False:
        notes.append("Offline")
    if node.check_error and node.online is not False:
        notes.append("Last check failed")
    if node.last_check_at is None:
        notes.append("Never checked")
    elif node.pending_updates is None:
        notes.append("Updates unknown")
    if stale:
        notes.append("Old data")
    if node.repo_warnings:
        notes.append("Repository unavailable")

    level = LEVELS["unknown"] if notes else 0
    if node.security_advisories:
        severity = node.worst_severity if node.worst_severity in SEVERITY_RANK else "low"
        level = max(level, LEVELS[severity])
    if node.reboot_required:
        level = max(level, LEVELS["reboot"])
    return NodeView(node, level, stale, notes)


def select_views(
    views: list[NodeView], group: str, search: str, attention_only: bool, sort: str
) -> list[NodeView]:
    search = search.strip().lower()
    chosen = [
        v
        for v in views
        if (not group or group in v.node.groups)
        and (not search or search in v.node.name.lower())
        and (not attention_only or v.needs_attention)
    ]
    match sort:
        case "name":
            return sorted(chosen, key=lambda v: v.node.name)
        case "updates":
            # Unknown first, because it isn't the same as zero.
            return sorted(
                chosen,
                key=lambda v: (
                    v.node.pending_updates is not None,
                    -(v.node.pending_updates or 0),
                    v.node.name,
                ),
            )
        case "checked":
            return sorted(
                chosen,
                key=lambda v: (
                    v.node.last_check_at.timestamp() if v.node.last_check_at else 0,
                    v.node.name,
                ),
            )
    return sorted(chosen, key=lambda v: (-v.level, -(v.node.security_advisories or 0), v.node.name))


def summary(views: list[NodeView]) -> dict[str, int]:
    counts = Counter()
    for v in views:
        counts["total"] += 1
        counts["attention"] += v.needs_attention
        counts["offline"] += v.node.online is False
        counts["critical"] += v.node.worst_severity == "critical"
        counts["reboot"] += bool(v.node.reboot_required)
        counts["unknown"] += bool(v.notes) and v.node.online is not False
    return {
        key: counts[key]
        for key in ("total", "attention", "critical", "offline", "unknown", "reboot")
    }

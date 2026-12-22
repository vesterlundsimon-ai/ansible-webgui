"""Invented results for the mock inventory. Nothing here connects to a server.

Advisory and CVE numbers use the year 2099, so they can't be mistaken for real ones.
"""

import random
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from app import patching
from app.config import Settings
from app.models import JobKind
from app.results import HostResult
from app.runner import RunResult

MOCK_DELAY = 0.15
OFFLINE = {"mock-app05"}
FAILED = {"mock-db03": "Missing sudo password"}
# Patching stops here, to show what that looks like.
PATCH_FAILS = {"mock-app04": "Not running after patching: httpd.service"}
UNKNOWN_UPDATES = {
    "mock-file02": "No dnf repositories are enabled. On RHEL, check that the server is registered."
}
FULLY_PATCHED = {"mock-mon01", "mock-web02", "mock-web05", "mock-app03"}
RHEL_VERSIONS = {
    "mock-erp01": "8.10", "mock-erp02": "8.10", "mock-erpdb01": "8.9",
    "mock-erpdb02": "8.9", "mock-file01": "8.8", "mock-file02": "8.8",
}  # fmt: skip
KERNELS = {
    "8.10": "4.18.0-553.el8_10.x86_64", "8.9": "4.18.0-513.el8_9.x86_64",
    "8.8": "4.18.0-477.el8_8.x86_64", "9.5": "5.14.0-503.el9_5.x86_64",
}  # fmt: skip

# package, severity
SECURITY = [
    ("openssh", "critical"), ("kernel", "important"), ("sudo", "important"),
    ("openssl", "important"), ("glibc", "important"), ("libxml2", "moderate"),
    ("curl", "moderate"), ("python3", "moderate"), ("vim", "low"), ("less", "low"),
]  # fmt: skip
OTHER = ["bash", "chrony", "dnf", "rsyslog", "selinux-policy", "tzdata", "NetworkManager", "lvm2"]


def mock_results(kind: JobKind, hosts: list[str]) -> list[HostResult]:
    return [_result(kind, host) for host in hosts]


def _result(kind: JobKind, host: str) -> HostResult:
    if host in OFFLINE:
        return HostResult(
            host, "unreachable", "Failed to connect to the host via ssh: Connection timed out"
        )
    if kind == JobKind.PING:
        return HostResult(host, "ok")
    if host in FAILED:
        return HostResult(host, "failed", FAILED[host])
    return HostResult(host, "ok", status=_status(host))


def _status(host: str) -> dict[str, Any]:
    rng = random.Random(host)  # noqa: S311 - the same host always gets the same data
    rhel = host in RHEL_VERSIONS
    version = RHEL_VERSIONS.get(host, "9.5")
    status: dict[str, Any] = {
        "os": {"name": "Red Hat Enterprise Linux" if rhel else "Rocky Linux", "version": version},
        "kernel": KERNELS[version],
        "updates": [],
        "advisories": [],
        "updates_error": None,
        "repo_warnings": ["epel"] if host == "mock-backup01" else [],
        "newest_advisory": datetime(2026, 12, 15, tzinfo=UTC).isoformat(),
        "reboot_reasons": [],
    }
    if host in UNKNOWN_UPDATES:
        status.update(
            updates=None,
            advisories=None,
            newest_advisory=None,
            updates_error=UNKNOWN_UPDATES[host],
        )
        return status
    if host in FULLY_PATCHED:
        return status

    # Only some servers miss the critical update, so that sorting shows a difference.
    first = rng.choices([0, 1, 5], weights=[3, 4, 3])[0]
    choices = SECURITY[first:]
    missing = rng.sample(choices, k=rng.randint(1, min(6, len(choices))))
    if first == 0 and SECURITY[0] not in missing:
        missing.append(SECURITY[0])
    prefix = "RHSA" if rhel else "RLSA"
    for package, severity in missing:
        number = 1000 + [name for name, _ in SECURITY].index(package)
        status["advisories"].append(
            {
                "id": f"{prefix}-2099:{number}",
                "severity": severity,
                "title": f"{severity.capitalize()}: {package} security update",
                "issued": datetime(2026, 11, number - 999, tzinfo=UTC).isoformat(),
                "cves": [f"CVE-2099-{number}{n}" for n in range(rng.randint(1, 3))],
                "packages": [f"{package}-2.0-1.x86_64"],
            }
        )
    names = sorted([p for p, _ in missing] + rng.sample(OTHER, k=rng.randint(0, len(OTHER))))
    status["updates"] = [
        {"name": n, "arch": "x86_64", "installed": "1.0-1", "version": "2.0-1", "repo": "baseos"}
        for n in names
    ]
    if rng.random() < 0.35:
        status["reboot_reasons"] = rng.sample(["kernel", "glibc", "openssl-libs"], k=1)
    return status


def mock_run(
    settings: Settings,
    playbook: str,
    hosts: list[str],
    check_mode: bool,
    on_output: Callable[[str], None],
    cancelled: Callable[[], bool],
    variables: dict[str, Any] | None = None,
) -> RunResult:
    """Pretend to run a playbook, with output that looks like Ansible's."""
    if check_mode and playbook == patching.PLAYBOOK:
        return _mock_preview(hosts, variables)
    broken = PATCH_FAILS if playbook == patching.PLAYBOOK else {}
    messages = {}
    stats: dict[str, dict[str, int]] = {host: {} for host in hosts}
    on_output(f"MOCK DATA: {playbook} is not really running.\n\nPLAY [Mock play] " + "*" * 40)
    for number in range(1, 4):
        on_output(f"\nTASK [Mock task {number}] " + "*" * 40)
        for host in hosts:
            if cancelled():
                return RunResult("canceled")
            time.sleep(MOCK_DELAY)
            if stats[host].get("dark"):
                continue
            if host in OFFLINE:
                on_output(f"fatal: [{host}]: UNREACHABLE! => Connection timed out")
                stats[host] = {"dark": 1}
                messages[host] = "Failed to connect to the host via ssh: Connection timed out"
                continue
            if number == 3 and host in broken:
                on_output(f"fatal: [{host}]: FAILED! => {broken[host]}")
                stats[host]["failures"] = 1
                messages[host] = broken[host]
                continue
            changed = number == 2
            on_output(f"{'changed' if changed else 'ok'}: [{host}]")
            stats[host]["ok"] = number
            stats[host]["changed"] = stats[host].get("changed", 0) + changed
    on_output("\nPLAY RECAP " + "*" * 40)
    for host, counts in stats.items():
        on_output(f"{host:20} : " + " ".join(f"{k}={v}" for k, v in counts.items()))
    return RunResult("failed" if messages else "successful", stats, messages)


def _mock_preview(hosts: list[str], variables: dict[str, Any]) -> RunResult:
    result = RunResult("successful")
    for host in hosts:
        found = _result(JobKind.COLLECT, host)
        if found.outcome != "ok":
            result.messages[host] = found.message
            continue
        status = found.status
        if status["updates"] is None:
            result.messages[host] = status["updates_error"]
            continue
        security = {p for a in status["advisories"] for p in a["packages"]}
        packages = [f"{u['name']}-{u['version']}.{u['arch']}" for u in status["updates"]]
        if variables["patch_security_only"]:
            packages = [p for p in packages if p in security]
        elif host in RHEL_VERSIONS and packages:
            packages.append("redhat-release-8.10-0.3.el8.x86_64")
        result.plans[host] = {
            "results": [f"Installed: {p}" for p in packages],
            "reboot_reasons": status["reboot_reasons"],
            "reboot_packages": ["kernel", "glibc", "openssl-libs"],
            "os_version": status["os"]["version"],
            "repo_warnings": status["repo_warnings"],
            "not_enabled": ["mock-app.service"] if host == "mock-app06" else [],
            "boot_id": "mock",
        }
    return result

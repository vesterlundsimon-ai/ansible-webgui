"""Turns the dry run of playbooks/patch.yml into the preview that people confirm."""

from typing import Any

PLAYBOOK = "patch.yml"
UPDATES = {"all": "All updates", "security": "Security updates only"}
REBOOT = {"needed": "Reboot servers that need it", "never": "Don't reboot"}
BATCH_SIZES = (1, 2, 3, 5, 10)
RELEASE_PACKAGES = ("rocky-release", "redhat-release")


def variables(options: dict[str, Any], batch: int) -> dict[str, Any]:
    """The only values that the GUI passes to Ansible. None of them is free text."""
    return {
        "patch_security_only": options["updates"] == "security",
        "patch_reboot": options["reboot"] == "needed",
        "patch_batch": batch,
    }


def _split(package: str) -> tuple[str, str]:
    """openssl-libs-1:3.2.2-6.el9.x86_64 -> openssl-libs, 1:3.2.2"""
    name, version, _ = package.rsplit("-", 2)
    return name, version


def make_plan(report: dict[str, Any], options: dict[str, Any], os_version: str) -> dict[str, Any]:
    """Describe what will happen on one server."""
    installs, removes = [], []
    for line in report["results"]:
        action, _, package = line.partition(": ")
        if action == "Installed":
            installs.append(package)
        elif action == "Removed":
            removes.append(package)
    names = {_split(package)[0] for package in installs}

    reasons = set(report["reboot_reasons"] or []) | names.intersection(report["reboot_packages"])
    warnings, release = [], None
    for package in installs:
        name, version = _split(package)
        if name in RELEASE_PACKAGES and version != os_version:
            release = version
            warnings.append(f"Moves the server from version {os_version} to {version}.")
    if report["repo_warnings"]:
        repos = ", ".join(report["repo_warnings"])
        warnings.append(f"Unreachable repositories, so updates may be missing: {repos}.")
    reboot = bool(reasons) and options["reboot"] == "needed"
    if reboot and report["not_enabled"]:
        services = ", ".join(report["not_enabled"])
        warnings.append(f"Running now, but not set to start after a reboot: {services}.")
    return {
        "installs": sorted(installs),
        # An update removes the old version too. Only list what really disappears.
        "removes": sorted(p for p in removes if _split(p)[0] not in names),
        "reboot": reboot,
        "reboot_reasons": sorted(reasons),
        "release": release,
        "warnings": warnings,
    }


def reason_to_leave_out(plan: dict[str, Any], options: dict[str, Any]) -> str | None:
    if options.get("hold_release") and plan["release"]:
        return f"It would move to version {plan['release']}. Patch it by hand to allow that."
    if plan["installs"] or plan["removes"] or plan["reboot"]:
        return None
    if plan["reboot_reasons"]:
        return "Nothing to install. It needs a reboot, but you chose not to reboot."
    return "Nothing to install."


def batches(hosts: list[str], first: str | None, size: int) -> list[list[str]]:
    """One server alone, then the rest in groups."""
    order = sorted(hosts, key=lambda host: (host != first, host))
    rest = order[1:]
    return [order[:1], *(rest[i : i + size] for i in range(0, len(rest), size))]

#!/usr/bin/python
# Runs on the managed servers, so it must stay compatible with Python 3.6
# (the system Python of RHEL 8).
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: node_status
short_description: Report OS, pending updates, security advisories and reboot status
description:
  - Reads the RPM database and the enabled dnf repositories. Installs nothing.
  - Refreshes the dnf metadata cache when it has expired.
options: {}
author: ansible-webgui
"""

EXAMPLES = r"""
- name: Read node status
  become: true
  node_status:
"""

RETURN = r"""
status:
  description: The collected data. C(updates) is null when it could not be read.
  returned: always
  type: dict
"""

import os
import platform

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.respawn import (
    has_respawned,
    probe_interpreters_for_module,
    respawn_module,
)

# The same packages that needs-restarting -r looks at.
REBOOT_PACKAGES = (
    "kernel", "kernel-core", "kernel-rt", "kernel-rt-core", "glibc", "linux-firmware",
    "systemd", "dbus", "dbus-broker", "dbus-daemon", "microcode_ctl", "openssl-libs",
    "gnutls",
)


def read_os_release(path="/etc/os-release"):
    values = {}
    with open(path) as handle:
        for line in handle:
            key, sep, value = line.strip().partition("=")
            if sep:
                values[key] = value.strip("\"'")
    return {"name": values.get("NAME", "Unknown"), "version": values.get("VERSION_ID", "")}


def read_boot_time(path="/proc/stat"):
    with open(path) as handle:
        for line in handle:
            if line.startswith("btime "):
                return int(line.split()[1])
    return None


def read_boot_id(path="/proc/sys/kernel/random/boot_id"):
    with open(path) as handle:
        return handle.read().strip()


def read_free_space(paths=("/", "/boot", "/usr", "/var")):
    """Free megabytes on the file systems that updates need."""
    result = {}
    for path in paths:
        stat = os.statvfs(path if os.path.exists(path) else "/")
        result[path] = stat.f_bavail * stat.f_frsize // 1048576
    return result


def find_reboot_reasons(installed, boot_time):
    """Core packages installed after the last boot."""
    return sorted({
        pkg.name for pkg in installed
        if pkg.name in REBOOT_PACKAGES and pkg.installtime > boot_time
    })


def evr(pkg):
    prefix = "" if str(pkg.epoch) in ("0", "None") else "%s:" % pkg.epoch
    return "%s%s-%s" % (prefix, pkg.version, pkg.release)


def describe_advisory(advisory, hawkey):
    return {
        "id": advisory.id,
        "severity": (advisory.severity or "None").lower(),
        "title": advisory.title or "",
        "issued": advisory.updated.strftime("%Y-%m-%dT%H:%M:%SZ") if advisory.updated else None,
        "cves": sorted({ref.id for ref in advisory.references if ref.type == hawkey.REFERENCE_CVE}),
        "packages": [],
    }


def collect_packages(dnf, hawkey):
    result = {
        "updates": None, "advisories": None, "updates_error": None,
        "repo_warnings": [], "newest_advisory": None, "reboot_reasons": None,
    }
    base = dnf.Base()
    try:
        base.conf.read()
        base.conf.substitutions.update_from_etc(base.conf.installroot)
        base.conf.cacheonly = False

        # Reboot status needs only the local RPM database. Read it first so that a
        # broken repository can't hide it.
        base.fill_sack(load_system_repo=True, load_available_repos=False)
        boot_time = read_boot_time()
        if boot_time is not None:
            result["reboot_reasons"] = find_reboot_reasons(
                base.sack.query().installed(), boot_time)

        base.reset(sack=True)
        base.read_all_repos()
        wanted = {repo.id for repo in base.repos.iter_enabled()}
        if not wanted:
            result["updates_error"] = (
                "No dnf repositories are enabled. On RHEL, check that the server is registered.")
            return result
        base.fill_sack(load_system_repo=True, load_available_repos=True)
        # dnf disables a repository that is unavailable and has skip_if_unavailable set.
        missing = sorted(wanted - {repo.id for repo in base.repos.iter_enabled()})
        result["repo_warnings"] = missing
        if len(missing) == len(wanted):
            result["updates_error"] = "None of the enabled dnf repositories could be read."
            return result

        installed = base.sack.query().installed()
        current = {}
        for pkg in installed.latest():
            current[(pkg.name, pkg.arch)] = evr(pkg)

        upgrades = base.sack.query().upgrades().latest()
        updates = {}
        for pkg in upgrades:
            updates[(pkg.name, pkg.arch)] = {
                "name": pkg.name, "arch": pkg.arch, "version": evr(pkg),
                "installed": current.get((pkg.name, pkg.arch), ""), "repo": pkg.reponame,
            }
        result["updates"] = [updates[key] for key in sorted(updates)]

        # Every advisory newer than what is installed, not only the one that ships
        # the newest version: an older security fix may be followed by a bug fix.
        advisories = {}
        for item in installed.latest().get_advisory_pkgs(hawkey.GT):
            if (item.name, item.arch) not in updates:
                continue
            advisory = item.get_advisory(base.sack)
            if advisory.type != hawkey.ADVISORY_SECURITY:
                continue
            entry = advisories.setdefault(advisory.id, describe_advisory(advisory, hawkey))
            name = "%s-%s.%s" % (item.name, item.evr, item.arch)
            if name not in entry["packages"]:
                entry["packages"].append(name)
        result["advisories"] = [advisories[key] for key in sorted(advisories)]

        newest = None
        for item in installed.get_advisory_pkgs(hawkey.GT | hawkey.EQ | hawkey.LT):
            updated = item.get_advisory(base.sack).updated
            if updated and (newest is None or updated > newest):
                newest = updated
        if newest:
            result["newest_advisory"] = newest.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (dnf.exceptions.Error, OSError) as exc:
        # An unreadable repository means "unknown", never "no updates".
        result["updates"] = None
        result["advisories"] = None
        result["updates_error"] = str(exc)
    finally:
        base.close()
    return result


def main():
    module = AnsibleModule(argument_spec={}, supports_check_mode=True)
    try:
        import dnf
        import dnf.exceptions
        import hawkey
    except ImportError:
        if not has_respawned():
            interpreter = probe_interpreters_for_module(
                ["/usr/libexec/platform-python", "/usr/bin/python3"], "dnf")
            if interpreter:
                respawn_module(interpreter)
        module.fail_json(msg="The dnf Python bindings were not found on this server.")

    if os.geteuid() != 0:
        module.fail_json(msg="node_status needs root. Run it with become: true.")

    status = {
        "os": read_os_release(), "kernel": platform.release(),
        "boot_id": read_boot_id(), "free_mb": read_free_space(),
        "reboot_packages": list(REBOOT_PACKAGES),
    }
    status.update(collect_packages(dnf, hawkey))
    module.exit_json(changed=False, status=status)


if __name__ == "__main__":
    main()

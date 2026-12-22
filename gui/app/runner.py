"""Runs playbooks with ansible-runner. Imported only by the worker."""

import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import ansible_runner

from app.config import Settings
from app.models import JobKind
from app.results import HostResult

# A fixed list for the checks. Nothing that a user enters can choose what runs here.
PLAYBOOKS = {JobKind.PING: "ping.yml", JobKind.COLLECT: "collect.yml"}
JOB_TIMEOUT = {JobKind.PING: 240, JobKind.COLLECT: 3600}
MAX_MESSAGE = 500
# Host names go on the command line, where these characters have no special meaning.
HOST_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class RunFailed(Exception):
    pass


def ansible_environment(settings: Settings) -> dict[str, str]:
    env = {
        "ANSIBLE_NOCOLOR": "1",
        # ansible-runner turns this off unless it is set here, whatever ansible.cfg says.
        "ANSIBLE_HOST_KEY_CHECKING": "True",
        "ANSIBLE_CONFIG": str(settings.ansible_dir / "ansible.cfg"),
        "ANSIBLE_PRIVATE_KEY_FILE": str(settings.ssh_key_file),
        "ANSIBLE_SSH_COMMON_ARGS": f"-o UserKnownHostsFile={settings.ansible_dir}/known_hosts",
    }
    vault = settings.vault_password_file
    if vault.is_file() and vault.stat().st_size:
        env["ANSIBLE_VAULT_PASSWORD_FILE"] = str(vault)
    return env


def mask_secrets(text: str, settings: Settings) -> str:
    """Remove the secrets we know about from text that will be stored or logged."""
    for path in (settings.vault_password_file, settings.ssh_key_file):
        try:
            lines = path.read_text().splitlines()
        except (FileNotFoundError, UnicodeDecodeError):
            continue
        for line in lines:
            if len(line) >= 6 and not line.startswith("-----"):
                text = text.replace(line, "********")
    return text


def _ansible(settings: Settings, *command: str) -> str:
    process = subprocess.run(  # noqa: S603
        command,
        cwd=settings.ansible_dir,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        stdin=subprocess.DEVNULL,
        env={**os.environ, **ansible_environment(settings)},
    )
    if process.returncode:
        raise RunFailed(_tidy(process.stderr or process.stdout, settings))
    return process.stdout


def read_inventory(settings: Settings) -> dict[str, list[str]]:
    """Return every host with its groups. Host variables are never kept."""
    try:
        output = _ansible(settings, "ansible-inventory", "-i", str(settings.inventory), "--list")
    except RunFailed as exc:
        raise RunFailed(f"The inventory could not be read: {exc}") from None
    return parse_inventory(json.loads(output))


def parse_inventory(data: dict[str, Any]) -> dict[str, list[str]]:
    hosts: dict[str, set[str]] = {}

    def visit(group: str, ancestors: tuple[str, ...]) -> None:
        entry = data.get(group, {})
        path = ancestors if group in ("all", "ungrouped") else (*ancestors, group)
        for host in entry.get("hosts", []):
            hosts.setdefault(host, set()).update(path)
        for child in entry.get("children", []):
            visit(child, path)

    visit("all", ())
    return {host: sorted(groups) for host, groups in sorted(hosts.items())}


def run_check(
    settings: Settings, kind: JobKind, hosts: list[str], cancelled: Callable[[], bool]
) -> list[HostResult]:
    results: dict[str, HostResult] = {}

    def on_event(event: dict[str, Any]) -> bool:
        if result := result_from_event(event):
            result.message = _tidy(result.message, settings)
            results[result.host] = result
        return False  # Don't write the event to disk.

    # The directory is on tmpfs in the container and is removed after every job.
    with tempfile.TemporaryDirectory(prefix="job-") as workdir:
        run = ansible_runner.run(
            private_data_dir=workdir,
            project_dir=str(settings.ansible_dir),
            playbook=f"playbooks/{PLAYBOOKS[kind]}",
            inventory=str(settings.inventory),
            envvars=ansible_environment(settings),
            settings={"job_timeout": JOB_TIMEOUT[kind]},
            event_handler=on_event,
            cancel_callback=cancelled,
            quiet=True,
        )
        if run.status in ("timeout", "canceled"):
            reason = "took too long" if run.status == "timeout" else "was stopped"
            for host in hosts:
                results.setdefault(host, HostResult(host, "failed", f"The check {reason}."))
        elif not results:
            output = run.stdout.read()[-4000:]
            raise RunFailed("Ansible did not run: " + _tidy(output, settings))

    for host in hosts:
        results.setdefault(host, HostResult(host, "failed", "Ansible returned no result."))
    return list(results.values())


def result_from_event(event: dict[str, Any]) -> HostResult | None:
    data = event.get("event_data", {})
    host, res = data.get("host"), data.get("res") or {}
    match event.get("event"):
        case "runner_on_ok":
            return HostResult(host, "ok", status=res.get("status"))
        case "runner_on_unreachable":
            return HostResult(host, "unreachable", str(res.get("msg", "Unreachable")))
        case "runner_on_failed":
            return HostResult(host, "failed", str(res.get("msg", "The check failed.")))
    return None


def _tidy(text: str, settings: Settings) -> str:
    if "Host key verification failed" in text:
        return (
            "Host key verification failed. ansible/known_hosts has no key for this server, or a "
            "different one. Find out why before you change it."
        )
    text = " ".join(mask_secrets(text, settings).split())
    return text if len(text) <= MAX_MESSAGE else text[: MAX_MESSAGE - 1] + "…"


# --- Playbook runs -----------------------------------------------------------


@dataclass
class RunResult:
    """status is ansible-runner's own word: successful, failed, timeout, canceled or error."""

    status: str
    stats: dict[str, dict[str, int]] = field(default_factory=dict)
    # Why a server failed, and what patch.yml reported about it.
    messages: dict[str, str] = field(default_factory=dict)
    plans: dict[str, dict[str, Any]] = field(default_factory=dict)


def list_target_hosts(settings: Settings, playbook: str, limit: list[str]) -> list[str]:
    """Ask Ansible which of the chosen hosts this playbook would run on."""
    for host in limit:
        if not HOST_NAME.fullmatch(host):
            raise RunFailed(f"The host name {host!r} has characters that the GUI doesn't accept.")
    if not limit:
        # An empty --limit would mean every server.
        raise RunFailed("No servers were chosen.")
    output = _ansible(
        settings, "ansible-playbook", "-i", str(settings.inventory),
        "--limit", ",".join(limit), "--list-hosts", f"playbooks/{playbook}",
    )  # fmt: skip
    hosts = parse_list_hosts(output)
    if unexpected := hosts - set(limit):
        raise RunFailed(f"Ansible chose servers that were not selected: {sorted(unexpected)}")
    return sorted(hosts)


def parse_list_hosts(output: str) -> set[str]:
    hosts, in_list = set(), False
    for line in output.splitlines():
        if re.fullmatch(r"    hosts \(\d+\):", line):
            in_list = True
        elif in_list and re.fullmatch(r"      \S+", line):
            hosts.add(line.strip())
        else:
            in_list = False
    return hosts


def run_playbook(
    settings: Settings,
    playbook: str,
    hosts: list[str],
    check_mode: bool,
    on_output: Callable[[str], None],
    cancelled: Callable[[], bool],
    variables: dict[str, Any] | None = None,
) -> RunResult:
    """Run a playbook on exactly these hosts. settings.ansible_dir must be a snapshot."""
    if not hosts:
        raise RunFailed("No servers were chosen.")
    result = RunResult("error")

    def on_event(event: dict[str, Any]) -> bool:
        if text := event.get("stdout"):
            on_output(clean_output(text, settings))
        data = event.get("event_data", {})
        res = data.get("res") or {}
        if event.get("event") == "playbook_on_stats":
            result.stats = stats_by_host(data)
        elif plan := (res.get("ansible_facts") or {}).get("patch_plan"):
            result.plans[data["host"]] = plan
        elif not data.get("ignore_errors"):
            found = result_from_event(event)
            if found and found.outcome != "ok":
                result.messages[found.host] = _tidy(found.message, settings)
        return False  # Don't write the event to disk.

    with tempfile.TemporaryDirectory(prefix="run-") as workdir:
        run = ansible_runner.run(
            private_data_dir=workdir,
            project_dir=str(settings.ansible_dir),
            playbook=f"playbooks/{playbook}",
            inventory=str(settings.inventory),
            limit=",".join(hosts),
            cmdline="--check" if check_mode else None,
            extravars=variables or {},
            envvars=ansible_environment(settings),
            settings={"job_timeout": settings.run_timeout, "pexpect_timeout": 1},
            event_handler=on_event,
            cancel_callback=cancelled,
            quiet=True,
        )
    result.status = run.status
    return result


def stats_by_host(data: dict[str, Any]) -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    for key in ("ok", "changed", "failures", "dark", "skipped", "rescued", "ignored"):
        for host, count in (data.get(key) or {}).items():
            result.setdefault(host, {})[key] = count
    return result


def clean_output(text: str, settings: Settings) -> str:
    text = ANSI.sub("", text).replace("\r\n", "\n").replace("\r", "\n").replace("\0", "")
    return mask_secrets(text, settings)


def snapshot_settings(settings: Settings, folder: Path) -> Settings:
    return replace(settings, ansible_dir=folder)

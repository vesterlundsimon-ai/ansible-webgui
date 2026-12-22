"""Runs the read-only playbooks with ansible-runner. Imported only by the worker."""

import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from typing import Any

import ansible_runner

from app.config import Settings
from app.models import JobKind
from app.results import HostResult

# A fixed list. Nothing that a user enters can choose what runs here.
PLAYBOOKS = {JobKind.PING: "ping.yml", JobKind.COLLECT: "collect.yml"}
JOB_TIMEOUT = {JobKind.PING: 240, JobKind.COLLECT: 3600}
MAX_MESSAGE = 500


class RunFailed(Exception):
    pass


def ansible_environment(settings: Settings) -> dict[str, str]:
    env = {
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


def read_inventory(settings: Settings) -> dict[str, list[str]]:
    """Return every host with its groups. Host variables are never kept."""
    process = subprocess.run(  # noqa: S603
        ["ansible-inventory", "-i", str(settings.inventory), "--list"],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={**os.environ, **ansible_environment(settings)},
    )
    if process.returncode:
        raise RunFailed("The inventory could not be read: " + _tidy(process.stderr, settings))
    return parse_inventory(json.loads(process.stdout))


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
    text = " ".join(mask_secrets(text, settings).split())
    return text if len(text) <= MAX_MESSAGE else text[: MAX_MESSAGE - 1] + "…"

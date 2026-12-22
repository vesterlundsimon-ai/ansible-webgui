"""Runs the real Ansible code, but only against this machine or an unused port."""

import dataclasses
import importlib.util
import os
import subprocess
import types

import pytest
import yaml
from conftest import ROOT

from app.models import JobKind
from app.runner import (
    RunFailed,
    ansible_environment,
    mask_secrets,
    parse_inventory,
    read_inventory,
    run_check,
)


@pytest.fixture
def module():
    path = ROOT / "ansible/library/node_status.py"
    spec = importlib.util.spec_from_file_location("node_status", path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


@pytest.fixture
def live(settings, tmp_path):
    """Settings for a temporary Ansible folder with the real playbooks."""

    def make(inventory: str):
        folder = tmp_path / "ansible"
        (folder / "inventory").mkdir(parents=True, exist_ok=True)
        for name in ("playbooks", "library", "ansible.cfg"):
            if not (folder / name).exists():
                (folder / name).symlink_to(ROOT / "ansible" / name)
        (folder / "inventory/hosts.yml").write_text(inventory)
        return dataclasses.replace(
            settings,
            mock_data=False,
            ansible_dir=folder,
            ssh_key_file=tmp_path / "ssh_key",
            vault_password_file=tmp_path / "vault",
        )

    return make


def test_inventories_parse(settings):
    mock = read_inventory(settings)
    assert len(mock) == 26 and all(name.startswith("mock-") for name in mock)
    assert read_inventory(dataclasses.replace(settings, mock_data=False)) == {}


def test_nested_groups_and_no_variables():
    data = {
        "_meta": {"hostvars": {"a": {"secret": "x"}}},
        "all": {"children": ["ungrouped", "site"]},
        "ungrouped": {"hosts": ["c"]},
        "site": {"children": ["web"]},
        "web": {"hosts": ["a"]},
    }
    assert parse_inventory(data) == {"a": ["site", "web"], "c": []}


def test_broken_inventory_is_reported(live):
    with pytest.raises(RunFailed):
        run_check(live("all: [oops"), JobKind.PING, ["a"], lambda: False)


def test_ping_reports_online_and_offline(live):
    inventory = """
all:
  hosts:
    here: {ansible_connection: local, ansible_python_interpreter: /usr/bin/python3}
    gone: {ansible_host: 127.0.0.1, ansible_port: 1}
"""
    results = run_check(live(inventory), JobKind.PING, ["here", "gone", "ghost"], lambda: False)
    assert {r.host: r.outcome for r in results} == {
        "here": "ok",
        "gone": "unreachable",
        "ghost": "failed",
    }


def test_known_secrets_are_masked(live):
    settings = live("all: {}")
    settings.vault_password_file.write_text("hunter2-vault\n")
    settings.ssh_key_file.write_text("-----BEGIN KEY-----\nQUJDREVGRw==\n-----END KEY-----\n")
    masked = mask_secrets("a hunter2-vault b QUJDREVGRw== c", settings)
    assert masked == "a ******** b ******** c"
    assert ansible_environment(settings)["ANSIBLE_VAULT_PASSWORD_FILE"]
    settings.vault_password_file.write_text("")
    assert "ANSIBLE_VAULT_PASSWORD_FILE" not in ansible_environment(settings)


def test_check_playbooks_stay_read_only():
    """The scheduled playbooks may only use these two read-only modules."""
    allowed = {"ansible.builtin.ping", "node_status"}
    for name in ("ping.yml", "collect.yml"):
        for play in yaml.safe_load((ROOT / "ansible/playbooks" / name).read_text()):
            assert play["gather_facts"] is False
            for task in play["tasks"]:
                assert set(task) - {"name", "timeout"} <= allowed


@pytest.mark.parametrize("name", ["ping", "collect", "bootstrap"])
def test_playbook_syntax(name):
    folder = ROOT / "ansible"
    subprocess.run(
        ["ansible-playbook", "--syntax-check", "-i", "inventory-mock/hosts.yml",
         f"playbooks/{name}.yml"],
        cwd=folder, check=True, env={**os.environ, "ANSIBLE_CONFIG": str(folder / "ansible.cfg")},
    )  # fmt: skip


def test_reboot_is_needed_only_for_core_packages_installed_after_boot(module):
    def package(name, installtime):
        return types.SimpleNamespace(name=name, installtime=installtime)

    packages = [package("kernel-core", 200), package("glibc", 50), package("vim", 300)]
    assert module.find_reboot_reasons(packages, boot_time=100) == ["kernel-core"]


def test_os_release(module, tmp_path):
    file = tmp_path / "os-release"
    file.write_text('NAME="Rocky Linux"\nVERSION_ID="9.5"\n\n# comment\n')
    assert module.read_os_release(str(file)) == {"name": "Rocky Linux", "version": "9.5"}

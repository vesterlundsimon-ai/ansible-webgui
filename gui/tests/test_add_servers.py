import base64
import re
import subprocess

import pytest
import yaml
from conftest import ROOT

from app import add_servers
from app.add_servers import Problem, add, add_to_group, read_results

HOSTS = """\
# My servers.
all:
  children:
    rocky9:
      hosts:
        # The first one.
        first:   # by hand
          ansible_host: 10.0.0.1
          secret: !vault |
            $ANSIBLE_VAULT;1.1;AES256
            3132
    rhel8:
      hosts: {}   # none yet
    web:
      hosts:
    odd:
      hosts: {first: }
"""


def key(number=1):
    return base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([number] * 32)).decode()


def line(name, number, os="rocky9", port=22):
    return f"WEBGUI ok {name} 10.0.0.{number} {port} {os} {key(number)}\n"


@pytest.fixture
def importer(live, monkeypatch):
    """Runs an import against a copy of the ansible folder, with a pretended connection."""
    settings = live(HOSTS)
    known_hosts = settings.ansible_dir / "known_hosts"
    known_hosts.write_text(f"10.0.0.9 ssh-ed25519 {key(99)}")

    def run(text, groups=(), failing=()):
        tried, report = [], []

        def connect(_, servers):
            tried.extend(s.name for s in servers)
            return {name: "No route" for name in failing}

        monkeypatch.setattr(add_servers, "connect", connect)
        files = add(settings, text, list(groups), report.append)
        return files, tried, "\n".join(report)

    return run


def test_only_working_servers_are_added_and_other_lines_stay(importer):
    text = line("web1", 2) + line("old1", 3, "rhel8", 2222) + line("down", 4)
    files, tried, report = importer(text + "WEBGUI failed bad Some reason.\n", ["web"], ["down"])
    assert tried == ["down", "old1", "web1"]
    assert "down: No route" in report and "bad: Some reason." in report
    children = yaml.load(files["hosts.yml"], add_servers.Loader)["all"]["children"]  # noqa: S506
    assert children["rocky9"]["hosts"]["web1"] == {"ansible_host": "10.0.0.2"}
    assert list(children["rocky9"]["hosts"]) == ["web1", "first"]
    assert children["rhel8"]["hosts"] == {
        "old1": {"ansible_host": "10.0.0.3", "ansible_port": 2222}
    }
    assert set(children["web"]["hosts"]) == {"old1", "web1"}
    kept = [text for text in files["hosts.yml"].splitlines() if text in HOSTS.splitlines()]
    assert len(kept) == len(HOSTS.splitlines()) - 1  # Only "hosts: {}" changed.
    assert files["known_hosts"].splitlines() == [
        f"10.0.0.9 ssh-ed25519 {key(99)}",
        f"[10.0.0.3]:2222 ssh-ed25519 {key(3)}",
        f"10.0.0.2 ssh-ed25519 {key(2)}",
    ]


def test_known_servers_and_changed_keys_are_never_connected_to(importer):
    files, tried, report = importer(line("first", 1))
    assert files is None and not tried and "Already there" in report
    files, tried, report = importer(line("first", 7) + line("other", 1) + line("nine", 9))
    assert files is None and not tried
    assert "first: This name is already in hosts.yml" in report
    assert "other: 10.0.0.1 is already in hosts.yml, as first." in report
    assert "nine: known_hosts has a different key" in report


def test_results_that_cannot_be_trusted_are_refused(importer):
    short = line("cut", 2).strip()[:-8] + "\n"
    servers, problems = read_results(
        short + line("two", 3) + line("two", 4) + line("-x", 5) + line("ok", 6)
        + "WEBGUI failed ok It failed the first time.\n"
        + "WEBGUI ok ip 10.0.0.300 22 rocky9 " + key(7)
    )  # fmt: skip
    assert [s.name for s in servers] == ["ok"]
    assert set(problems) == {"cut", "two", "-x", "ip"} and "incomplete" in problems["cut"]
    for text in ("nothing here", "WEBGUI ok web1 10.0.0.2 22 roc\nky9 " + key(2)):
        with pytest.raises(Problem):
            importer(text)


def test_the_output_may_be_on_one_line_with_tabs():
    text = line("a", 2).strip() + "\t" + "WEBGUI failed b Some reason." + "\t" + line("c", 3)
    servers, problems = read_results(text)
    assert [s.name for s in servers] == ["a", "c"] and problems == {"b": "Some reason."}


@pytest.mark.parametrize("group", ["missing", "odd"])
def test_a_group_that_cannot_be_changed_is_refused(group):
    with pytest.raises(Problem):
        add_to_group(HOSTS, group, {"a": None})


def test_the_inventory_that_comes_with_the_repo_can_be_changed():
    text = (ROOT / "ansible/inventory/hosts.yml").read_text()
    for group in ("rocky9", "rhel8", "web", "database"):
        text = add_to_group(text, group, {"a": None})
    assert text.count("\n        a:\n") == 4


def test_setup_script_only_does_something_when_it_is_complete():
    script = (ROOT / "deploy/setup-server.sh").read_text()
    assert re.search(r"^public_key=''$", script, re.M) and re.search(
        r"^ssh_group=''$", script, re.M
    )
    assert "{{" not in script  # AWS would replace it.
    commands = script[: script.rindex("main")]
    assert not re.search(r"^(check|change|main)$", commands, re.M)
    for part in (script, commands):
        subprocess.run(["sh", "-n"], input=part, text=True, check=True)

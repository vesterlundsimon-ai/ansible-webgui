"""Adds servers to the inventory from the output of deploy/setup-server.sh.

Reads that output on stdin, connects to every new server, and writes a tar file with
the new hosts.yml and known_hosts to stdout. deploy/add-servers.sh puts them in place.
"""

import argparse
import base64
import io
import ipaddress
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from app.config import Settings, get_settings
from app.models import JobKind
from app.runner import HOST_NAME, run_check

OK_LINE = re.compile(r"WEBGUI ok (\S+) (\S+) (\d+) (rocky9|rhel8) (\S+)")
FAILED_LINE = re.compile(r"WEBGUI failed (\S+) ([^\t\n]*)")


class Problem(Exception):
    pass


@dataclass(frozen=True)
class Server:
    name: str
    address: str
    port: int
    os: str
    key: str

    @property
    def variables(self) -> dict[str, Any]:
        port = {} if self.port == 22 else {"ansible_port": self.port}
        return {"ansible_host": self.address, **port}

    @property
    def known_as(self) -> str:
        """How SSH names it in known_hosts."""
        return self.address if self.port == 22 else f"[{self.address}]:{self.port}"


def read_results(text: str) -> tuple[list[Server], dict[str, str]]:
    """Return the servers that were set up, and what is wrong with the others."""
    servers = {Server(m[1], m[2], int(m[3]), m[4], m[5]) for m in OK_LINE.finditer(text)}
    problems = {m[1]: m[2].strip() for m in FAILED_LINE.finditer(text)}
    good = []
    for server in sorted(servers, key=lambda s: s.name):
        others = servers - {server}
        # After a second run, both the old failure and the new success can be in the text.
        problems.pop(server.name, None)
        if any(server.name == other.name for other in others):
            problems[server.name] = "Two servers have this name. Change it in the file."
        elif any(server.address == other.address for other in others):
            problems[server.name] = f"Two servers have the address {server.address}."
        elif problem := invalid(server):
            problems[server.name] = problem
        else:
            good.append(server)
    return good, problems


def invalid(server: Server) -> str | None:
    if not HOST_NAME.fullmatch(server.name):
        return "The name has characters that the GUI doesn't accept."
    try:
        ipaddress.IPv4Address(server.address)
    except ValueError:
        return f"{server.address} is not an IPv4 address."
    if not 0 < server.port < 65536:
        return f"{server.port} is not a port."
    try:
        key = base64.b64decode(server.key, validate=True)
    except ValueError:
        key = b""
    # The type, and then 32 bytes. This finds a line that was cut off while copying.
    if len(key) != 51 or not key.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"):
        return "The host key is incomplete. Copy the output again."
    return None


class Loader(yaml.SafeLoader):
    """Accepts tags such as !vault, and keeps their text."""


Loader.add_multi_constructor("!", lambda loader, tag, node: (tag, node.value))


def existing(text: str) -> dict[str, str]:
    """The servers in an inventory, with the address that each one is reached on."""
    hosts: dict[str, str] = {}

    def visit(group: dict[str, Any] | None) -> None:
        group = group or {}
        for name, variables in (group.get("hosts") or {}).items():
            address = (variables or {}).get("ansible_host")
            if address or name not in hosts:
                hosts[name] = address or name
        for child in (group.get("children") or {}).values():
            visit(child)

    for group in (yaml.load(text, Loader) or {}).values():  # noqa: S506
        visit(group)
    return hosts


def value_of(node: yaml.Node | None, key: str) -> tuple[yaml.Node, yaml.Node] | tuple[None, None]:
    if isinstance(node, yaml.MappingNode):
        for name, value in node.value:
            if name.value == key:
                return name, value
    return None, None


def add_to_group(text: str, group: str, hosts: dict[str, dict[str, Any] | None]) -> str:
    """Add hosts right below the group's "hosts:" line, and leave all other lines alone."""
    expected = yaml.load(text, Loader)  # noqa: S506
    node: yaml.Node | None = yaml.compose(text, Loader)
    for key in ("all", "children", group):
        node = value_of(node, key)[1]
    key, value = value_of(node, "hosts")
    if key is None:
        raise Problem(f'hosts.yml has no group {group} with a "hosts:" line. Add that first.')

    indent = key.start_mark.column + 2
    if isinstance(value, yaml.MappingNode) and value.flow_style:
        if value.value:
            raise Problem(f"The hosts of {group} are on one line. Put each on its own line first.")
        text = text[: value.start_mark.index].rstrip(" ") + text[value.end_mark.index :]
    elif isinstance(value, yaml.MappingNode):
        indent = value.start_mark.column
    lines = text.splitlines()
    new = []
    for name, variables in hosts.items():
        new.append(f"{' ' * indent}{name}:")
        new += [f"{' ' * indent}  {k}: {v}" for k, v in (variables or {}).items()]
    at = key.start_mark.line + 1
    result = "\n".join([*lines[:at], *new, *lines[at:]]) + "\n"

    # Never trust the editing above: read the result back and compare.
    target = expected["all"]["children"][group]
    target["hosts"] = {**(target["hosts"] or {}), **hosts}
    if yaml.load(result, Loader) != expected:  # noqa: S506
        raise Problem("hosts.yml has a layout that can't be changed safely. Add them by hand.")
    return result


def add_all(text: str, servers: list[Server], groups: list[str]) -> str:
    for os in sorted({s.os for s in servers}):
        text = add_to_group(text, os, {s.name: s.variables for s in servers if s.os == os})
    for group in groups:
        text = add_to_group(text, group, {s.name: None for s in servers})
    return text


def saved_keys(known_hosts: Path, server: Server) -> set[str]:
    """The ed25519 keys that are already saved for this address."""
    command = ["ssh-keygen", "-F", server.known_as, "-f", str(known_hosts)]
    output = subprocess.run(command, capture_output=True, text=True, check=False).stdout  # noqa: S603
    lines = [line.split() for line in output.splitlines() if not line.startswith("#")]
    return {line[2] for line in lines if len(line) > 2 and line[1] == "ssh-ed25519"}


def add_keys(known_hosts: Path, servers: list[Server]) -> str:
    text = known_hosts.read_text()
    if text and not text.endswith("\n"):
        text += "\n"
    new = [s for s in servers if not saved_keys(known_hosts, s)]
    return text + "".join(f"{s.known_as} ssh-ed25519 {s.key}\n" for s in new)


def connect(settings: Settings, servers: list[Server]) -> dict[str, str]:
    """Connect to only these servers, and return the ones that failed with the reason."""
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / "ansible"
        # With the group variables, so the test logs in the same way as the GUI.
        shutil.copytree(settings.ansible_dir, copy)
        settings = replace(settings, ansible_dir=copy, mock_data=False)
        known_hosts = copy / "known_hosts"
        known_hosts.write_text(add_keys(known_hosts, servers))
        empty = {"all": {"children": {os: {"hosts": {}} for os in ("rocky9", "rhel8")}}}
        settings.inventory.write_text(add_all(yaml.safe_dump(empty), servers, []))
        results = run_check(settings, JobKind.PING, [s.name for s in servers], lambda: False)
    return {r.host: r.message or "No connection." for r in results if r.outcome != "ok"}


def add(settings: Settings, text: str, groups: list[str], report) -> dict[str, str] | None:
    """Return the new files, or nothing if there is nothing to add."""
    settings = replace(settings, mock_data=False)
    inventory = settings.inventory.read_text()
    known_hosts = settings.ansible_dir / "known_hosts"
    servers, problems = read_results(text)
    if not servers and not problems:
        raise Problem('There are no lines with "WEBGUI ok" or "WEBGUI failed" in this file.')
    if text.count("WEBGUI ") != len(OK_LINE.findall(text)) + len(FAILED_LINE.findall(text)):
        raise Problem("A line in this file is damaged. Copy the output again.")

    present = existing(inventory)
    names = {address: name for name, address in present.items()}
    new = []
    for server in servers:
        if server.name in present:
            if present[server.name] == server.address:
                report(f"Already there  {server.name}")
            else:
                problems[server.name] = (
                    f"This name is already in hosts.yml, with the address {present[server.name]}."
                )
        elif server.address in names:
            problems[server.name] = (
                f"{server.address} is already in hosts.yml, as {names[server.address]}."
            )
        elif saved_keys(known_hosts, server) - {server.key}:
            problems[server.name] = (
                f"known_hosts has a different key for {server.known_as}. Find out why first."
            )
        else:
            new.append(server)

    if new:
        add_all(inventory, new, groups)  # Finds a wrong group before connecting.
        report(f"Connecting to {len(new)} server{'s' if len(new) != 1 else ''}...")
        failed = connect(settings, new)
        problems |= failed
        new = [s for s in new if s.name not in failed]
    for server in new:
        report(f"Works          {server.name} ({server.address}, {server.os})")
    for name, problem in sorted(problems.items()):
        report(f"Not added      {name}: {problem}")
    if not new:
        return None
    return {
        "hosts.yml": add_all(inventory, new, groups),
        "known_hosts": add_keys(known_hosts, new),
    }


def main() -> None:
    parser = argparse.ArgumentParser(prog="add-servers.sh import FILE")
    parser.add_argument(
        "--group", action="append", default=[], help="also add the servers to this group"
    )
    groups = parser.parse_args().group
    try:
        files = add(
            get_settings(), sys.stdin.read(), groups, lambda line: print(line, file=sys.stderr)
        )
    except Problem as exc:
        raise SystemExit(f"Error: {exc}") from None
    if not files:
        raise SystemExit("No servers were added.")
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
        for name, content in files.items():
            data = content.encode()
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))


if __name__ == "__main__":
    main()

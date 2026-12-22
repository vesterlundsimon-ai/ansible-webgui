"""Patching: preview, batches, stopping, and what stays locked afterwards."""

import re
import threading
import time

import pytest
from sqlalchemy import select, text
from test_runs import add_playbook, confirm, fast, job, locks, output, repo, servers  # noqa: F401

from app import jobs, mock, patching, worker
from app.db import transaction
from app.models import AuditEvent, JobHost, Node, Role
from app.runner import RunResult

FORM = {"updates": "all", "reboot": "needed", "size": "2", "first": ""}
OPTIONS = {"updates": "all", "reboot": "needed", "size": 2, "first": None}


def ask(browser, settings, **changes):
    response = browser.submit("/patch", **{**FORM, **changes})
    assert response.status_code == 303, response.text
    worker.prepare_once(settings)
    return response.headers["location"]


def rows(job_id=1):
    with transaction() as session:
        query = select(Node.name, JobHost).join(JobHost).where(JobHost.job_id == job_id)
        return {
            name: (item.status, item.batch, item.message) for name, item in session.execute(query)
        }


def statuses(job_id=1):
    return {name: status for name, (status, _, _) in rows(job_id).items()}


# --- The preview -----------------------------------------------------------------


def report(**changes):
    return {
        "results": [
            "Installed: kernel-core-5.14.0-611.el9.x86_64",
            "Installed: openssl-libs-1:3.5.1-4.el9.x86_64",
            "Installed: rocky-release-9.7-1.5.el9.noarch",
            "Removed: openssl-libs-1:3.2.2-6.el9.x86_64",
            "Removed: old-tool-1.0-1.el9.noarch",
        ],
        "reboot_reasons": [],
        "reboot_packages": ["kernel-core", "openssl-libs", "glibc"],
        "repo_warnings": [],
        "not_enabled": [],
        **changes,
    }


def test_plan_shows_removals_reboot_and_a_new_release():
    plan = patching.make_plan(report(), OPTIONS, "9.5")
    assert len(plan["installs"]) == 3
    assert plan["removes"] == ["old-tool-1.0-1.el9.noarch"]
    assert plan["reboot"] and plan["reboot_reasons"] == ["kernel-core", "openssl-libs"]
    assert plan["warnings"] == ["Moves the server from version 9.5 to 9.7."]


def test_plan_warnings():
    found = report(repo_warnings=["epel"], not_enabled=["app.service"])
    warnings = " ".join(patching.make_plan(found, OPTIONS, "9.7")["warnings"])
    assert "epel" in warnings and "app.service" in warnings
    never = {**OPTIONS, "reboot": "never"}
    plan = patching.make_plan(found, never, "9.7")
    assert not plan["reboot"] and "app.service" not in " ".join(plan["warnings"])


def test_a_server_that_only_needs_a_reboot_is_not_left_out():
    found = report(results=[], reboot_reasons=["glibc"])
    assert patching.reason_to_leave_out(patching.make_plan(found, OPTIONS, "9.5"), OPTIONS) is None
    never = {**OPTIONS, "reboot": "never"}
    assert patching.reason_to_leave_out(patching.make_plan(found, never, "9.5"), never)
    assert patching.reason_to_leave_out(
        patching.make_plan(report(results=[]), OPTIONS, "9.5"), OPTIONS
    )


def test_batches_start_with_one_server():
    assert patching.batches(list("dbca"), None, 2) == [["a"], ["b", "c"], ["d"]]
    assert patching.batches(list("abcd"), "c", 3) == [["c"], ["a", "b", "d"]]
    assert patching.batches(["a"], "gone", 3) == [["a"]]


# --- The form ----------------------------------------------------------------------


def test_form_refuses_anything_that_is_not_a_listed_choice(servers, log_in_as):  # noqa: F811
    browser = log_in_as(Role.OPERATOR)
    good = {**FORM, "host": ["mock-web01"]}
    for bad in (
        {"updates": "kernel"}, {"reboot": "now"}, {"size": "4"}, {"size": "x"}, {"first": "nope"},
        {"host": ["all"]}, {"host": []}, {"group": ["nope"]}, {"first": "mock-web03"},
    ):  # fmt: skip
        assert browser.submit("/patch", **{**good, **bad}).status_code == 400, bad
    assert "mock-web01&#34; checked" in browser.get("/patch?host=mock-web01").text.replace(
        '"', "&#34;"
    )


# --- On mock data --------------------------------------------------------------------


def test_preview_then_patch_in_batches_until_one_fails(servers, settings, log_in_as):  # noqa: F811
    anna = log_in_as(Role.OPERATOR, "anna")
    page = ask(anna, settings, group=["app"], first="mock-app02")
    html = anna.get(page).text
    assert "Left out" in html and "Connection timed out" in html
    assert "Nothing to install" in html and "mock-app.service" in html
    turns = {name: (status, batch) for name, (status, batch, _) in rows().items()}
    assert turns["mock-app02"] == ("planned", 0)
    assert turns["mock-app05"] == ("excluded", None)  # Offline.
    assert turns["mock-app03"] == ("excluded", None)  # Nothing to install.
    shown = re.search(r'name="hosts" value="([^"]*)"', html)[1]
    assert "mock-app05" not in shown and "mock-app02" in shown

    confirm(anna, page)
    assert not locks()
    worker.run_once(settings)
    # app04 fails. Its neighbour in the batch is finished, and the rest is not touched.
    assert statuses() == {
        "mock-app02": "changed", "mock-app01": "changed", "mock-app04": "failed",
        "mock-app06": "skipped", "mock-app07": "skipped",
        "mock-erp01": "skipped", "mock-erp02": "skipped",
        "mock-app03": "excluded", "mock-app05": "excluded",
    }  # fmt: skip
    assert job().error == "A server failed. The servers after it were not touched."
    assert "httpd.service" in anna.get(page).text and "Batch 2 of 4" in output()
    assert "Batch 3 of 4" not in output() and not locks()
    with transaction() as session:
        event = session.scalars(select(AuditEvent).where(AuditEvent.action == "run confirmed"))
        assert "patching (All updates, Reboot servers that need it) on mock-app01" in (
            event.one().detail
        )


def test_stop_waits_for_the_batch(servers, settings, log_in_as, monkeypatch):  # noqa: F811
    anna = log_in_as(Role.OPERATOR, "anna")
    page = ask(anna, settings, host=["mock-web01", "mock-web03", "mock-web04"])
    confirm(anna, page)
    monkeypatch.setattr(mock, "MOCK_DELAY", 0.5)
    thread = threading.Thread(target=worker.run_once, args=(settings,))
    thread.start()
    while statuses()["mock-web01"] != "running":
        time.sleep(0.05)
    assert "Stop after this batch" in anna.get(page).text
    anna.submit(f"{page}/cancel")
    thread.join(10)
    assert job().status == "cancelled" and not locks()
    assert statuses() == {
        "mock-web01": "changed", "mock-web03": "skipped", "mock-web04": "skipped",
    }  # fmt: skip


def test_interruption_locks_only_the_batch_that_was_running(servers, settings, log_in_as):  # noqa: F811
    anna = log_in_as(Role.OPERATOR, "anna")
    page = ask(anna, settings, host=["mock-web01", "mock-web03", "mock-web04"])
    confirm(anna, page)
    with transaction() as session:
        jobs.claim_run(session)
    assert locks() == {"mock-web01", "mock-web03", "mock-web04"}
    with transaction() as session:
        worker.start_batch(session, 1, ["mock-web01"])
    with transaction() as session:
        jobs.recover(session)
    assert job().status == "interrupted" and locks() == {"mock-web01"}
    assert statuses()["mock-web01"] == "unknown" and statuses()["mock-web03"] == "skipped"


@pytest.mark.parametrize("result", [RunResult("timeout"), RunResult("failed")])
def test_a_batch_without_a_result_stays_locked(servers, settings, log_in_as, monkeypatch, result):  # noqa: F811
    anna = log_in_as(Role.OPERATOR, "anna")
    page = ask(anna, settings, host=["mock-web01", "mock-web03"])
    confirm(anna, page)
    monkeypatch.setattr(worker, "mock_run", lambda *_: result)
    worker.run_once(settings)
    assert job().status == "interrupted" and locks() == {"mock-web01"}


def test_nothing_to_do(servers, settings, log_in_as):  # noqa: F811
    page = ask(log_in_as(Role.OPERATOR), settings, host=["mock-web02", "mock-app05"])
    assert job().status == "failed" and "Nothing was patched" in job().error
    assert "Nothing to install." in log_in_as(Role.VIEWER).get(page).text


def test_own_server_is_left_out(servers, settings, log_in_as, monkeypatch, tmp_path):  # noqa: F811
    (tmp_path / "id").write_text("mock\n")
    monkeypatch.setattr(worker, "BOOT_ID", tmp_path / "id")
    ask(log_in_as(Role.OPERATOR), settings, host=["mock-web01"])
    assert rows()["mock-web01"][2] == "The GUI runs on this server, so update it by hand."


def test_cancelled_preview_stays_cancelled(servers, settings, log_in_as, monkeypatch):  # noqa: F811
    def cancel(*_):
        with transaction() as session:
            session.execute(text("UPDATE jobs SET status = 'cancelled'"))
        return RunResult("canceled")

    monkeypatch.setattr(worker, "mock_run", cancel)
    ask(log_in_as(Role.OPERATOR), settings, host=["mock-web01"])
    assert job().status == "cancelled" and not rows()


# --- With real Ansible, on this machine only -------------------------------------------


FAKE_PATCH = """
- hosts: all
  gather_facts: false
  serial: "{{{{ patch_batch | default(1) }}}}"
  tasks:
    - ansible.builtin.set_fact:
        patch_plan:
          results: ["Installed: a-1-1.noarch"]
          reboot_reasons: []
          reboot_packages: []
          repo_warnings: []
          not_enabled: []
          boot_id: other
          os_version: "9.5"
    - ansible.builtin.assert:
        that: inventory_hostname != "web1" or not ansible_check_mode
        fail_msg: Too little free disk space.
    - ansible.builtin.file: {{path: "{path}/{{{{ inventory_hostname }}}}", state: touch}}
    - ansible.builtin.fail: {{msg: "Not running after patching: x.service"}}
      when: not ansible_check_mode and inventory_hostname == "db1"
"""


def test_preview_and_run_with_ansible(repo, log_in_as, tmp_path):  # noqa: F811
    out = tmp_path / "out"
    out.mkdir()
    add_playbook(repo, FAKE_PATCH.format(path=out), "patch.yml")
    anna = log_in_as(Role.OPERATOR)
    page = ask(anna, repo, group=["web", "db"])
    assert job().status == "ready", job().error
    assert rows()["web1"] == ("excluded", None, "Too little free disk space.")
    assert not list(out.iterdir())
    confirm(anna, page)
    worker.run_once(repo)
    # db1 goes first and fails, so web2 is never touched.
    assert [f.name for f in out.iterdir()] == ["db1"]
    assert rows()["db1"][::2] == ("failed", "Not running after patching: x.service")
    assert statuses()["web2"] == "skipped"


def test_a_changed_playbook_stops_the_patch_run(repo, log_in_as, tmp_path):  # noqa: F811
    add_playbook(repo, FAKE_PATCH.format(path=tmp_path), "patch.yml")
    anna = log_in_as(Role.OPERATOR)
    page = ask(anna, repo, host=["web2"])
    confirm(anna, page)
    add_playbook(repo, FAKE_PATCH.format(path=tmp_path) + "# x\n", "patch.yml")
    worker.run_once(repo)
    assert job().status == "failed" and "Nothing was run" in job().error
    assert statuses() == {"web2": "skipped"} and not (tmp_path / "web2").exists()

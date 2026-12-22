"""Playbook runs: choosing servers, confirming, locking, running and stopping."""

import re
import threading
import time

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError, OperationalError

from app import jobs, mock, worker
from app.catalog import folder_digest, read_playbook, snapshot
from app.db import transaction
from app.models import AuditEvent, HostLock, Job, JobHost, JobOutput, JobStatus, Node, Role, now
from app.runner import RunFailed, clean_output, list_target_hosts, parse_list_hosts

HERE = "{ansible_connection: local, ansible_python_interpreter: /usr/bin/python3}"
INVENTORY = f"""
all:
  children:
    web: {{hosts: {{web1: {HERE}, web2: {HERE}}}}}
    db: {{hosts: {{db1: {HERE}}}}}
"""


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(mock, "MOCK_DELAY", 0)
    yield
    worker.stop.clear()


@pytest.fixture
def servers(settings):
    with transaction() as session:
        jobs.enqueue(session, "ping")
    worker.check_once(settings)
    with transaction() as session:
        session.execute(text("TRUNCATE jobs RESTART IDENTITY CASCADE"))


def job(job_id=1):
    with transaction() as session:
        found = session.get(Job, job_id)
        session.expunge(found)
        return found


def locks():
    with transaction() as session:
        return set(session.scalars(select(Node.name).join(HostLock)))


def output(job_id=1):
    with transaction() as session:
        query = select(JobOutput.text).where(JobOutput.job_id == job_id).order_by(JobOutput.id)
        return "".join(session.scalars(query))


def request_run(browser, settings, playbook="ping.yml", mode="real", **chosen):
    """Choose servers and let the worker prepare the run. Returns the job's page."""
    response = browser.submit(f"/playbooks/{playbook}", mode=mode, **chosen)
    assert response.status_code == 303, response.text
    worker.prepare_once(settings)
    return response.headers["location"]


def shown_hosts(browser, page):
    return re.search(r'name="hosts" value="([^"]*)"', browser.get(page).text)[1]


def confirm(browser, page):
    form = {"hosts": shown_hosts(browser, page), "checked": "true"}
    response = browser.submit(f"{page}/confirm", **form)
    assert response.status_code == 303, response.text


# --- Choosing and confirming ---------------------------------------------------


def test_list_shows_playbooks_but_not_hidden_ones(servers, log_in_as):
    html = log_in_as(Role.VIEWER).get("/playbooks").text
    for name in ("ping.yml", "disk-space.yml", "time-sync.yml"):
        assert name in html
    assert "bootstrap.yml" not in html and "collect.yml" not in html
    assert "Choose servers" not in html


def test_a_whole_run_on_mock_data(servers, settings, log_in_as):
    browser = log_in_as(Role.OPERATOR, "anna")
    page = request_run(browser, settings, group=["database"], host=["mock-web01"])
    html = browser.get(page).text
    expected = "mock-db01,mock-db02,mock-db03,mock-erpdb01,mock-erpdb02,mock-web01"
    assert shown_hosts(browser, page) == expected
    assert "Change 6 servers?" in html

    assert not worker.run_once(settings)  # Nothing starts before it is confirmed.
    confirm(browser, page)
    assert worker.run_once(settings)
    done = job()
    assert (done.status, done.requested_by) == ("succeeded", "anna")
    assert done.confirmed_at <= done.started_at <= done.finished_at
    assert not locks()
    assert "Test the connection" in browser.get(f"{page}/playbook").text
    assert "changed: [mock-db01]" in browser.get(f"{page}/output").text
    assert "ping.yml" in browser.get("/jobs").text
    assert page in browser.get(f"/nodes/{node_id()}").text
    with transaction() as session:
        event = session.scalars(select(AuditEvent).where(AuditEvent.action == "run confirmed"))
        assert "real run) on mock-db01, " in event.one().detail
        # The dashboard is refreshed after a real run.
        assert session.scalar(select(func.count()).where(Job.kind == "collect")) == 1


def node_id(name="mock-web01"):
    with transaction() as session:
        return session.scalar(select(Node.id).where(Node.name == name))


def test_nothing_or_unknown_servers_are_refused(servers, log_in_as):
    browser = log_in_as(Role.OPERATOR)
    url = "/playbooks/ping.yml"
    assert browser.submit(url, mode="real").status_code == 400
    assert browser.submit(url, host=["mock-web01"]).status_code == 400
    assert browser.submit(url, mode="real", host=["all"]).status_code == 400
    assert (
        browser.submit(url, mode="real", host=["mock-web01", "--extra-vars=x"]).status_code == 400
    )
    assert browser.submit(url, mode="real", group=["nope"]).status_code == 400
    for name in ("bootstrap.yml", "collect.yml", "..%2fansible.cfg"):
        run = browser.submit(f"/playbooks/{name}", mode="real", host=["mock-web01"])
        assert run.status_code in (400, 404)
    with transaction() as session:
        assert not session.scalar(select(func.count()).where(Job.kind == "playbook"))


def test_worker_refuses_hidden_playbooks_itself(servers, settings):
    with transaction() as session:
        session.add(
            Job(kind="playbook", status="requested", playbook="bootstrap.yml",
                selection={"groups": [], "hosts": ["mock-web01"]})
        )  # fmt: skip
    worker.prepare_once(settings)
    assert job(1).status == "failed" and "no longer in the repository" in job(1).error


def test_confirmation_rules(servers, settings, log_in_as):
    anna, bo = log_in_as(Role.OPERATOR, "anna"), log_in_as(Role.ADMIN, "bo")
    page = request_run(anna, settings, host=["mock-web01"])
    good = {"hosts": "mock-web01", "checked": "true"}
    assert bo.submit(f"{page}/confirm", **good).status_code == 403
    assert anna.submit(f"{page}/confirm", hosts="mock-web01").status_code == 400
    wrong = {**good, "hosts": "mock-web01,mock-web02"}
    assert anna.submit(f"{page}/confirm", **wrong).status_code == 409
    assert job(1).status == "ready"
    assert anna.submit(f"{page}/confirm", **good).status_code == 303
    assert anna.submit(f"{page}/confirm", **good).status_code == 409  # Only once.


def test_confirmation_expires(servers, settings, log_in_as):
    anna = log_in_as(Role.OPERATOR)
    page = request_run(anna, settings, host=["mock-web01"])
    with transaction() as session:
        session.execute(text("UPDATE jobs SET created_at = created_at - interval '16 minutes'"))
    form = {"hosts": "mock-web01", "checked": "true"}
    assert anna.submit(f"{page}/confirm", **form).status_code == 409
    with transaction() as session:
        jobs.clean_up(session, 90)
    assert job(1).status == "expired"


# --- Locks -----------------------------------------------------------------------


def queue(session, *names, check_mode=False):
    new = Job(kind="playbook", status="queued", playbook="ping.yml", check_mode=check_mode,
              confirmed_at=now(), requested_by="anna")  # fmt: skip
    session.add(new)
    session.flush()
    for node in session.scalars(select(Node).where(Node.name.in_(names))):
        session.add(JobHost(job_id=new.id, node_id=node.id, status="planned"))
    return new.id


def claim():
    with transaction() as session:
        found = jobs.claim_run(session)
        return found and found.id


def test_runs_on_the_same_server_wait_and_keep_their_order(servers):
    with transaction() as session:
        first = queue(session, "mock-web01", "mock-web02")
        second = queue(session, "mock-web02", "mock-web03")
        third = queue(session, "mock-web03")
        other = queue(session, "mock-db01", check_mode=True)
    assert claim() == first
    # The third must not overtake the second on web03, but the other is free to go.
    assert claim() == other
    assert claim() is None
    with transaction() as session:
        jobs.finish(session, first)
    assert claim() == second
    assert claim() is None
    with transaction() as session:
        jobs.finish(session, second)
    assert claim() == third


def test_database_refuses_two_locks_on_one_server(servers):
    with transaction() as session:
        first, second = queue(session, "mock-web01"), queue(session, "mock-web01")
    with pytest.raises(IntegrityError), transaction() as session:
        session.add(HostLock(node_id=node_id(), job_id=first))
        session.flush()
        session.execute(
            text("INSERT INTO host_locks VALUES (:node, :job, now())"),
            {"node": node_id(), "job": second},
        )


def test_many_workers_never_share_a_server(servers):
    with transaction() as session:
        ids = [queue(session, "mock-web01", f"mock-web0{n % 4 + 2}") for n in range(8)]
    running, seen, problems = set(), [], []

    def work():
        while len(seen) < len(ids) and not problems:
            job_id = claim()
            if job_id is None:
                time.sleep(0.01)
                continue
            running.add(job_id)
            if len(running) > 1:
                problems.append(set(running))
            time.sleep(0.02)
            running.discard(job_id)
            seen.append(job_id)
            with transaction() as session:
                jobs.finish(session, job_id)

    threads = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in threads]
    [t.join(20) for t in threads]
    assert not problems and seen == ids


def test_waiting_run_says_what_it_waits_for(servers, log_in_as):
    with transaction() as session:
        first, second = queue(session, "mock-web01"), queue(session, "mock-web01")
    claim()
    html = log_in_as(Role.VIEWER).get(f"/jobs/{second}").text
    assert f'Waiting for mock-web01 (<a href="/jobs/{first}">' in html


# --- Interrupted and stopped runs ------------------------------------------------


def test_interrupted_real_run_keeps_its_locks_until_an_admin_unlocks(servers, log_in_as):
    with transaction() as session:
        real = queue(session, "mock-web01")
        check = queue(session, "mock-web02", check_mode=True)
    claim(), claim()
    with transaction() as session:
        jobs.recover(session)
    assert job(real).status == job(check).status == "interrupted"
    assert locks() == {"mock-web01"}

    operator, admin = log_in_as(Role.OPERATOR), log_in_as(Role.ADMIN)
    assert "ask an admin" in operator.get(f"/jobs/{real}").text
    assert operator.submit(f"/jobs/{real}/release").status_code == 403
    assert admin.submit(f"/jobs/{real}/release").status_code == 303
    assert not locks()


def test_a_running_job_cannot_be_unlocked(servers, log_in_as):
    with transaction() as session:
        running = queue(session, "mock-web01")
    claim()
    assert log_in_as(Role.ADMIN).submit(f"/jobs/{running}/release").status_code == 409
    assert locks() == {"mock-web01"}


def test_cancel_before_and_during_a_run(servers, settings, log_in_as, monkeypatch):
    anna = log_in_as(Role.OPERATOR, "anna")
    page = request_run(anna, settings, host=["mock-web01"])
    anna.submit(f"{page}/cancel")
    assert job(1).status == "cancelled"
    assert anna.submit(f"{page}/confirm", hosts="mock-web01", checked="true").status_code == 409

    page = request_run(anna, settings, host=["mock-web01"])
    confirm(anna, page)
    monkeypatch.setattr(mock, "MOCK_DELAY", 0.5)
    thread = threading.Thread(target=worker.run_once, args=(settings,))
    thread.start()
    time.sleep(0.3)
    assert locks() == {"mock-web01"}
    anna.submit(f"{page}/cancel")
    thread.join(10)
    stopped = job(2)
    assert (stopped.status, stopped.cancelled_by) == ("cancelled", "anna")
    assert not locks()
    assert "some changes may already have been made" in anna.get(page).text


def test_stopping_the_worker_interrupts_a_real_run(servers, settings):
    with transaction() as session:
        run = queue(session, "mock-web01")
        session.get(Job, run).digest = folder_digest_of(settings)
    worker.stop.set()
    worker.run_once(settings)
    assert job(run).status == "interrupted" and locks() == {"mock-web01"}


def folder_digest_of(settings):
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as folder:
        return snapshot(settings.ansible_dir, Path(folder) / "copy")


def test_crash_during_a_real_run_keeps_the_locks(servers, settings, monkeypatch):
    def crash(*_):
        raise ValueError("secret")

    with transaction() as session:
        run = queue(session, "mock-web01")
        session.get(Job, run).digest = folder_digest_of(settings)
    monkeypatch.setattr(worker, "mock_run", crash)
    worker.run_once(settings)
    assert job(run).status == "interrupted" and "secret" not in job(run).error
    assert locks() == {"mock-web01"}


def test_database_outage_does_not_stop_a_playbook(servers, monkeypatch):
    with transaction() as session:
        run = queue(session, "mock-web01")
    out = worker.Output(run)
    out.add("line 1")

    def gone():
        raise OperationalError("x", {}, Exception())

    with monkeypatch.context() as patch:
        patch.setattr(worker, "transaction", gone)
        assert out.poll() is False
    out.saved_at = 0
    out.poll()
    assert output(run) == "line 1\n"


# --- Real Ansible, on this machine only -------------------------------------------


@pytest.fixture
def repo(live):
    """A live repository with three "servers" that are all this machine."""
    settings = live(INVENTORY)
    folder = settings.ansible_dir / "playbooks"
    folder.unlink()
    folder.mkdir()
    with transaction() as session:
        session.execute(text("SELECT 1"))
    return settings


def add_playbook(settings, body, name="test.yml"):
    (settings.ansible_dir / "playbooks" / name).write_text(body)
    from app.catalog import read_catalog, sync_catalog
    from app.results import sync_inventory
    from app.runner import read_inventory

    with transaction() as session:
        sync_catalog(session, read_catalog(settings.ansible_dir))
        sync_inventory(session, read_inventory(settings))


TOUCH = """
- name: Touch a file
  hosts: web
  gather_facts: false
  tasks:
    - ansible.builtin.copy:
        content: "hello"
        dest: "{path}/{{{{ inventory_hostname }}}}"
        mode: "0600"
"""


def test_check_mode_changes_nothing_and_a_real_run_does(repo, log_in_as, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    add_playbook(repo, TOUCH.format(path=out))
    anna = log_in_as(Role.OPERATOR)
    # db1 was ticked, but the playbook only runs on "web". web2 was not ticked.
    for number, mode in enumerate(("check", "real"), start=1):
        page = request_run(anna, repo, "test.yml", mode, host=["web1", "db1"])
        assert shown_hosts(anna, page) == "web1"
        confirm(anna, page)
        worker.run_once(repo)
        assert job(number).status == "succeeded", (job(number).error, output(number))
        assert "changed: [web1]" in output(number) and "web2" not in output(number)
        assert [f.name for f in out.iterdir()] == ([] if mode == "check" else ["web1"])


def test_changed_files_stop_the_run(repo, log_in_as, tmp_path):
    add_playbook(repo, TOUCH.format(path=tmp_path))
    anna = log_in_as(Role.OPERATOR)
    page = request_run(anna, repo, "test.yml", group=["web"])
    confirm(anna, page)
    add_playbook(repo, TOUCH.format(path=tmp_path) + "# changed\n")
    worker.run_once(repo)
    assert job().status == "failed" and "Nothing was run" in job().error
    assert not (tmp_path / "web1").exists() and not output() and not locks()


def test_failure_is_reported_per_server_and_secrets_are_masked(repo, log_in_as):
    repo.vault_password_file.write_text("hunter2-vault\n")
    add_playbook(
        repo,
        """
- hosts: all
  gather_facts: false
  tasks:
    - ansible.builtin.debug: {msg: "password hunter2-vault"}
    - ansible.builtin.fail: {msg: "broken"}
      when: inventory_hostname == "web2"
""",
    )
    anna = log_in_as(Role.OPERATOR)
    page = request_run(anna, repo, "test.yml", group=["web"])
    confirm(anna, page)
    worker.run_once(repo)
    assert job().status == "failed"
    with transaction() as session:
        rows = session.execute(select(Node.name, JobHost.status).join(JobHost)).all()
    assert dict(map(tuple, rows)) == {"web1": "ok", "web2": "failed"}
    assert "broken" in output() and "********" in output() and "hunter2" not in output()


def test_stop_ends_a_real_ansible_run(repo, log_in_as, tmp_path):
    add_playbook(
        repo,
        f"""
- hosts: all
  gather_facts: false
  tasks:
    - ansible.builtin.pause: {{seconds: 30}}
    - ansible.builtin.file: {{path: "{tmp_path}/late", state: touch}}
""",
    )
    anna = log_in_as(Role.OPERATOR)
    page = request_run(anna, repo, "test.yml", host=["web1"])
    confirm(anna, page)
    thread = threading.Thread(target=worker.run_once, args=(repo,))
    start = time.monotonic()
    thread.start()
    while "TASK" not in output() and time.monotonic() - start < 15:
        time.sleep(0.2)
    assert "TASK" in output()  # Output is saved while the playbook still runs.
    anna.submit(f"{page}/cancel")
    thread.join(20)
    assert job().status == "cancelled" and time.monotonic() - start < 25
    assert not (tmp_path / "late").exists()


def test_playbook_that_matches_no_server(repo, log_in_as):
    add_playbook(repo, "- hosts: db\n  tasks: []\n")
    page = request_run(log_in_as(Role.OPERATOR), repo, "test.yml", group=["web"])
    assert job().status == "failed" and "matches none" in job().error
    assert page == "/jobs/1"


def test_empty_or_strange_host_lists_never_reach_ansible(repo):
    add_playbook(repo, "- hosts: all\n  tasks: []\n")
    for hosts in ([], ["all,web1"], ["!web1"], ["-e"], ["web*"], ["@file"]):
        with pytest.raises(RunFailed):
            list_target_hosts(repo, "test.yml", hosts)


# --- Reading playbooks -------------------------------------------------------------


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "playbooks").mkdir()
    (tmp_path / "roles/base/tasks").mkdir(parents=True)
    return tmp_path


def describe(folder, content):
    path = folder / "playbooks/x.yml"
    path.write_text(content)
    return read_playbook(path)


def test_check_mode_warnings_follow_roles_and_includes(folder):
    (folder / "roles/base/tasks/main.yml").write_text("- command: id\n  check_mode: false\n")
    (folder / "playbooks/more.yml").write_text("- command: id\n  check_mode: no\n")
    assert not describe(folder, "- hosts: all\n  tasks: [{command: id}]\n").warnings
    for body in (
        "roles: [base]",
        "roles: [{role: base}]",
        "tasks: [{ansible.builtin.include_role: {name: base}}]",
        "tasks: [{ansible.builtin.import_tasks: more.yml}]",
        "tasks: [{block: [{command: id, check_mode: false}]}]",
    ):
        warnings = describe(folder, f"- hosts: all\n  {body}\n").warnings
        assert len(warnings) == 1 and "even in check mode" in warnings[0], body
    unknown = describe(folder, '- hosts: all\n  tasks: [{include_tasks: "{{ x }}.yml"}]\n')
    assert "could not be examined" in unknown.warnings[0]


def test_playbook_descriptions(folder):
    entry = describe(folder, "---\n# One line.\n# Two.\n- name: Do it\n  hosts: [a, b]\n")
    assert (entry.title, entry.description, entry.hosts) == ("Do it", "One line. Two.", "a, b")
    assert describe(folder, "# webgui: hidden\n- hosts: all\n") is None
    assert describe(folder, "- hosts: all\n  vars_prompt: [{name: x}]\n").problem
    assert describe(folder, "a: b\n").problem and describe(folder, "- [oops").problem
    vault = "- hosts: all\n  vars: {x: !vault '$ANSIBLE_VAULT;1.1'}\n"
    assert describe(folder, vault).problem is None


def test_digest_covers_names_and_content(folder):
    file = folder / "playbooks/a.yml"
    file.write_text("x")
    before = folder_digest(folder)
    (folder / "playbooks/__pycache__").mkdir()
    assert folder_digest(folder) == before
    file.rename(folder / "playbooks/b.yml")
    assert folder_digest(folder) != before


def test_output_parsing(settings):
    listing = "\nplaybook: x\n\n  play #1 (all): P\tTAGS: []\n    pattern: ['all']\n"
    listing += "    hosts (2):\n      a\n      b.example\n\n  play #2 (z): Q\n    hosts (0):\n"
    assert parse_list_hosts(listing) == {"a", "b.example"}
    assert clean_output("\x1b[0;32mok\x1b[0m\r\n\0", settings) == "ok\n"


def test_status_labels_cover_every_status():
    from app.web import STATUS_LABELS

    assert set(STATUS_LABELS) == set(JobStatus)

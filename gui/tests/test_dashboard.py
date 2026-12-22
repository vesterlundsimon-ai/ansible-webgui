import dataclasses
import re

import pytest
from sqlalchemy import select, text

from app import scheduler, worker
from app.db import transaction
from app.jobs import claim_check, enqueue, finish, recover
from app.models import Job, JobKind, JobStatus, Node, Role
from app.results import HostResult, sort_advisories, store_results, sync_inventory


@pytest.fixture
def mock_servers(settings):
    scheduler.tick()
    while worker.check_once(settings):
        pass


def names(html):
    """The servers on the board or in the table, in order."""
    return re.findall(r'class="name"[^>]*>([^<]+)<', html)


def columns(html):
    """The servers in each column of the board."""
    sections = re.findall(r'<section class="column .*?</section>', html, re.S)
    return {re.search(r"</span> ([^<]+)</h2>", s)[1]: names(s) for s in sections}


def detail(html):
    return re.search(r'aria-label="Details of ([^"]+)"', html)[1]


def status(**changes):
    return {
        "os": {"name": "Rocky Linux", "version": "9.5"},
        "kernel": "5.14",
        "updates": [],
        "advisories": [],
        "updates_error": None,
        "repo_warnings": [],
        "newest_advisory": None,
        "reboot_reasons": [],
        **changes,
    }


def advisory(severity, number=1):
    return {
        "id": f"RLSA-{number}", "severity": severity, "title": "t", "issued": None,
        "cves": [f"CVE-2099-{number}"], "packages": [],
    }  # fmt: skip


UPDATE = {"name": "p", "arch": "noarch", "version": "2", "installed": "1", "repo": "r"}


def store(results, kind=JobKind.COLLECT):
    with transaction() as session:
        sync_inventory(session, {r.host: ["g"] for r in results})
        enqueue(session, kind)
        job = claim_check(session)
        store_results(session, job.id, kind, results)
        finish(session, job.id)


def test_all_mock_servers_are_shown(mock_servers, log_in_as):
    html = log_in_as(Role.VIEWER).get("/?layout=table").text
    assert len(names(html)) == 26
    assert "Mock data" in html
    order = re.findall(r"sev-(\w+)", html)
    rank = {"critical": 0, "important": 1, "moderate": 2, "low": 3}
    assert order == sorted(order, key=rank.get) and {"critical", "low"} <= set(order)


def test_board_puts_every_server_in_one_column(mock_servers, log_in_as):
    board = columns(log_in_as(Role.VIEWER).get("/").text)
    assert list(board) == [
        "Critical", "Important", "Moderate or low", "Not known", "No security updates",
    ]  # fmt: skip
    assert [len(servers) for servers in board.values()] == [5, 4, 9, 4, 4]
    assert "mock-app05" in board["Not known"]


def test_board_shows_the_details_of_the_chosen_server(mock_servers, log_in_as):
    browser = log_in_as(Role.OPERATOR)
    page = browser.get("/").text
    # The worst server until someone chooses, and that isn't kept as a choice.
    assert detail(page) == columns(page)["Critical"][0] and 'type="hidden" form=' not in page
    chosen = re.search(r'id="server-(\d+)"[^>]*>\s*<strong class="name">mock-web01<', page)[1]
    page = browser.get(f"/?selected={chosen}").text
    assert detail(page) == "mock-web01" and f'name="selected" value="{chosen}">' in page
    assert f"/nodes/{chosen}" in page and "/patch?host=mock-web01" in page
    # A filter that hides the chosen server also hides its details.
    assert detail(browser.get(f"/?selected={chosen}&group=database").text) != "mock-web01"
    assert detail(browser.get("/?selected=x").text)
    viewer = log_in_as(Role.VIEWER).get("/").text
    assert "All details" in viewer and "/patch" not in viewer


def test_filters(mock_servers, log_in_as):
    browser = log_in_as(Role.VIEWER)
    rhel = names(browser.get("/?group=rhel8&sort=name&layout=table").text)
    assert rhel == sorted(rhel) and len(rhel) == 6
    assert names(browser.get("/?search=WEB01").text) == ["mock-web01"]
    attention = names(browser.get("/?attention=true").text)
    assert "mock-app05" in attention and "mock-web02" not in attention
    assert "No servers match" in browser.get("/?search=nothing").text


def test_htmx_gets_only_the_table_except_on_back(mock_servers, log_in_as):
    browser = log_in_as(Role.VIEWER)
    assert "<html" not in browser.get("/", headers={"hx-request": "true"}).text
    back = {"hx-request": "true", "hx-history-restore-request": "true"}
    assert "<html" in browser.get("/", headers=back).text


def test_node_page(mock_servers, log_in_as):
    browser = log_in_as(Role.VIEWER)
    with transaction() as session:
        node_id = session.scalar(select(Node.id).where(Node.worst_severity == "critical").limit(1))
    html = browser.get(f"/nodes/{node_id}").text
    assert "CVE-2099-" in html and "Status check" in html and "Schedule" in html
    assert browser.get("/nodes/9999").status_code == 404


def test_severity_list_is_grouped_with_the_worst_first(log_in_as):
    advisories = [
        {"id": f"RLSA-{n}", "severity": severity, "title": f"{severity.capitalize()}: <b>{n}"}
        for n, severity in enumerate(["low", "none", "important", "critical", "important"])
    ]
    with transaction() as session:
        session.add(Node(name="web01", security_advisories=5, worst_severity="critical"))
    with transaction() as session:
        node = session.scalars(select(Node)).one()
        node.advisories = sort_advisories(advisories)
    html = log_in_as(Role.VIEWER).get("/nodes/1/severity").text
    levels = re.findall(r"</span>|>(Critical|Important|Low|Not rated)</span>(\d)", html)
    assert [level for level in levels if level[0]] == [
        ("Critical", "1"), ("Important", "2"), ("Low", "1"), ("Not rated", "1"),
    ]  # fmt: skip
    assert "<b>" not in html and "&lt;b&gt;2" in html


def test_unknown_is_never_shown_as_up_to_date(log_in_as):
    broken = status(updates=None, advisories=None, updates_error="No repositories")
    store(
        [
            HostResult("patched", "ok", status=status()),
            HostResult("unregistered", "ok", status=broken),
            HostResult("low", "ok", status=status(updates=[UPDATE], advisories=[advisory("low")])),
        ]
    )
    browser = log_in_as(Role.VIEWER)
    assert names(browser.get("/?layout=table").text) == ["unregistered", "low", "patched"]
    assert names(browser.get("/?sort=updates&layout=table").text) == [
        "unregistered", "low", "patched",
    ]  # fmt: skip
    assert columns(browser.get("/").text) == {
        "Moderate or low": ["low"],
        "Not known": ["unregistered"],
        "No security updates": ["patched"],
    }
    with transaction() as session:
        node = session.scalars(select(Node).where(Node.name == "unregistered")).one()
        assert node.pending_updates is None and node.security_advisories is None
        node_id = node.id
    html = browser.get(f"/nodes/{node_id}").text
    assert "No repositories" in html and "up to date" not in html


def test_offline_server_keeps_its_last_known_data(log_in_as):
    store([HostResult("web", "ok", status=status(updates=[UPDATE]))])
    store([HostResult("web", "unreachable", "Connection timed out")])
    with transaction() as session:
        node = session.scalars(select(Node)).one()
        assert (node.online, node.pending_updates) == (False, 1)
        assert node.check_error == "Connection timed out"
        assert node.last_check_at < node.online_checked_at


def test_failed_check_still_means_online():
    store([HostResult("web", "failed", "Missing sudo password")])
    with transaction() as session:
        node = session.scalars(select(Node)).one()
        assert node.online is True and node.last_check_at is None


def test_ping_changes_only_online_status():
    store([HostResult("web", "ok", status=status(updates=[UPDATE]))])
    store([HostResult("web", "ok")], JobKind.PING)
    with transaction() as session:
        node = session.scalars(select(Node)).one()
        assert node.pending_updates == 1 and node.check_error is None


def test_removed_server_is_hidden(log_in_as):
    store([HostResult("a", "ok", status=status()), HostResult("b", "ok", status=status())])
    store([HostResult("a", "ok", status=status())])
    assert names(log_in_as(Role.VIEWER).get("/?layout=table").text) == ["a"]


def test_text_from_servers_is_escaped(log_in_as):
    evil = "<script>alert(1)</script>"
    store([HostResult("web", "ok", status=status(kernel=evil, updates_error=evil))])
    browser = log_in_as(Role.VIEWER)
    assert evil not in browser.get("/").text + browser.get("/nodes/1").text


def test_only_one_open_job_per_kind():
    with transaction() as session:
        assert enqueue(session, JobKind.COLLECT, "anna")
        assert not enqueue(session, JobKind.COLLECT)
        assert enqueue(session, JobKind.PING)


def test_scheduler_waits_for_the_interval():
    scheduler.tick()
    with transaction() as session:
        session.execute(text("UPDATE jobs SET status = 'succeeded', finished_at = now()"))
    scheduler.tick()
    count = text("SELECT count(*) FROM jobs")
    with transaction() as session:
        assert session.scalar(count) == 2
        session.execute(text("UPDATE jobs SET created_at = created_at - interval '6 minutes'"))
    scheduler.tick()
    with transaction() as session:
        assert session.scalar(count) == 3  # Only the online check is due again.


def test_switching_from_mock_to_live_does_not_wait_for_the_interval(
    mock_servers, settings, monkeypatch, log_in_as
):
    live = dataclasses.replace(settings, mock_data=False)
    monkeypatch.setattr(worker, "read_inventory", lambda _: {"real01": ["rocky9"]})
    monkeypatch.setattr(
        worker, "run_check", lambda *_, **__: [HostResult("real01", "ok", status=status())]
    )
    scheduler.start()
    while worker.check_once(live):
        pass
    assert names(log_in_as(Role.VIEWER).get("/").text) == ["real01"]
    with transaction() as session:
        assert session.scalar(select(Node.last_check_at).where(Node.name == "real01"))


def test_new_server_gets_a_full_check_after_the_next_ping(settings, monkeypatch):
    monkeypatch.setattr(worker, "read_inventory", lambda _: {"mock-app05": [], "mock-web01": []})
    kinds = select(Job.kind).order_by(Job.id)
    with transaction() as session:
        enqueue(session, JobKind.PING)
    while worker.check_once(settings):
        pass
    with transaction() as session:
        assert session.scalars(kinds).all() == ["ping", "collect"]
        # An offline server has been tried too, so it doesn't cause a check every time.
        enqueue(session, JobKind.PING)
    while worker.check_once(settings):
        pass
    with transaction() as session:
        assert session.scalars(kinds).all() == ["ping", "collect", "ping"]


def test_old_jobs_and_sessions_are_removed(log_in_as):
    log_in_as(Role.VIEWER)
    store([HostResult("web", "ok", status=status())])
    with transaction() as session:
        session.execute(text("UPDATE jobs SET finished_at = now() - interval '91 days'"))
        session.execute(text("UPDATE sessions SET expires_at = now()"))
    scheduler.tick()
    with transaction() as session:
        assert session.scalar(text("SELECT count(*) FROM job_hosts")) == 0
        assert session.scalar(text("SELECT count(*) FROM sessions")) == 0


def test_job_left_by_a_crashed_worker_is_marked():
    with transaction() as session:
        enqueue(session, JobKind.COLLECT)
        claim_check(session)
    with transaction() as session:
        recover(session)
    with transaction() as session:
        assert session.scalars(select(Job)).one().status == JobStatus.INTERRUPTED
        assert enqueue(session, JobKind.COLLECT)


def test_crash_message_does_not_leak(settings, monkeypatch, log_in_as):
    def crash(*_):
        raise ValueError("vault password is hunter2")

    monkeypatch.setattr(worker, "check_servers", crash)
    with transaction() as session:
        enqueue(session, JobKind.COLLECT)
    worker.check_once(settings)
    html = log_in_as(Role.VIEWER).get("/").text
    assert "Internal error (ValueError)" in html and "hunter2" not in html


def test_warning_when_checks_stop(mock_servers, log_in_as):
    browser = log_in_as(Role.VIEWER)
    assert "Checks have stopped" not in browser.get("/").text
    with transaction() as session:
        session.execute(text("UPDATE jobs SET finished_at = now() - interval '1 hour'"))
    assert "Checks have stopped" in browser.get("/").text

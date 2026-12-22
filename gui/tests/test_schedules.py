"""Patching at a chosen time, once or repeatedly."""

from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import select, text
from test_patching import ask, statuses
from test_runs import fast, job, locks, output, servers, shown_hosts  # noqa: F401

from app import patching, schedules, worker
from app.config import get_settings
from app.db import transaction
from app.models import Job, Role, Schedule, now

BERLIN = ZoneInfo("Europe/Berlin")
FORM = {
    "name": "Test servers", "first_date": "2026-01-06", "start_time": "02:00",
    "every_weeks": "2", "window": "4", "updates": "all", "reboot": "needed", "size": "2",
    "first": "", "hold_release": "true",
}  # fmt: skip


def execute(statement):
    with transaction() as session:
        session.execute(text(statement))


def tick():
    with transaction() as session:
        schedules.run_due(session, get_settings().timezone)


def local(value):
    return value.astimezone(BERLIN).strftime("%Y-%m-%d %H:%M")


# --- Times ------------------------------------------------------------------------


def test_every_second_tuesday_at_two_also_when_the_clock_changes():
    first, moments = date(2026, 3, 17), []
    after = datetime(2026, 3, 1, tzinfo=UTC)
    for _ in range(3):
        after = schedules.next_time(first, "02:00", 2, BERLIN, after)
        moments.append(after)
    assert [local(m) for m in moments] == [
        "2026-03-17 02:00", "2026-03-31 02:00", "2026-04-14 02:00",
    ]  # fmt: skip
    assert moments[0].hour == 1 and moments[1].hour == 0


def test_a_schedule_keeps_its_rhythm_after_a_long_time():
    first = date(2026, 1, 6)
    moment = schedules.next_time(first, "02:00", 2, BERLIN, datetime(2027, 5, 5, tzinfo=UTC))
    day = moment.astimezone(BERLIN).date()
    assert (day - first).days % 14 == 0 and day == date(2027, 5, 11)


def test_a_time_in_the_missing_hour_moves_instead_of_failing():
    after = datetime(2026, 3, 28, 12, tzinfo=UTC)
    moment = schedules.next_time(date(2026, 3, 29), "02:30", 1, BERLIN, after)
    assert local(moment) == "2026-03-29 03:30"


def test_start_time_is_local_and_limited(monkeypatch):
    monkeypatch.setattr(schedules, "now", lambda: datetime(2026, 3, 27, 12, tzinfo=UTC))
    start = schedules.parse_start("2026-03-28T02:00", BERLIN)
    assert start == datetime(2026, 3, 28, 1, tzinfo=UTC)
    for bad in ("", "x", "2026-03-27T12:30", "2026-03-29T02:30", "2026-05-01T02:00"):
        with pytest.raises(ValueError):
            schedules.parse_start(bad, BERLIN)


# --- Once ---------------------------------------------------------------------------


def plan_once(browser, settings, **changes):
    page = ask(browser, settings, host=["mock-web01", "mock-web03"])
    zone = get_settings().timezone
    start = (now() + timedelta(hours=2)).astimezone(zone).strftime("%Y-%m-%dT%H:%M")
    form = {"hosts": shown_hosts(browser, page), "checked": "true", "when": "later",
            "start": start, "window": "2", **changes}  # fmt: skip
    return page, browser.submit(f"{page}/confirm", **form)


def test_a_planned_run_waits_for_its_time(servers, settings, log_in_as):  # noqa: F811
    anna = log_in_as(Role.OPERATOR, "anna")
    page, response = plan_once(anna, settings)
    assert response.status_code == 303
    assert not worker.run_once(settings) and not locks()
    assert "Planned for" in anna.get(page).text and page in anna.get("/schedules").text

    # Until then, other runs on the same servers can go ahead.
    other = ask(anna, settings, host=["mock-web01"])
    anna.submit(f"{other}/confirm", hosts="mock-web01", checked="true")
    assert worker.run_once(settings) and job(2).status == "succeeded"

    execute("UPDATE jobs SET start_at = now() - interval '1 minute' WHERE id = 1")
    assert worker.run_once(settings) and job(1).status == "succeeded"


def test_a_time_chosen_before_the_preview_only_fills_in_the_confirmation(
    servers,  # noqa: F811
    settings,
    log_in_as,
):
    anna = log_in_as(Role.OPERATOR, "anna")
    assert 'name="start" value=""' in anna.get("/patch").text
    zone = get_settings().timezone
    start = (now() + timedelta(hours=2)).astimezone(zone).strftime("%Y-%m-%dT%H:%M")
    later = {"host": ["mock-web01"], "when": "later", "window": "6"}
    page = ask(anna, settings, start=start, **later)
    html = anna.get(page).text
    assert f'name="start" value="{start}"' in html and 'value="later" checked' in html
    assert '<option value="6" selected>' in html
    # Without a confirmation, it is neither planned nor run.
    assert job().status == "ready" and job().start_at is None
    assert not worker.run_once(settings) and "Nothing is planned" in anna.get("/schedules").text
    # The confirmation decides, so it can still be changed there.
    anna.submit(f"{page}/confirm", hosts="mock-web01", checked="true", when="now", start=start)
    assert job().start_at is None and worker.run_once(settings)


def test_a_planned_run_can_be_cancelled(servers, settings, log_in_as):  # noqa: F811
    anna = log_in_as(Role.OPERATOR, "anna")
    page, _ = plan_once(anna, settings)
    anna.submit(f"{page}/cancel")
    execute("UPDATE jobs SET start_at = now() - interval '1 minute'")
    assert job().status == "cancelled" and not worker.run_once(settings)


def test_bad_times_are_refused(servers, settings, log_in_as):  # noqa: F811
    anna = log_in_as(Role.OPERATOR, "anna")
    for bad in ({"start": ""}, {"start": "2020-01-01T02:00"}, {"window": "99"}):
        assert plan_once(anna, settings, **bad)[1].status_code == 400
        form = {**FORM, "when": "later", "start": "2020-01-01T02:00", "window": "2", **bad}
        assert anna.submit("/patch", **form).status_code == 400
    assert not worker.run_once(settings)


def test_nothing_runs_after_the_end_time(servers, settings, log_in_as):  # noqa: F811
    plan_once(log_in_as(Role.OPERATOR, "anna"), settings)
    execute("UPDATE jobs SET start_at = now() - interval '3 hours', end_at = now()")
    assert not worker.run_once(settings)
    assert job().status == "failed" and "Nothing was run" in job().error
    assert set(statuses().values()) == {"skipped"} and not locks()


def test_no_new_batch_after_the_end_time(servers, settings, log_in_as, monkeypatch):  # noqa: F811
    plan_once(log_in_as(Role.OPERATOR, "anna"), settings)
    execute("UPDATE jobs SET start_at = now() - interval '1 minute'")
    original = worker.finish_batch

    def finish_late(session, job_id, result):
        original(session, job_id, result)
        monkeypatch.setattr(worker, "now", lambda: now() + timedelta(hours=9))

    monkeypatch.setattr(worker, "finish_batch", finish_late)
    worker.run_once(settings)
    assert job().status == "cancelled" and "end time" in job().error and not locks()
    assert statuses() == {"mock-web01": "changed", "mock-web03": "skipped"}


# --- Repeating ----------------------------------------------------------------------


def create(admin, **changes):
    response = admin.submit("/schedules/new", **{**FORM, "host": ["mock-web01"], **changes})
    assert response.status_code == 303, response.text
    return response.headers["location"]


def approve(admin, page, hosts="mock-web01"):
    response = admin.submit(f"{page}/approve", hosts=hosts, checked="true")
    assert response.status_code == 303, response.text


def make_due(minutes=1):
    execute(f"UPDATE schedules SET next_at = now() - interval '{minutes} minutes'")  # noqa: S608


def schedule():
    with transaction() as session:
        found = session.scalars(select(Schedule)).one()
        session.expunge(found)
        return found


def job_count():
    with transaction() as session:
        return len(session.scalars(select(Job.id).where(Job.kind == "playbook")).all())


@pytest.fixture
def admin(servers, log_in_as):  # noqa: F811
    return log_in_as(Role.ADMIN, "bo")


def test_nothing_happens_before_approval(admin):
    page = create(admin, group=["database"])
    assert "Not approved yet" in admin.get(page).text
    make_due()
    tick()
    assert not job_count()
    everything = ",".join(schedule().hosts)
    assert len(schedule().hosts) == 6  # Groups become exact names.
    for form in ({"hosts": everything}, {"hosts": "mock-web01", "checked": "true"}):
        assert admin.submit(f"{page}/approve", **form).status_code in (400, 409)
    assert not schedule().enabled


def test_bad_schedules_are_refused(admin):
    for bad in (
        {"name": " "}, {"start_time": "25:00"}, {"first_date": "x"}, {"every_weeks": "3"},
        {"window": "24"}, {"host": []}, {"host": ["all"]}, {"first": "mock-web03"},
        {"updates": "x"}, {"size": "4"},
    ):  # fmt: skip
        form = {**FORM, "host": ["mock-web01"], **bad}
        assert admin.submit("/schedules/new", **form).status_code == 400, bad


def test_a_due_schedule_runs_by_itself(admin, settings):
    page = create(admin)
    approve(admin, page)
    tick()
    assert not job_count()
    make_due()
    tick()
    tick()
    assert job_count() == 1 and schedule().next_at > now()
    worker.prepare_once(settings)
    assert job().status == "queued"
    worker.run_once(settings)
    assert job().status == "succeeded" and "/jobs/1" in admin.get(page).text
    tick()
    assert schedule().enabled


def test_a_failed_run_pauses_the_schedule_until_someone_resumes_it(admin, settings):
    page = create(admin, host=["mock-app04"])
    approve(admin, page, "mock-app04")
    make_due()
    tick()
    worker.prepare_once(settings)
    worker.run_once(settings)
    assert job().status == "failed"
    make_due()
    tick()
    assert not schedule().enabled and "Job 1" in schedule().pause_reason and job_count() == 1
    approve(admin, page, "mock-app04")
    tick()
    assert schedule().enabled


def test_missed_time_is_skipped(admin):
    approve(admin, create(admin))
    make_due(minutes=5 * 60)  # The window is 4 hours.
    tick()
    assert not job_count() and schedule().enabled and schedule().next_at > now()


@pytest.mark.parametrize("change", ["active = false", "role = 'operator'"])
def test_schedule_stops_when_its_approver_is_no_longer_an_admin(admin, change):
    approve(admin, create(admin))
    execute(f"UPDATE users SET {change}")  # noqa: S608
    make_due()
    tick()
    assert not job_count() and "no longer an admin" in schedule().pause_reason


def test_pause_and_delete(admin, log_in_as):
    page = create(admin)
    approve(admin, page)
    log_in_as(Role.OPERATOR, "anna").submit(f"{page}/pause")
    assert schedule().pause_reason == "Paused by anna."
    make_due()
    tick()
    assert not job_count()
    assert admin.submit(f"{page}/delete").status_code == 303
    assert admin.get(page).status_code == 404


def test_up_to_date_servers_do_not_pause_a_schedule(admin, settings):
    approve(admin, create(admin, host=["mock-web02"]), "mock-web02")
    make_due()
    tick()
    worker.prepare_once(settings)
    assert job().status == "succeeded"
    tick()
    assert schedule().enabled


def test_a_newer_release_is_left_out_if_asked():
    options = {"updates": "all", "reboot": "never", "hold_release": True}
    plan = {"installs": ["x"], "removes": [], "reboot": False, "reboot_reasons": [],
            "release": "9.7"}  # fmt: skip
    assert "9.7" in patching.reason_to_leave_out(plan, options)
    assert patching.reason_to_leave_out(plan, {**options, "hold_release": False}) is None

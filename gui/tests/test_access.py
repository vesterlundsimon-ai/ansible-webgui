import re
from datetime import date

import pytest
from conftest import PASSWORD, Browser
from sqlalchemy import select, text

from app import security
from app.cli import set_admin
from app.db import transaction
from app.models import AuditEvent, Job, LoginSession, Node, Playbook, Role, Schedule, User, now

PAGES = {
    "/": Role.VIEWER,
    "/account": Role.VIEWER,
    "/nodes/1/severity": Role.VIEWER,
    "/patch": Role.OPERATOR,
    "/schedules": Role.VIEWER,
    "/schedules/new": Role.ADMIN,
    "/schedules/1": Role.VIEWER,
    "/playbooks": Role.VIEWER,
    "/playbooks/ping.yml": Role.OPERATOR,
    "/jobs": Role.VIEWER,
    "/jobs/1": Role.VIEWER,
    "/jobs/1/output": Role.OPERATOR,
    "/jobs/1/playbook": Role.OPERATOR,
    "/admin/users": Role.ADMIN,
    "/admin/audit": Role.ADMIN,
}


@pytest.mark.parametrize("path", [*PAGES, "/nodes/1"])
def test_pages_need_login(browser, path):
    response = browser.get(path, follow_redirects=False)
    assert (response.status_code, response.headers["location"]) == (303, "/login")


OPTIONS = {"updates": "all", "reboot": "needed", "size": 3, "first": None}
ACTIONS = {
    "/check": Role.OPERATOR,
    "/account": Role.VIEWER,
    "/patch": Role.OPERATOR,
    "/schedules/new": Role.ADMIN,
    "/schedules/1/approve": Role.ADMIN,
    "/schedules/1/pause": Role.OPERATOR,
    "/schedules/1/delete": Role.ADMIN,
    "/playbooks/ping.yml": Role.OPERATOR,
    "/jobs/1/confirm": Role.OPERATOR,
    "/jobs/1/cancel": Role.OPERATOR,
    "/jobs/1/release": Role.ADMIN,
    "/admin/users": Role.ADMIN,
    "/admin/users/1": Role.ADMIN,
}


@pytest.fixture
def one_job():
    with transaction() as session:
        session.add(Node(name="web01"))
        session.add(Playbook(name="ping.yml", title="Ping", description="", hosts="all"))
        session.add(
            Schedule(name="x", hosts=["web01"], options=OPTIONS, first_date=date(2026, 1, 6),
                     start_time="02:00", every_weeks=2, window=4)
        )  # fmt: skip
        session.add(Job(kind="playbook", status="ready", playbook="ping.yml", source="x"))


@pytest.mark.parametrize("path", ACTIONS)
def test_actions_need_login(browser, path):
    response = browser.post(path, follow_redirects=False)
    assert (response.status_code, response.headers["location"]) == (303, "/login")


def test_every_route_is_covered():
    """A new route has to be added to PAGES or ACTIONS."""
    from app.web import app

    def shape(path):
        return re.sub(r"\{\w+\}|(?<=/)1(?=/|$)|ping\.yml", "*", path)

    public = {"/healthz", "/login", "/static", "/logout"}
    tested = {shape(path) for path in [*PAGES, *ACTIONS, "/nodes/1"]}
    assert {shape(route.path) for route in app.routes} == public | tested


RANK = {Role.VIEWER: 1, Role.OPERATOR: 2, Role.ADMIN: 3}


@pytest.mark.parametrize("role", list(Role))
def test_page_roles(log_in_as, one_job, role):
    browser = log_in_as(role)
    for path, needed in PAGES.items():
        expected = 200 if RANK[role] >= RANK[needed] else 403
        assert browser.get(path).status_code == expected, path


@pytest.mark.parametrize("role", [Role.VIEWER, Role.OPERATOR])
def test_action_roles(log_in_as, one_job, role):
    browser = log_in_as(role)
    for path, needed in ACTIONS.items():
        if RANK[role] < RANK[needed]:
            assert browser.submit(path).status_code == 403, path


@pytest.mark.parametrize(
    ("role", "allowed"), [(Role.VIEWER, False), (Role.OPERATOR, True), (Role.ADMIN, True)]
)
def test_check_now_needs_operator(log_in_as, role, allowed):
    browser = log_in_as(role)
    assert ("Check all now" in browser.get("/").text) is allowed
    assert browser.submit("/check").status_code == (303 if allowed else 403)
    with transaction() as session:
        assert len(session.scalars(select(Job)).all()) == int(allowed)


def test_operator_cannot_manage_users(log_in_as):
    browser = log_in_as(Role.OPERATOR)
    data = {"username": "sneaky", "password": PASSWORD, "role": "admin"}
    assert browser.submit("/admin/users", **data).status_code == 403
    assert browser.submit("/admin/users/1", role="admin", active="true").status_code == 403


def test_wrong_password_and_unknown_user_look_the_same(log_in_as, browser):
    log_in_as(Role.VIEWER, "anna")
    wrong, unknown = browser.login("anna", "wrong"), browser.login("nobody", "wrong")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.text == unknown.text


def test_login_is_blocked_after_five_failures(log_in_as, browser):
    log_in_as(Role.VIEWER, "anna")
    for _ in range(5):
        assert browser.login("ANNA", "wrong").status_code == 401
    assert browser.login("anna").status_code == 429


def test_typed_username_is_not_logged(browser):
    browser.login("my-secret-password", "x")
    with transaction() as session:
        event = session.scalars(select(AuditEvent)).one()
        assert "my-secret-password" not in f"{event.actor} {event.detail}"


def test_cookie_flags_and_hashed_token(log_in_as, browser):
    log_in_as(Role.VIEWER, "anna")
    cookie = browser.login("anna").headers["set-cookie"]
    for flag in ("__Host-webgui=", "HttpOnly", "Secure", "SameSite=strict", "Path=/"):
        assert flag in cookie
    token = cookie.split("=", 1)[1].split(";")[0]
    with transaction() as session:
        assert token not in {login.token_hash for login in session.scalars(select(LoginSession))}


def test_logout_and_expiry_end_the_session(log_in_as):
    browser = log_in_as(Role.VIEWER)
    cookies = dict(browser.cookies)
    browser.submit("/logout")
    browser.cookies.update(cookies)
    assert browser.get("/", follow_redirects=False).status_code == 303

    browser = log_in_as(Role.VIEWER, "other")
    with transaction() as session:
        session.execute(text("UPDATE sessions SET expires_at = now() - interval '1 second'"))
    assert browser.get("/", follow_redirects=False).status_code == 303


def test_forms_need_csrf_token_and_same_origin(log_in_as):
    browser = log_in_as(Role.ADMIN)
    assert browser.post("/check").status_code == 403
    token = browser.csrf()
    for headers in (
        {"sec-fetch-site": "cross-site"},
        {"sec-fetch-site": "same-site"},
        {"sec-fetch-site": "", "origin": "https://evil.test"},
        {"sec-fetch-site": ""},
    ):
        response = browser.post("/check", data={"csrf_token": token}, headers=headers)
        assert response.status_code == 403
    with transaction() as session:
        assert not session.scalars(select(Job)).all()


def test_expired_session_redirects_the_whole_page_for_htmx(browser):
    assert browser.get("/", headers={"hx-request": "true"}).headers["hx-redirect"] == "/login"


def test_security_headers(browser):
    headers = browser.get("/login").headers
    assert "default-src 'none'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"


def test_admin_manages_users(log_in_as):
    admin = log_in_as(Role.ADMIN)
    new = {"username": "anna", "password": PASSWORD, "role": "viewer"}
    assert admin.submit("/admin/users", **new).status_code == 303
    assert admin.submit("/admin/users", **{**new, "username": "ANNA"}).status_code == 400
    assert admin.submit("/admin/users", **{**new, "username": "<b>"}).status_code == 400
    short = {**new, "username": "bo", "password": "short"}
    assert admin.submit("/admin/users", **short).status_code == 400
    assert admin.submit("/admin/users", **{**new, "username": "bo", "role": "x"}).status_code == 400

    anna = Browser()
    assert anna.login("anna").status_code == 303
    with transaction() as session:
        user_id = security.find_user(session, "anna").id
    # Disabling a user logs them out at once.
    assert admin.submit(f"/admin/users/{user_id}", role="viewer").status_code == 303
    assert anna.get("/", follow_redirects=False).status_code == 303
    assert anna.login("anna").status_code == 401

    log = admin.get("/admin/audit").text
    assert "anna as viewer" in log and "anna: disabled" in log and PASSWORD not in log


def test_last_admin_cannot_be_removed(log_in_as):
    admin = log_in_as(Role.ADMIN)
    assert admin.submit("/admin/users/1", role="viewer", active="true").status_code == 400
    assert admin.submit("/admin/users/1", role="admin").status_code == 400
    with transaction() as session:
        user = session.get(User, 1)
        assert user.role == Role.ADMIN and user.active


def test_change_password_logs_out_other_browsers(log_in_as):
    first = log_in_as(Role.VIEWER, "anna")
    second = Browser()
    second.login("anna")
    new = "another long password"
    form = {"current": PASSWORD, "new": new, "repeat": new}
    assert first.submit("/account", **{**form, "current": "wrong"}).status_code == 400
    assert first.submit("/account", **{**form, "repeat": "different"}).status_code == 400
    assert first.submit("/account", **form).status_code == 200
    assert first.get("/", follow_redirects=False).status_code == 200
    assert second.get("/", follow_redirects=False).status_code == 303
    assert Browser().login("anna", new).status_code == 303


def test_command_line_creates_and_resets_admin(log_in_as):
    assert set_admin("root-admin", PASSWORD) == "created"
    log_in_as(Role.VIEWER, "anna")
    assert set_admin("Anna", "a brand new password") == "reset"
    with transaction() as session:
        user = security.find_user(session, "anna")
        assert user.role == Role.ADMIN and user.created_at < now()
    with pytest.raises(SystemExit):
        set_admin("x", "short")

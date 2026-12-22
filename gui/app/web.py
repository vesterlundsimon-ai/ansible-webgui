"""The web application. It has no SSH keys and starts no playbooks itself."""

import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, undefer
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import dashboard, security
from app.config import get_settings
from app.db import get_session
from app.jobs import enqueue
from app.models import (
    AuditEvent,
    Job,
    JobHost,
    JobKind,
    JobStatus,
    LoginSession,
    Node,
    Role,
    User,
    now,
)

HERE = Path(__file__).parent
COOKIE = "__Host-webgui"
ROLE_RANK = {Role.VIEWER: 1, Role.OPERATOR: 2, Role.ADMIN: 3}
USERNAME = re.compile(r"[A-Za-z0-9._-]{1,50}")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")

Database = Annotated[Session, Depends(get_session)]


# --- Display helpers ---------------------------------------------------------


def format_time(value: datetime | None) -> str:
    return value.astimezone(get_settings().timezone).strftime("%Y-%m-%d %H:%M") if value else "–"


def format_age(value: datetime | None) -> str:
    if value is None:
        return "never"
    seconds = max(0, int((now() - value).total_seconds()))
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = seconds // size
            return f"{count} {unit}{'s' if count > 1 else ''} ago"
    return "just now"


templates.env.filters.update(time=format_time, age=format_age)


def render(
    request: Request, name: str, login: LoginSession | None = None, status: int = 200, **values
) -> HTMLResponse:
    context = {
        "login": login,
        "user": login.user if login else None,
        "can_operate": bool(login) and ROLE_RANK[login.user.role] >= ROLE_RANK[Role.OPERATOR],
        "is_admin": bool(login) and login.user.role == Role.ADMIN,
        "mock_data": get_settings().mock_data,
        **values,
    }
    return templates.TemplateResponse(request, name, context, status_code=status)


# --- Request protection ------------------------------------------------------


@app.middleware("http")
async def protect(request: Request, call_next) -> Response:
    if request.method not in ("GET", "HEAD") and not is_same_origin(request):
        response: Response = PlainTextResponse("Request from another site refused.", 403)
    else:
        response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def is_same_origin(request: Request) -> bool:
    if site := request.headers.get("sec-fetch-site"):
        return site == "same-origin"
    origin = request.headers.get("origin")
    return bool(origin) and urlsplit(origin).netloc == request.headers.get("host")


class LoginRequired(Exception):
    pass


@app.exception_handler(LoginRequired)
def send_to_login(request: Request, _: LoginRequired) -> Response:
    if request.headers.get("hx-request"):
        return Response(headers={"HX-Redirect": "/login"})
    return RedirectResponse("/login", 303)


@app.exception_handler(StarletteHTTPException)
def show_error(request: Request, exc: StarletteHTTPException) -> Response:
    return render(request, "error.html", status=exc.status_code, message=exc.detail)


@app.exception_handler(RequestValidationError)
def show_invalid(request: Request, _: RequestValidationError) -> Response:
    return render(request, "error.html", status=400, message="The address or form isn't valid.")


def require(role: Role):
    def check(request: Request, session: Database) -> LoginSession:
        token = request.cookies.get(COOKIE)
        login = security.load_login_session(session, token) if token else None
        if login is None:
            raise LoginRequired
        if ROLE_RANK[login.user.role] < ROLE_RANK[role]:
            raise HTTPException(403, "Your role doesn't allow this.")
        return login

    return check


def require_form(role: Role):
    """Like require(), and also checks the form's CSRF token."""

    def check(
        login: Annotated[LoginSession, Depends(require(role))],
        csrf_token: Annotated[str, Form()] = "",
    ) -> LoginSession:
        if not secrets.compare_digest(csrf_token.encode(), login.csrf_token.encode()):
            raise HTTPException(403, "The form has expired. Go back, reload and try again.")
        return login

    return check


Viewer = Annotated[LoginSession, Depends(require(Role.VIEWER))]
Admin = Annotated[LoginSession, Depends(require(Role.ADMIN))]
ViewerForm = Annotated[LoginSession, Depends(require_form(Role.VIEWER))]
OperatorForm = Annotated[LoginSession, Depends(require_form(Role.OPERATOR))]
AdminForm = Annotated[LoginSession, Depends(require_form(Role.ADMIN))]


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


# --- Login -------------------------------------------------------------------


@app.get("/healthz")
def healthz(session: Database) -> PlainTextResponse:
    session.execute(text("SELECT 1"))
    return PlainTextResponse("ok")


@app.get("/login")
def login_page(request: Request) -> HTMLResponse:
    return render(request, "login.html")


@app.post("/login")
def log_in(
    request: Request,
    session: Database,
    username: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",
) -> Response:
    ip = client_ip(request)
    # What was typed is not logged, because people sometimes type a password here.
    try:
        user = security.authenticate(session, username, password, ip)
    except security.LoginBlocked:
        security.audit(session, "unknown", "login blocked", "too many failures", ip)
        session.commit()
        message = "Too many failed logins. Wait 15 minutes and try again."
        return render(request, "login.html", status=429, error=message)
    if user is None:
        known = security.find_user(session, username)
        security.audit(session, known.username if known else "unknown", "login failed", ip=ip)
        session.commit()
        return render(request, "login.html", status=401, error="Wrong username or password.")

    token = security.create_login_session(session, user)
    security.audit(session, user.username, "login", ip=ip)
    session.commit()
    response = RedirectResponse("/", 303)
    response.set_cookie(
        COOKIE,
        token,
        max_age=get_settings().session_hours * 3600,
        secure=True,
        httponly=True,
        samesite="strict",
        path="/",
    )
    return response


@app.post("/logout")
def log_out(session: Database, login: ViewerForm) -> Response:
    session.delete(login)
    session.commit()
    response = RedirectResponse("/login", 303)
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


# --- Dashboard ---------------------------------------------------------------


@app.get("/")
def show_dashboard(
    request: Request,
    session: Database,
    login: Viewer,
    group: str = "",
    search: str = "",
    attention: bool = False,
    sort: str = "severity",
) -> HTMLResponse:
    nodes = session.scalars(select(Node).where(Node.active)).all()
    views = [dashboard.view(node) for node in nodes]
    groups = sorted({name for node in nodes for name in node.groups})
    sort = sort if sort in dashboard.SORTS else "severity"
    # The Back button makes htmx ask for the page again, and then it needs all of it.
    partial = (
        "hx-request" in request.headers and "hx-history-restore-request" not in request.headers
    )
    template = "_nodes.html" if partial else "dashboard.html"
    return render(
        request,
        template,
        login,
        views=dashboard.select_views(views, group, search, attention, sort),
        summary=dashboard.summary(views),
        groups=groups,
        sorts=dashboard.SORTS,
        filters={"group": group, "search": search, "attention": attention, "sort": sort},
        checking=open_check(session),
        problem=checking_problem(session),
    )


def open_check(session: Session) -> bool:
    query = select(Job.id).where(
        Job.kind == JobKind.COLLECT, Job.status.in_([JobStatus.QUEUED, JobStatus.RUNNING])
    )
    return session.scalar(query) is not None


def checking_problem(session: Session) -> str | None:
    """Explain why the data on screen may be old."""
    last = session.scalar(
        select(Job).where(Job.finished_at.is_not(None)).order_by(Job.finished_at.desc()).limit(1)
    )
    if last is None:
        return None
    if last.status == JobStatus.FAILED:
        return f"The last {last.kind} job failed: {last.error}"
    # A full check can take up to an hour, and online checks wait for it.
    limit = timedelta(seconds=3 * get_settings().ping_interval)
    if now() - last.finished_at > limit and not open_check(session):
        return "Checks have stopped running. Look at the worker and scheduler containers."
    return None


@app.post("/check")
def check_now(request: Request, session: Database, login: OperatorForm) -> Response:
    if enqueue(session, JobKind.COLLECT, login.user.username):
        security.audit(session, login.user.username, "check requested", ip=client_ip(request))
    session.commit()
    return RedirectResponse("/", 303)


@app.get("/nodes/{node_id}")
def show_node(request: Request, session: Database, login: Viewer, node_id: int) -> HTMLResponse:
    node = session.get(Node, node_id, options=[undefer(Node.updates), undefer(Node.advisories)])
    if node is None or not node.active:
        raise HTTPException(404, "This server isn't in the inventory.")
    history = session.execute(
        select(JobHost, Job)
        .join(Job)
        .where(JobHost.node_id == node_id)
        .order_by(JobHost.at.desc())
        .limit(20)
    ).all()
    return render(request, "node.html", login, view=dashboard.view(node), history=history)


# --- Account and administration ----------------------------------------------


@app.get("/account")
def account_page(request: Request, login: Viewer) -> HTMLResponse:
    return render(request, "account.html", login)


@app.post("/account")
def change_password(
    request: Request,
    session: Database,
    login: ViewerForm,
    current: Annotated[str, Form()] = "",
    new: Annotated[str, Form()] = "",
    repeat: Annotated[str, Form()] = "",
) -> HTMLResponse:
    user = login.user
    if not security.verify_password(user.password_hash, current):
        error = "Your current password is wrong."
    elif new != repeat:
        error = "The new passwords don't match."
    else:
        error = security.password_problem(new)
    if error:
        return render(request, "account.html", login, status=400, error=error)
    user.password_hash = security.hash_password(new)
    security.end_sessions(session, user.id, keep=login.token_hash)
    security.audit(session, user.username, "password changed", ip=client_ip(request))
    session.commit()
    message = "Password changed. Other browsers have been logged out."
    return render(request, "account.html", login, message=message)


def users_page(
    request: Request, session: Session, login: LoginSession, error: str | None = None
) -> HTMLResponse:
    users = session.scalars(select(User).order_by(func.lower(User.username))).all()
    status = 400 if error else 200
    return render(request, "users.html", login, status, users=users, roles=list(Role), error=error)


@app.get("/admin/users")
def list_users(request: Request, session: Database, login: Admin) -> HTMLResponse:
    return users_page(request, session, login)


@app.post("/admin/users")
def create_user(
    request: Request,
    session: Database,
    login: AdminForm,
    username: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",
    role: Annotated[str, Form()] = "",
) -> Response:
    username = username.strip()
    if not USERNAME.fullmatch(username):
        error = "Use 1–50 letters, digits, dots, hyphens or underscores for the username."
    elif role not in ROLE_RANK:
        error = "Choose a role."
    elif security.find_user(session, username):
        error = "That username is already taken."
    else:
        error = security.password_problem(password)
    if error:
        return users_page(request, session, login, error)
    session.add(User(username=username, password_hash=security.hash_password(password), role=role))
    detail = f"{username} as {role}"
    security.audit(session, login.user.username, "user created", detail, client_ip(request))
    session.commit()
    return RedirectResponse("/admin/users", 303)


@app.post("/admin/users/{user_id}")
def update_user(
    request: Request,
    session: Database,
    login: AdminForm,
    user_id: int,
    role: Annotated[str, Form()] = "",
    active: Annotated[bool, Form()] = False,
    password: Annotated[str, Form()] = "",
) -> Response:
    # Lock all users, so that two admins can't remove each other at the same time.
    users = {u.id: u for u in session.scalars(select(User).order_by(User.id).with_for_update())}
    user = users.get(user_id)
    if user is None:
        raise HTTPException(404, "This user doesn't exist.")
    other_admins = any(u.role == Role.ADMIN and u.active for u in users.values() if u.id != user.id)
    error = None
    if role not in ROLE_RANK:
        error = "Choose a role."
    elif not (role == Role.ADMIN and active) and not other_admins:
        error = "This is the only active admin. Make someone else an admin first."
    elif password:
        error = security.password_problem(password)
    if error:
        return users_page(request, session, login, error)

    changes = []
    if user.role != role:
        changes.append(f"role {user.role} to {role}")
        user.role = role
    if user.active != active:
        changes.append("enabled" if active else "disabled")
        user.active = active
    if password:
        changes.append("password reset")
        user.password_hash = security.hash_password(password)
    if changes:
        keep = login.token_hash if user.id == login.user_id else None
        security.end_sessions(session, user.id, keep=keep)
        detail = f"{user.username}: {', '.join(changes)}"
        security.audit(session, login.user.username, "user changed", detail, client_ip(request))
    session.commit()
    return RedirectResponse("/admin/users", 303)


@app.get("/admin/audit")
def show_audit(request: Request, session: Database, login: Admin) -> HTMLResponse:
    events = session.scalars(
        select(AuditEvent).order_by(AuditEvent.at.desc(), AuditEvent.id.desc()).limit(200)
    ).all()
    return render(request, "audit.html", login, events=events)

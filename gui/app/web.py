"""The web application. It has no SSH keys and starts no playbooks itself."""

import re
import secrets
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, joinedload, undefer
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import dashboard, jobs, patching, schedules, security
from app.config import get_settings
from app.db import get_session
from app.jobs import enqueue
from app.models import (
    ACTIVE,
    AuditEvent,
    HostLock,
    HostStatus,
    Job,
    JobHost,
    JobKind,
    JobOutput,
    JobStatus,
    LoginSession,
    Node,
    Playbook,
    Role,
    Schedule,
    User,
    now,
)

HERE = Path(__file__).parent
COOKIE = "__Host-webgui"
ROLE_RANK = {Role.VIEWER: 1, Role.OPERATOR: 2, Role.ADMIN: 3}
PAGE_SIZE = 50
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


def format_duration(job: Job) -> str:
    if job.started_at is None:
        return "–"
    seconds = int(((job.finished_at or now()) - job.started_at).total_seconds())
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min {seconds % 60} s"
    return f"{seconds // 3600} h {seconds % 3600 // 60} min"


# These say nothing about what happened to a server.
HIDDEN = (HostStatus.PLANNED, HostStatus.EXCLUDED)
STATUS_LABELS = {
    JobStatus.REQUESTED: "Preparing",
    JobStatus.PREPARING: "Preparing",
    JobStatus.READY: "Waiting for confirmation",
    JobStatus.EXPIRED: "Not confirmed in time",
    JobStatus.QUEUED: "Waiting to start",
    JobStatus.RUNNING: "Running",
    JobStatus.SUCCEEDED: "Succeeded",
    JobStatus.FAILED: "Failed",
    JobStatus.CANCELLED: "Stopped",
    JobStatus.INTERRUPTED: "Interrupted",
}

templates.env.filters.update(time=format_time, age=format_age, duration=format_duration)
templates.env.globals.update(status_labels=STATUS_LABELS)


def render(
    request: Request, name: str, login: LoginSession | None = None, status: int = 200, **values
) -> HTMLResponse:
    context = {
        "login": login,
        "user": login.user if login else None,
        "can_operate": bool(login) and ROLE_RANK[login.user.role] >= ROLE_RANK[Role.OPERATOR],
        "is_admin": bool(login) and login.user.role == Role.ADMIN,
        "mock_data": get_settings().mock_data,
        "zone": get_settings().timezone.key,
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
        "font-src 'self'; connect-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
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
Operator = Annotated[LoginSession, Depends(require(Role.OPERATOR))]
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
    layout: str = "board",
    selected: str = "",
) -> HTMLResponse:
    """The board or the table. `selected` is the server whose details stand beside the board."""
    query = select(Node).where(Node.active).options(undefer(Node.advisories))
    nodes = session.scalars(query).all()
    views = [dashboard.view(node) for node in nodes]
    groups = sorted({name for node in nodes for name in node.groups})
    sort = sort if sort in dashboard.SORTS else "severity"
    layout = layout if layout in dashboard.LAYOUTS else "board"
    chosen = dashboard.select_views(views, group, search, attention, sort)
    columns = dashboard.board(chosen)
    picked = next((v for v in chosen if str(v.node.id) == selected), None)
    # The Back button makes htmx ask for the page again, and then it needs all of it.
    partial = (
        "hx-request" in request.headers and "hx-history-restore-request" not in request.headers
    )
    template = "_nodes.html" if partial else "dashboard.html"
    return render(
        request,
        template,
        login,
        views=chosen,
        columns=columns,
        picked=picked,
        detail=picked or (columns[0].views[0] if columns else None),
        summary=dashboard.summary(views),
        groups=groups,
        sorts=dashboard.SORTS,
        layouts=dashboard.LAYOUTS,
        filters={
            "group": group,
            "search": search,
            "attention": attention,
            "sort": sort,
            "layout": layout,
        },
        partial=partial,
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
        select(Job)
        .where(Job.finished_at.is_not(None), Job.kind.in_(jobs.CHECKS))
        .order_by(Job.finished_at.desc())
        .limit(1)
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
        .where(JobHost.node_id == node_id, JobHost.status.not_in(HIDDEN))
        .order_by(JobHost.at.desc())
        .limit(20)
    ).all()
    return render(request, "node.html", login, view=dashboard.view(node), history=history)


@app.get("/nodes/{node_id}/severity")
def show_severity(request: Request, session: Database, login: Viewer, node_id: int) -> HTMLResponse:
    """The security updates of one server, grouped, for the pop-up in the table."""
    node = session.get(Node, node_id, options=[undefer(Node.advisories)])
    if node is None or not node.active:
        raise HTTPException(404, "This server isn't in the inventory.")
    levels = dashboard.view(node).severities
    return render(request, "_severity.html", login, node=node, levels=levels)


# --- Playbooks ---------------------------------------------------------------


@app.get("/playbooks")
def list_playbooks(request: Request, session: Database, login: Viewer) -> HTMLResponse:
    playbooks = session.scalars(select(Playbook).order_by(Playbook.title)).all()
    return render(request, "playbooks.html", login, playbooks=playbooks)


def run_form(
    request: Request, session: Session, login: LoginSession, name: str, error: str | None = None
) -> HTMLResponse:
    playbook = session.get(Playbook, name)
    if playbook is None or playbook.problem:
        raise HTTPException(404, "This playbook can't be run from here.")
    nodes, groups = choices(session)
    return render(
        request,
        "run.html",
        login,
        status=400 if error else 200,
        playbook=playbook,
        nodes=nodes,
        groups=groups,
        error=error,
    )


def choices(session: Session) -> tuple[list[Node], list[tuple[str, int]]]:
    """The servers and groups that can be ticked."""
    nodes = session.scalars(select(Node).where(Node.active).order_by(Node.name)).all()
    groups = Counter(group for node in nodes for group in node.groups)
    return nodes, sorted(groups.items())


def is_known(session: Session, groups: list[str], hosts: list[str]) -> bool:
    nodes, known_groups = choices(session)
    return dict(known_groups).keys() >= set(groups) and {n.name for n in nodes} >= set(hosts)


@app.get("/playbooks/{name}")
def choose_hosts(request: Request, session: Database, login: Operator, name: str) -> HTMLResponse:
    return run_form(request, session, login, name)


@app.post("/playbooks/{name}")
def prepare_run(
    request: Request,
    session: Database,
    login: OperatorForm,
    name: str,
    mode: Annotated[str, Form()] = "",
    group: Annotated[list[str] | None, Form()] = None,
    host: Annotated[list[str] | None, Form()] = None,
) -> Response:
    """Ask the worker which servers this would run on. Nothing runs yet."""
    groups, hosts = group or [], host or []
    if mode not in ("check", "real"):
        return run_form(request, session, login, name, "Choose check mode or a real run.")
    if not groups and not hosts:
        return run_form(request, session, login, name, "Choose at least one group or server.")
    playbook = session.get(Playbook, name)
    if playbook is None or playbook.problem or not is_known(session, groups, hosts):
        raise HTTPException(400, "The playbook or a server is no longer available. Start again.")
    job = Job(
        kind=JobKind.PLAYBOOK,
        status=JobStatus.REQUESTED,
        requested_by=login.user.username,
        playbook=name,
        check_mode=mode == "check",
        selection={"groups": groups, "hosts": hosts},
    )
    session.add(job)
    session.commit()
    return RedirectResponse(f"/jobs/{job.id}", 303)


# --- Patching ----------------------------------------------------------------


def patch_form(
    request: Request, session: Session, login: LoginSession, host: str = "", error: str = ""
) -> HTMLResponse:
    nodes, groups = choices(session)
    return render(
        request,
        "patch.html",
        login,
        status=400 if error else 200,
        nodes=nodes,
        groups=groups,
        chosen=host,
        error=error,
        updates=patching.UPDATES,
        reboot=patching.REBOOT,
        sizes=patching.BATCH_SIZES,
        windows=schedules.WINDOWS,
    )


def read_start(start: str, window: int) -> datetime:
    """Check the fields behind "Start later"."""
    if window not in schedules.WINDOWS:
        raise HTTPException(400, "Choose how long new batches may start.")
    try:
        return schedules.parse_start(start, get_settings().timezone)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


@app.get("/patch")
def choose_patch(
    request: Request, session: Database, login: Operator, host: str = ""
) -> HTMLResponse:
    return patch_form(request, session, login, host)


@app.post("/patch")
def prepare_patch(
    request: Request,
    session: Database,
    login: OperatorForm,
    updates: Annotated[str, Form()] = "",
    reboot: Annotated[str, Form()] = "",
    size: Annotated[int, Form()] = 0,
    first: Annotated[str, Form()] = "",
    group: Annotated[list[str] | None, Form()] = None,
    host: Annotated[list[str] | None, Form()] = None,
    when: Annotated[str, Form()] = "now",
    start: Annotated[str, Form()] = "",
    window: Annotated[int, Form()] = 0,
) -> Response:
    """Ask the worker for a preview. Nothing is installed yet."""
    groups, hosts = group or [], host or []
    if (
        updates not in patching.UPDATES
        or reboot not in patching.REBOOT
        or size not in patching.BATCH_SIZES
        or not is_known(session, groups, [*hosts, *([first] if first else [])])
    ):
        raise HTTPException(400, "A choice or a server is no longer available. Start again.")
    if not groups and not hosts:
        error = "Choose at least one group or server."
        return patch_form(request, session, login, error=error)
    if first and first not in hosts:
        node = session.scalars(select(Node).where(Node.name == first)).one()
        if not set(groups).intersection(node.groups):
            error = f"{first} should go first, but it isn't one of the chosen servers."
            return patch_form(request, session, login, error=error)
    options = {"updates": updates, "reboot": reboot, "size": size, "first": first or None}
    if when == "later":
        read_start(start, window)
        # Only fills in the confirmation. What is sent from there decides when it starts.
        options |= {"start": start, "window": window}
    job = Job(
        kind=JobKind.PLAYBOOK,
        status=JobStatus.REQUESTED,
        requested_by=login.user.username,
        playbook=patching.PLAYBOOK,
        selection={"groups": groups, "hosts": hosts},
        options=options,
    )
    session.add(job)
    session.commit()
    return RedirectResponse(f"/jobs/{job.id}", 303)


# --- Patch schedules -----------------------------------------------------------


@app.get("/schedules")
def list_schedules(request: Request, session: Database, login: Viewer) -> HTMLResponse:
    planned = session.scalars(
        select(Job)
        .where(Job.status == JobStatus.QUEUED, Job.start_at > now())
        .order_by(Job.start_at)
    ).all()
    found = session.scalars(select(Schedule).order_by(Schedule.next_at, Schedule.name)).all()
    return render(request, "schedules.html", login, planned=planned, schedules=found)


def schedule_form(
    request: Request, session: Session, login: LoginSession, error: str = ""
) -> HTMLResponse:
    nodes, groups = choices(session)
    return render(
        request,
        "schedule_new.html",
        login,
        status=400 if error else 200,
        nodes=nodes,
        groups=groups,
        error=error,
        updates=patching.UPDATES,
        reboot=patching.REBOOT,
        sizes=patching.BATCH_SIZES,
        windows=schedules.WINDOWS,
        every=schedules.EVERY_WEEKS,
        today=now().astimezone(get_settings().timezone).date(),
    )


@app.get("/schedules/new")
def new_schedule(request: Request, session: Database, login: Admin) -> HTMLResponse:
    return schedule_form(request, session, login)


@app.post("/schedules/new")
def create_schedule(
    request: Request,
    session: Database,
    login: AdminForm,
    name: Annotated[str, Form()] = "",
    first_date: Annotated[date | None, Form()] = None,
    start_time: Annotated[str, Form()] = "",
    every_weeks: Annotated[int, Form()] = 0,
    window: Annotated[int, Form()] = 0,
    hold_release: Annotated[bool, Form()] = False,
    updates: Annotated[str, Form()] = "",
    reboot: Annotated[str, Form()] = "",
    size: Annotated[int, Form()] = 0,
    first: Annotated[str, Form()] = "",
    group: Annotated[list[str] | None, Form()] = None,
    host: Annotated[list[str] | None, Form()] = None,
) -> Response:
    """Save a schedule. It does nothing until its exact servers are approved."""
    groups, hosts = group or [], host or []
    if (
        every_weeks not in schedules.EVERY_WEEKS
        or window not in schedules.WINDOWS
        or updates not in patching.UPDATES
        or reboot not in patching.REBOOT
        or size not in patching.BATCH_SIZES
        or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", start_time)
        or first_date is None
        or not is_known(session, groups, hosts)
    ):
        raise HTTPException(400, "A choice, a time or a server isn't valid. Start again.")
    nodes, _ = choices(session)
    exact = [n.name for n in nodes if n.name in hosts or set(groups).intersection(n.groups)]
    name, error = name.strip(), ""
    if not 1 <= len(name) <= 80:
        error = "Give the schedule a name of at most 80 characters."
    elif not exact:
        error = "Choose at least one group or server."
    elif first and first not in exact:
        error = f"{first} should go first, but it isn't one of the chosen servers."
    if error:
        return schedule_form(request, session, login, error)
    schedule = Schedule(
        name=name,
        hosts=exact,
        first_date=first_date,
        start_time=start_time,
        every_weeks=every_weeks,
        window=window,
        options={
            "updates": updates,
            "reboot": reboot,
            "size": size,
            "first": first or None,
            "hold_release": hold_release,
        },
    )
    session.add(schedule)
    session.commit()
    return RedirectResponse(f"/schedules/{schedule.id}", 303)


def get_schedule(session: Session, schedule_id: int, lock: bool = False) -> Schedule:
    schedule = session.get(Schedule, schedule_id, with_for_update=lock)
    if schedule is None:
        raise HTTPException(404, "This schedule doesn't exist any more.")
    return schedule


@app.get("/schedules/{schedule_id}")
def show_schedule(
    request: Request, session: Database, login: Viewer, schedule_id: int
) -> HTMLResponse:
    schedule = get_schedule(session, schedule_id)
    options = schedule.options
    known = {node.name for node in choices(session)[0]}
    history = session.scalars(
        select(Job).where(Job.schedule_id == schedule_id).order_by(Job.id.desc()).limit(20)
    ).all()
    return render(
        request,
        "schedule.html",
        login,
        schedule=schedule,
        batches=patching.batches(schedule.hosts, options["first"], options["size"]),
        missing=[host for host in schedule.hosts if host not in known],
        upcoming=schedules.upcoming(schedule, get_settings().timezone),
        patch_labels={**patching.UPDATES, **patching.REBOOT},
        history=history,
    )


@app.post("/schedules/{schedule_id}/approve")
def approve_schedule(
    request: Request,
    session: Database,
    login: AdminForm,
    schedule_id: int,
    hosts: Annotated[str, Form()] = "",
    checked: Annotated[bool, Form()] = False,
) -> Response:
    schedule = get_schedule(session, schedule_id, lock=True)
    # A schedule can't be edited, but the form still proves what was on screen.
    if hosts != ",".join(schedule.hosts):
        raise HTTPException(409, "The list of servers has changed. Reload the page.")
    if not checked:
        raise HTTPException(400, "Tick the box to confirm that you have checked the servers.")
    schedules.activate(schedule, login.user.username, get_settings().timezone)
    o = schedule.options
    detail = (
        f"{schedule.name}: {patching.UPDATES[o['updates']]}, {patching.REBOOT[o['reboot']]}, "
        f"every {schedule.every_weeks} weeks from {schedule.first_date} {schedule.start_time} "
        f"on {hosts.replace(',', ', ')}"
    )
    security.audit(session, login.user.username, "schedule approved", detail, client_ip(request))
    session.commit()
    return RedirectResponse(f"/schedules/{schedule_id}", 303)


@app.post("/schedules/{schedule_id}/pause")
def pause_schedule(
    request: Request, session: Database, login: OperatorForm, schedule_id: int
) -> Response:
    schedule = get_schedule(session, schedule_id, lock=True)
    if schedule.enabled:
        username = login.user.username
        schedules.pause(schedule, f"Paused by {username}.")
        security.audit(session, username, "schedule paused", schedule.name, client_ip(request))
    session.commit()
    return RedirectResponse(f"/schedules/{schedule_id}", 303)


@app.post("/schedules/{schedule_id}/delete")
def delete_schedule(
    request: Request, session: Database, login: AdminForm, schedule_id: int
) -> Response:
    schedule = get_schedule(session, schedule_id, lock=True)
    username = login.user.username
    security.audit(session, username, "schedule deleted", schedule.name, client_ip(request))
    session.delete(schedule)
    session.commit()
    return RedirectResponse("/schedules", 303)


# --- Jobs --------------------------------------------------------------------


def get_job(session: Session, job_id: int) -> Job:
    job = session.get(Job, job_id)
    if job is None or job.kind != JobKind.PLAYBOOK:
        raise HTTPException(404, "This job doesn't exist, or it has been cleaned up.")
    return job


@app.get("/jobs")
def list_jobs(
    request: Request, session: Database, login: Viewer, page: Annotated[int, Query(ge=1)] = 1
) -> HTMLResponse:
    host_count = (
        select(func.count())
        .where(JobHost.job_id == Job.id, JobHost.status != HostStatus.EXCLUDED)
        .correlate(Job)
        .scalar_subquery()
    )
    rows = session.execute(
        select(Job, host_count)
        .where(Job.kind == JobKind.PLAYBOOK)
        .order_by(Job.id.desc())
        .offset((page - 1) * PAGE_SIZE)
        .limit(PAGE_SIZE + 1)
    ).all()
    more = len(rows) > PAGE_SIZE
    return render(request, "jobs.html", login, rows=rows[:PAGE_SIZE], page=page, more=more)


@app.get("/jobs/{job_id}")
def show_job(request: Request, session: Database, login: Viewer, job_id: int) -> HTMLResponse:
    job = get_job(session, job_id)
    hosts = session.scalars(
        select(JobHost)
        .join(Node)
        .options(joinedload(JobHost.node))
        .where(JobHost.job_id == job_id)
        .order_by(JobHost.batch, Node.name)
    ).all()
    left_out = [item for item in hosts if item.status == HostStatus.EXCLUDED]
    hosts = [item for item in hosts if item.status != HostStatus.EXCLUDED]
    playbook = session.get(Playbook, job.playbook)
    partial = "hx-request" in request.headers
    return render(
        request,
        "_job.html" if partial else "job.html",
        login,
        job=job,
        hosts=hosts,
        left_out=left_out,
        to_confirm=",".join(planned_hosts(session, job_id)),
        patch_labels={**patching.UPDATES, **patching.REBOOT},
        warnings=playbook.warnings if playbook else [],
        windows=schedules.WINDOWS,
        active=job.status in ACTIVE,
        mine=job.requested_by == login.user.username,
        blockers=run_blockers(session, job) if job.status == JobStatus.QUEUED else [],
        still_locked=job.status == JobStatus.INTERRUPTED and holds_locks(session, job_id),
        partial=partial,
    )


def planned_hosts(session: Session, job_id: int) -> list[str]:
    query = (
        select(Node.name)
        .join(JobHost)
        .where(JobHost.job_id == job_id, JobHost.status == HostStatus.PLANNED)
    )
    return list(session.scalars(query.order_by(Node.name)))


def holds_locks(session: Session, job_id: int) -> bool:
    query = select(HostLock.node_id).where(HostLock.job_id == job_id).limit(1)
    return session.scalar(query) is not None


def run_blockers(session: Session, job: Job) -> list[tuple[str, int]]:
    """Which servers are in use, and by which job."""
    return [
        tuple(row)
        for row in session.execute(
            select(Node.name, HostLock.job_id)
            .join(HostLock, HostLock.node_id == Node.id)
            .join(JobHost, JobHost.node_id == Node.id)
            .where(JobHost.job_id == job.id, JobHost.status == HostStatus.PLANNED)
            .order_by(Node.name)
        )
    ]


@app.get("/jobs/{job_id}/output")
def show_output(
    request: Request, session: Database, login: Operator, job_id: int, after: int = 0
) -> HTMLResponse:
    # Read the status first, so that output saved in between isn't missed.
    active = get_job(session, job_id).status in ACTIVE
    chunks = session.scalars(
        select(JobOutput)
        .where(JobOutput.job_id == job_id, JobOutput.id > after)
        .order_by(JobOutput.id)
    ).all()
    last = chunks[-1].id if chunks else after
    return render(
        request, "_output.html", login, job_id=job_id, chunks=chunks, last=last, active=active
    )


@app.get("/jobs/{job_id}/playbook")
def show_source(request: Request, session: Database, login: Operator, job_id: int) -> Response:
    source = get_job(session, job_id).source
    if source is None:
        raise HTTPException(404, "The playbook was not saved for this job.")
    return PlainTextResponse(source)


def describe(job: Job) -> str:
    if o := job.options:
        choices = f"{patching.UPDATES[o['updates']]}, {patching.REBOOT[o['reboot']]}"
        return f"job {job.id}: patching ({choices})"
    return f"job {job.id}: {job.playbook} ({'check mode' if job.check_mode else 'real run'})"


@app.post("/jobs/{job_id}/confirm")
def confirm_run(
    request: Request,
    session: Database,
    login: OperatorForm,
    job_id: int,
    hosts: Annotated[str, Form()] = "",
    checked: Annotated[bool, Form()] = False,
    when: Annotated[str, Form()] = "now",
    start: Annotated[str, Form()] = "",
    window: Annotated[int, Form()] = 0,
) -> Response:
    job = get_job(session, job_id)
    username = login.user.username
    if job.requested_by != username:
        raise HTTPException(403, "Only the person who prepared this run can confirm it.")
    names = planned_hosts(session, job_id)
    # The form carries the list that was on screen, so that is what gets confirmed.
    if hosts != ",".join(names):
        raise HTTPException(409, "The list of servers has changed. Start again.")
    if not job.check_mode and not checked:
        raise HTTPException(400, "Tick the box to confirm that you have checked the servers.")
    start_at = end_at = None
    if job.options and when == "later":
        start_at = read_start(start, window)
        end_at = start_at + timedelta(hours=window)
    if not jobs.confirm(session, job, start_at, end_at):
        raise HTTPException(409, "This run can't be started any more. Start again.")
    detail = f"{describe(job)} on {', '.join(names)}"
    if start_at:
        detail += f", from {format_time(start_at)} to {format_time(end_at)}"
    security.audit(session, username, "run confirmed", detail, client_ip(request))
    session.commit()
    return RedirectResponse(f"/jobs/{job_id}", 303)


@app.post("/jobs/{job_id}/cancel")
def cancel_run(request: Request, session: Database, login: OperatorForm, job_id: int) -> Response:
    job = get_job(session, job_id)
    if jobs.cancel(session, job, login.user.username) and job.confirmed_at:
        detail = describe(job)
        security.audit(session, login.user.username, "run stopped", detail, client_ip(request))
    session.commit()
    return RedirectResponse(f"/jobs/{job_id}", 303)


@app.post("/jobs/{job_id}/release")
def release_locks(request: Request, session: Database, login: AdminForm, job_id: int) -> Response:
    job = get_job(session, job_id)
    if job.status != JobStatus.INTERRUPTED:
        raise HTTPException(409, "Only an interrupted job can keep servers locked.")
    if jobs.release_hosts(session, job_id):
        detail = describe(job)
        security.audit(session, login.user.username, "servers unlocked", detail, client_ip(request))
    session.commit()
    return RedirectResponse(f"/jobs/{job_id}", 303)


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

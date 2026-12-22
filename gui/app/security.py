"""Passwords, login sessions, login rate limiting and the audit log."""

import hashlib
import secrets
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuditEvent, LoginFailure, LoginSession, User, now

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
FAILURE_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_USER_AND_IP = 5
MAX_FAILURES_PER_IP = 20

_hasher = PasswordHasher()
# Checked when a username doesn't exist, so that both cases take equally long.
_dummy_hash = _hasher.hash(secrets.token_hex())


class LoginBlocked(Exception):
    pass


def password_problem(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"The password must have at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"The password can have at most {MAX_PASSWORD_LENGTH} characters."
    return None


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def find_user(session: Session, username: str) -> User | None:
    return session.scalar(select(User).where(func.lower(User.username) == username.strip().lower()))


def authenticate(session: Session, username: str, password: str, ip: str) -> User | None:
    """Return the user, or None. Raises LoginBlocked after too many failures."""
    username = username.strip().lower()[:100]
    since = now() - FAILURE_WINDOW
    recent = select(func.count()).where(LoginFailure.ip == ip, LoginFailure.at > since)
    if (
        session.scalar(recent) >= MAX_FAILURES_PER_IP
        or session.scalar(recent.where(LoginFailure.username == username))
        >= MAX_FAILURES_PER_USER_AND_IP
    ):
        raise LoginBlocked

    user = find_user(session, username)
    password_ok = len(password) <= MAX_PASSWORD_LENGTH and verify_password(
        user.password_hash if user else _dummy_hash, password
    )
    if user is None or not password_ok or not user.active:
        session.add(LoginFailure(username=username, ip=ip))
        return None

    session.execute(
        delete(LoginFailure).where(LoginFailure.ip == ip, LoginFailure.username == username)
    )
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.last_login_at = now()
    return user


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_login_session(session: Session, user: User) -> str:
    token = secrets.token_urlsafe(32)
    session.add(
        LoginSession(
            token_hash=_hash_token(token),
            user_id=user.id,
            csrf_token=secrets.token_urlsafe(32),
            expires_at=now() + timedelta(hours=get_settings().session_hours),
        )
    )
    return token


def load_login_session(session: Session, token: str) -> LoginSession | None:
    login = session.get(LoginSession, _hash_token(token))
    if login is None or login.expires_at <= now() or not login.user.active:
        return None
    return login


def end_sessions(session: Session, user_id: int, keep: str | None = None) -> None:
    query = delete(LoginSession).where(LoginSession.user_id == user_id)
    if keep:
        query = query.where(LoginSession.token_hash != keep)
    session.execute(query)


def audit(session: Session, actor: str, action: str, detail: str = "", ip: str = "") -> None:
    session.add(AuditEvent(actor=actor, action=action, detail=detail, ip=ip))

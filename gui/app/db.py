from collections.abc import Iterator
from contextlib import contextmanager
from functools import cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session

from app.config import get_settings


@cache
def get_engine() -> Engine:
    return create_engine(get_settings().database_url, pool_pre_ping=True)


def get_session() -> Iterator[Session]:
    """FastAPI dependency. Handlers commit explicitly."""
    with Session(get_engine()) as session:
        yield session


@contextmanager
def transaction() -> Iterator[Session]:
    with Session(get_engine()) as session, session.begin():
        yield session

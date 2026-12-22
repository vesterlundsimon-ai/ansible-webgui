import dataclasses
import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

# The tests delete everything in this database.
os.environ["DATABASE_URL"] = os.environ.get(
    "TEST_DATABASE_URL", "postgresql+psycopg://postgres:test@127.0.0.1:5432/webgui_test"
)
os.environ["ANSIBLE_DIR"] = str(ROOT / "ansible")
os.environ["DATA_MODE"] = "mock"

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.db import get_engine, transaction  # noqa: E402
from app.models import Base, Role, User  # noqa: E402
from app.security import hash_password  # noqa: E402
from app.web import app  # noqa: E402

PASSWORD = "correct horse battery"
PASSWORD_HASH = hash_password(PASSWORD)
SAME_ORIGIN = {"sec-fetch-site": "same-origin"}


@pytest.fixture(scope="session", autouse=True)
def schema():
    if "test" not in get_settings().database_url.database:
        pytest.exit("The name of the test database must contain 'test'.")
    with get_engine().begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    command.upgrade(Config(ROOT / "gui" / "alembic.ini"), "head")


@pytest.fixture(autouse=True)
def empty_tables(schema):
    tables = ", ".join(table.name for table in Base.metadata.sorted_tables)
    with get_engine().begin() as connection:
        connection.execute(text(f"TRUNCATE {tables} RESTART IDENTITY"))


@pytest.fixture
def settings():
    return get_settings()


class Browser(TestClient):
    """A client that behaves like a browser on our own site."""

    def __init__(self):
        super().__init__(app, base_url="https://gui.test", headers=SAME_ORIGIN)

    def login(self, username, password=PASSWORD):
        return self.post(
            "/login", data={"username": username, "password": password}, follow_redirects=False
        )

    def csrf(self):
        return re.search(r'name="csrf_token" value="([^"]+)"', self.get("/account").text)[1]

    def submit(self, path, **data):
        return self.post(path, data={"csrf_token": self.csrf(), **data}, follow_redirects=False)


@pytest.fixture
def browser():
    return Browser()


@pytest.fixture
def log_in_as():
    def make(role: Role, username: str | None = None) -> Browser:
        username = username or f"test-{role}"
        with transaction() as session:
            session.add(User(username=username, password_hash=PASSWORD_HASH, role=role))
        browser = Browser()
        assert browser.login(username).status_code == 303
        return browser

    return make


@pytest.fixture
def live(settings, tmp_path):
    """Settings for a temporary Ansible folder with the real playbooks."""

    def make(inventory: str):
        folder = tmp_path / "ansible"
        (folder / "inventory").mkdir(parents=True, exist_ok=True)
        for name in ("playbooks", "library", "ansible.cfg"):
            if not (folder / name).exists():
                (folder / name).symlink_to(ROOT / "ansible" / name)
        (folder / "inventory/hosts.yml").write_text(inventory)
        return dataclasses.replace(
            settings,
            mock_data=False,
            ansible_dir=folder,
            ssh_key_file=tmp_path / "ssh_key",
            vault_password_file=tmp_path / "vault",
        )

    return make

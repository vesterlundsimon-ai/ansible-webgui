"""Settings, read once from the environment. Secrets are read from files."""

import os
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from zoneinfo import ZoneInfo

from sqlalchemy import URL, make_url


@dataclass(frozen=True)
class Settings:
    database_url: URL
    mock_data: bool
    ansible_dir: Path
    ssh_key_file: Path
    vault_password_file: Path
    ping_interval: int
    collect_interval: int
    history_days: int
    parallel_runs: int
    run_timeout: int
    session_hours: int
    timezone: ZoneInfo

    @property
    def inventory(self) -> Path:
        folder = "inventory-mock" if self.mock_data else "inventory"
        return self.ansible_dir / folder / "hosts.yml"


def _minutes(name: str, default: int) -> int:
    value = int(os.environ.get(name, default))
    if value < 1:
        raise ValueError(f"{name} must be at least 1 minute")
    return value * 60


def _database_url() -> URL:
    if url := os.environ.get("DATABASE_URL"):
        return make_url(url)
    password = Path(os.environ["DB_PASSWORD_FILE"]).read_text().strip()
    return URL.create(
        "postgresql+psycopg",
        username=os.environ.get("DB_USER", "webgui"),
        password=password,
        host=os.environ.get("DB_HOST", "db"),
        database=os.environ.get("DB_NAME", "webgui"),
    )


@cache
def get_settings() -> Settings:
    mode = os.environ.get("DATA_MODE", "mock")
    if mode not in ("mock", "live"):
        raise ValueError("DATA_MODE must be 'mock' or 'live'")
    return Settings(
        database_url=_database_url(),
        mock_data=mode == "mock",
        ansible_dir=Path(os.environ.get("ANSIBLE_DIR", "/repo/ansible")),
        ssh_key_file=Path(os.environ.get("SSH_KEY_FILE", "/run/secrets/worker/ssh_key")),
        vault_password_file=Path(
            os.environ.get("VAULT_PASSWORD_FILE", "/run/secrets/worker/vault_password")
        ),
        ping_interval=_minutes("PING_INTERVAL_MINUTES", 5),
        collect_interval=_minutes("COLLECT_INTERVAL_MINUTES", 360),
        history_days=int(os.environ.get("HISTORY_DAYS", 90)),
        parallel_runs=max(1, int(os.environ.get("PARALLEL_RUNS", 3))),
        run_timeout=_minutes("RUN_TIMEOUT_MINUTES", 120),
        session_hours=int(os.environ.get("SESSION_HOURS", 10)),
        timezone=ZoneInfo(os.environ.get("TIMEZONE") or "UTC"),
    )

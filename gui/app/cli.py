"""Command line tools: python -m app.cli create-admin NAME"""

import argparse
import getpass
import sys

from app.db import transaction
from app.models import Role, User
from app.security import audit, end_sessions, find_user, hash_password, password_problem


def set_admin(username: str, password: str) -> str:
    if problem := password_problem(password):
        raise SystemExit(problem)
    with transaction() as session:
        user = find_user(session, username)
        if user:
            user.password_hash = hash_password(password)
            user.role, user.active = Role.ADMIN, True
            end_sessions(session, user.id)
            result = "reset"
        else:
            session.add(
                User(username=username, password_hash=hash_password(password), role=Role.ADMIN)
            )
            result = "created"
        audit(session, "command line", f"admin {result}", username)
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser(
        "create-admin", help="create an admin, or reset an account you are locked out of"
    )
    create.add_argument("username")
    args = parser.parse_args()

    if sys.stdin.isatty():
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat password: "):
            raise SystemExit("The passwords don't match.")
    else:
        password = sys.stdin.readline().rstrip("\n")
    print(f"Admin {args.username} {set_admin(args.username.strip(), password)}.")


if __name__ == "__main__":
    main()

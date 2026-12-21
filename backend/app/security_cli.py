"""Provision a reviewer/admin account from a trusted local shell.

Usage: python -m app.security_cli --email reviewer@example.com --username reviewer --role reviewer
The password is prompted securely and is never accepted as a command-line argument.
"""

import argparse
import getpass

from sqlalchemy import select

from app.db import SessionLocal
from app.models import User
from app.security import hash_password


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create a Code Passport reviewer/admin account"
    )
    parser.add_argument("--email", required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--role", choices=("reviewer", "admin"), default="reviewer")
    args = parser.parse_args()
    password = getpass.getpass("New account password (minimum 12 characters): ")
    if len(password) < 12:
        parser.error("Password must contain at least 12 characters")
    with SessionLocal() as db:
        exists = db.scalar(
            select(User).where(
                (User.email == args.email.lower()) | (User.username == args.username)
            )
        )
        if exists:
            parser.error("Email or username already exists")
        db.add(
            User(
                email=args.email.lower(),
                username=args.username,
                password_hash=hash_password(password),
                role=args.role,
                is_active=True,
            )
        )
        db.commit()
    print(f"Created {args.role} account for {args.email}")


if __name__ == "__main__":
    main()

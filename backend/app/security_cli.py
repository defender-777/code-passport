"""Provision reviewer/admin accounts from a trusted local shell.

Usage:
    python -m app.security_cli --email admin@example.com --username admin --role admin
    python -m app.security_cli --email reviewer@example.com --username reviewer --role reviewer

- The password is prompted securely and is never accepted as a command-line
  argument or stored anywhere in plain text.
- Execution is idempotent: provisioning an account that already holds the
  requested role succeeds without side effects.
- Existing accounts are only elevated when ``--promote`` is passed, and every
  promotion is recorded in the append-only role audit log. There is no public
  admin registration and no default credential.
"""

import argparse
import getpass

from sqlalchemy import select

from app.db import SessionLocal
from app.models import RoleAuditLog, User
from app.security import hash_password


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create a Code Passport reviewer/admin account"
    )
    parser.add_argument("--email", required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--role", choices=("reviewer", "admin"), default="reviewer")
    parser.add_argument(
        "--promote",
        action="store_true",
        help="Change the role of an existing account instead of failing",
    )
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
            if exists.role == args.role and exists.is_active:
                print(
                    f"Account {args.email} already has the {args.role} role; "
                    "nothing to do (idempotent run)"
                )
                return
            if not args.promote:
                parser.error(
                    "Email or username already exists "
                    "(use --promote to change an existing account's role)"
                )
            previous_role = exists.role
            exists.role = args.role
            db.add(
                RoleAuditLog(
                    admin_id=None,
                    target_user_id=exists.id,
                    previous_role=previous_role,
                    new_role=args.role,
                    reason="Trusted local CLI provisioning",
                )
            )
            db.commit()
            print(
                f"Updated {args.email} role from {previous_role} to {args.role}"
            )
            return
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

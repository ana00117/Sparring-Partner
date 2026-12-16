import sqlite3
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException

from .db import get_db


@dataclass(frozen=True)
class User:
    id: int
    tenant_id: int
    email: str
    role: str


def current_user(
    authorization: str | None = Header(default=None),
    conn: sqlite3.Connection = Depends(get_db),
) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    row = conn.execute(
        "SELECT id, tenant_id, email, role FROM users WHERE token = ?",
        (authorization.removeprefix("Bearer "),),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    return User(**dict(row))


def require_admin(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user

import sqlite3
from collections.abc import Iterator

from fastapi import Request

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id),
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'member',
    token TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id),
    number TEXT NOT NULL,
    customer TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    notes TEXT NOT NULL DEFAULT ''
);
"""

INVOICE_FIELDS = "id, number, customer, amount_cents, status, notes"


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path: str) -> None:
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
    finally:
        conn.close()


def get_db(request: Request) -> Iterator[sqlite3.Connection]:
    conn = connect(request.app.state.db_path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def find_invoice(conn: sqlite3.Connection, tenant_id: int, invoice_id: int) -> sqlite3.Row | None:
    return conn.execute(
        f"SELECT {INVOICE_FIELDS} FROM invoices WHERE id = ? AND tenant_id = ?",
        (invoice_id, tenant_id),
    ).fetchone()


def list_invoices(conn: sqlite3.Connection, tenant_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        f"SELECT {INVOICE_FIELDS} FROM invoices WHERE tenant_id = ? ORDER BY id",
        (tenant_id,),
    ).fetchall()


def load_invoice(conn: sqlite3.Connection, invoice_id: int) -> sqlite3.Row | None:
    return conn.execute(
        f"SELECT tenant_id, {INVOICE_FIELDS} FROM invoices WHERE id = ?",
        (invoice_id,),
    ).fetchone()

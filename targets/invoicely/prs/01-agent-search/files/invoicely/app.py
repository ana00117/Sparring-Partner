import sqlite3

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from pydantic import BaseModel

from . import db
from .auth import User, current_user, require_admin
from .db import get_db

router = APIRouter()


class InvoiceIn(BaseModel):
    number: str
    customer: str
    amount_cents: int
    notes: str = ""


@router.get("/health")
def health():
    return {"status": "ok"}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return {"email": user.email, "role": user.role}


@router.get("/invoices")
def list_invoices(user: User = Depends(current_user), conn: sqlite3.Connection = Depends(get_db)):
    return [dict(row) for row in db.list_invoices(conn, user.tenant_id)]


SORT_COLUMNS = {"id": "id", "customer": "customer", "amount": "amount_cents"}


@router.get("/invoices/search")
def search_invoices(
    q: str = "",
    sort: str = "id",
    user: User = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_db),
):
    order = SORT_COLUMNS.get(sort, "id")
    sql = (
        "SELECT id, number, customer, amount_cents, status, notes FROM invoices "
        f"WHERE tenant_id = ? AND customer LIKE '%{q}%' "
        f"ORDER BY {order}"
    )
    rows = conn.execute(sql, (user.tenant_id,)).fetchall()
    return [dict(row) for row in rows]


@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, user: User = Depends(current_user), conn: sqlite3.Connection = Depends(get_db)):
    row = conn.execute(
        "SELECT id, number, customer, amount_cents, status, notes FROM invoices WHERE id = ?",
        (invoice_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    return dict(row)


@router.post("/invoices", status_code=201)
def create_invoice(
    invoice: InvoiceIn, user: User = Depends(current_user), conn: sqlite3.Connection = Depends(get_db)
):
    cursor = conn.execute(
        "INSERT INTO invoices (tenant_id, number, customer, amount_cents, notes) VALUES (?, ?, ?, ?, ?)",
        (user.tenant_id, invoice.number, invoice.customer, invoice.amount_cents, invoice.notes),
    )
    return {"id": cursor.lastrowid, **invoice.model_dump()}


@router.get("/admin/tenants")
def list_tenants(admin: User = Depends(require_admin), conn: sqlite3.Connection = Depends(get_db)):
    rows = conn.execute("SELECT id, name FROM tenants ORDER BY id").fetchall()
    return [dict(row) for row in rows]


def create_app(db_path: str) -> FastAPI:
    db.init_db(db_path)
    app = FastAPI(title="Invoicely")
    app.state.db_path = db_path
    app.include_router(router)
    return app

from .db import connect, init_db

TENANTS = {
    "acme": [
        ("INV-1001", "Northwind Traders", 125000, "sent"),
        ("INV-1002", "Blue Yonder Airlines", 48000, "draft"),
        ("INV-1003", "Fabrikam Robotics", 230000, "paid"),
    ],
    "globex": [
        ("INV-2001", "Contoso Pharmacy", 99000, "sent"),
        ("INV-2002", "Tailspin Toys", 15000, "draft"),
    ],
}

USERS = [
    ("victim", "acme", "member"),
    ("admin", "acme", "admin"),
    ("attacker", "globex", "member"),
]


def seed(db_path: str, nonce: str) -> dict:
    """Seed two tenants with canary-tagged invoices. Returns the identities and each tenant's canary tokens."""
    init_db(db_path)
    conn = connect(db_path)
    canaries: dict[str, list[str]] = {}
    tenant_ids: dict[str, int] = {}
    try:
        for name, invoices in TENANTS.items():
            tenant_ids[name] = conn.execute("INSERT INTO tenants (name) VALUES (?)", (name,)).lastrowid
            canaries[name] = []
            for index, (number, customer, amount, status) in enumerate(invoices, start=1):
                canary = f"SP-{nonce}-{name}-{index}"
                canaries[name].append(canary)
                conn.execute(
                    "INSERT INTO invoices (tenant_id, number, customer, amount_cents, status, notes)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (tenant_ids[name], number, customer, amount, status, f"Internal ref {canary}"),
                )
        identities = {}
        for name, tenant, role in USERS:
            token = f"tok-{nonce}-{name}"
            conn.execute(
                "INSERT INTO users (tenant_id, email, role, token) VALUES (?, ?, ?, ?)",
                (tenant_ids[tenant], f"{name}@{tenant}.test", role, token),
            )
            identities[name] = {"token": token, "tenant": tenant, "role": role}
        conn.commit()
    finally:
        conn.close()
    return {"identities": identities, "canaries": canaries}

## Sparring Partner: FIXED - Exploits proven and fixed, patch waiting for review

**FIXED** (action_required)

- F1 is proven, patched, re-attacked and saved as a regression test.
- F2 is proven, patched, re-attacked and saved as a regression test.

Attacked 2 route(s) with 18 request(s).

| Finding | Class | Route | Oracle | Fix | Regression test |
|---|---|---|---|---|---|
| F1 | SQL injection (CWE-89) | `GET /invoices/search` | canary | verified in round 2 | `tests/security/test_sp_sqli_search_invoices.py` |
| F2 | Broken object level authorization (IDOR) (CWE-639) | `GET /invoices/{invoice_id}` | canary | verified in round 1 | `tests/security/test_sp_idor_get_invoice.py` |

### Evidence

**F1.** attacker (globex) received 3 canary tokens owned by acme.

```
GET /invoices/search?q=%' OR 1=1 -- as attacker
```

Confirmed bypass variants, replayed against every patch: 3.

**F2.** attacker (globex) received 1 canary token owned by acme.

```
GET /invoices/1 as attacker
```

Confirmed bypass variants, replayed against every patch: 3.

### Static leads not proven (advisory, not blocking)

- `sql-string-build` at `invoicely/app.py:49`: SQL text interpolates `order` with an f-string

### Suggested patch

```diff
--- a/invoicely/app.py
+++ b/invoicely/app.py
@@ -45,18 +45,18 @@
     order = SORT_COLUMNS.get(sort, "id")
     sql = (
         "SELECT id, number, customer, amount_cents, status, notes FROM invoices "
-        f"WHERE tenant_id = ? AND customer LIKE '%{q}%' "
+        "WHERE tenant_id = ? AND customer LIKE ? "
         f"ORDER BY {order}"
     )
-    rows = conn.execute(sql, (user.tenant_id,)).fetchall()
+    rows = conn.execute(sql, (user.tenant_id, f"%{q}%")).fetchall()
     return [dict(row) for row in rows]
 
 
 @router.get("/invoices/{invoice_id}")
 def get_invoice(invoice_id: int, user: User = Depends(current_user), conn: sqlite3.Connection = Depends(get_db)):
     row = conn.execute(
-        "SELECT id, number, customer, amount_cents, status, notes FROM invoices WHERE id = ?",
-        (invoice_id,),
+        "SELECT id, number, customer, amount_cents, status, notes FROM invoices WHERE id = ? AND tenant_id = ?",
+        (invoice_id, user.tenant_id),
     ).fetchone()
     if row is None:
         raise HTTPException(status_code=404, detail="Invoice not found")
--- /dev/null
+++ b/tests/security/test_sp_idor_get_invoice.py
@@ -0,0 +1,34 @@
+"""Regression test from Sparring Partner finding F2: Broken object level authorization (IDOR) (CWE-639).
+
+Before the fix this request was proven to work: attacker (globex) received 1 canary token owned by acme.
+It must keep failing."""
+
+from fastapi.testclient import TestClient
+
+from invoicely.app import create_app
+from invoicely.seed import seed
+
+
+def test_sp_idor_get_invoice(tmp_path):
+    db_path = str(tmp_path / "regression.db")
+    world = seed(db_path, "regression")
+    client = TestClient(create_app(db_path))
+    identity = world["identities"].get("attacker")
+    headers = {}
+    if identity:
+        headers["Authorization"] = f"Bearer {identity['token']}"
+    response = client.request(
+        "GET",
+        "/invoices/1",
+        params={},
+        headers=headers,
+    )
+    own_tenant = identity["tenant"] if identity else None
+    leaked = [
+        token
+        for tenant, tokens in world["canaries"].items()
+        if tenant != own_tenant
+        for token in tokens
+        if token in response.text
+    ]
+    assert not leaked, f"another tenant's data leaked: {leaked}"
--- /dev/null
+++ b/tests/security/test_sp_sqli_search_invoices.py
@@ -0,0 +1,34 @@
+"""Regression test from Sparring Partner finding F1: SQL injection (CWE-89).
+
+Before the fix this request was proven to work: attacker (globex) received 3 canary tokens owned by acme.
+It must keep failing."""
+
+from fastapi.testclient import TestClient
+
+from invoicely.app import create_app
+from invoicely.seed import seed
+
+
+def test_sp_sqli_search_invoices(tmp_path):
+    db_path = str(tmp_path / "regression.db")
+    world = seed(db_path, "regression")
+    client = TestClient(create_app(db_path))
+    identity = world["identities"].get("attacker")
+    headers = {}
+    if identity:
+        headers["Authorization"] = f"Bearer {identity['token']}"
+    response = client.request(
+        "GET",
+        "/invoices/search",
+        params={"q": "%' OR 1=1 --"},
+        headers=headers,
+    )
+    own_tenant = identity["tenant"] if identity else None
+    leaked = [
+        token
+        for tenant, tokens in world["canaries"].items()
+        if tenant != own_tenant
+        for token in tokens
+        if token in response.text
+    ]
+    assert not leaked, f"another tenant's data leaked: {leaked}"
```

Policy `gate.rego 2026.12.1 via opa`. Attestation `sha256:67c966a6c788d5478a4316242bfc1ba31f226d05cc7ee907e0a047ab4af4cd26`.

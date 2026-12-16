"""Static leads on the changed lines. A lead points the red agent somewhere; it never blocks a merge on its own."""

import ast
import re

from sparring.domain.manifest import Manifest
from sparring.domain.model import Lead, Route

SQL = re.compile(r"\b(select|insert|update|delete)\b.+\b(from|into|set|where)\b", re.IGNORECASE | re.DOTALL)


def find_leads(source: str, file: str, changed: set[int], manifest: Manifest, routes: list[Route]) -> list[Lead]:
    tree = ast.parse(source)
    owner = _enclosing_functions(tree)
    leads: dict[tuple[str, int], Lead] = {}

    def add(rule: str, cwe: str, line: int, message: str, handler: str | None = None) -> None:
        lead = Lead(rule=rule, cwe=cwe, file=file, line=line, handler=handler or owner.get(line), message=message)
        leads.setdefault((rule, line), lead)

    nested = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            text = "".join(v.value for v in node.values if isinstance(v, ast.Constant))
            if SQL.search(text):
                for value in node.values:
                    if isinstance(value, ast.FormattedValue) and value.value.lineno in changed:
                        add(
                            "sql-string-build",
                            "CWE-89",
                            value.value.lineno,
                            f"SQL text interpolates `{ast.unparse(value.value)}` with an f-string",
                        )
            _tenant_scope(node, text, changed, manifest, add)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in nested:
            _tenant_scope(node, node.value, changed, manifest, add)
        elif (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Mod | ast.Add)
            and node.lineno in changed
            and (_sql_constant(node.left) or _sql_constant(node.right))
        ):
            add("sql-string-build", "CWE-89", node.lineno, "SQL text built with string concatenation or %")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and _sql_constant(node.func.value)
            and node.lineno in changed
        ):
            add("sql-string-build", "CWE-89", node.lineno, "SQL text built with str.format")

    for route in routes:
        rule = manifest.protected_by(route.path)
        touched = changed.intersection(range(route.line, route.end_line + 1))
        if rule and touched and not _references(tree, route, manifest.admin_dependency):
            add(
                "missing-authz",
                "CWE-862",
                route.line,
                f"{route.key} is covered by the {rule.path} rule but never calls {manifest.admin_dependency}",
                route.handler,
            )
    return sorted(leads.values(), key=lambda lead: (lead.line, lead.rule))


def _tenant_scope(node: ast.expr, text: str, changed: set[int], manifest: Manifest, add) -> None:
    tenancy = manifest.tenancy
    lines = set(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    parts = re.split(r"\bwhere\b", text, maxsplit=1, flags=re.IGNORECASE)
    if not lines & changed or len(parts) < 2:
        return
    where = re.split(r"\b(?:order|group|limit)\b", parts[1], maxsplit=1, flags=re.IGNORECASE)[0]
    for table in tenancy.tables:
        if re.search(rf"\bfrom\s+{re.escape(table)}\b", parts[0], re.IGNORECASE) and tenancy.column not in where:
            add(
                "missing-tenant-scope",
                "CWE-639",
                node.lineno,
                f"query on {table} filters without {tenancy.column}",
            )


def _sql_constant(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(SQL.search(node.value))


def _references(tree: ast.Module, route: Route, name: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == route.handler:
            signature = [*node.decorator_list, *node.args.defaults, *node.args.kw_defaults]
            return any(isinstance(n, ast.Name) and n.id == name for part in signature if part for n in ast.walk(part))
    return False


def _enclosing_functions(tree: ast.Module) -> dict[int, str]:
    owner = {}
    defs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]
    for node in sorted(defs, key=lambda n: n.end_lineno - n.lineno, reverse=True):
        for line in range(node.lineno, node.end_lineno + 1):
            owner[line] = node.name
    return owner

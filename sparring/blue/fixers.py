"""Rule-based fixers for the offline blue agent.

Each fixer returns a ladder of candidate patches, smallest first. The saga tries one rung per round and only
climbs when the re-attack rejects the patch. The SQL injection ladder starts with an input filter on purpose:
it is the patch a hurried human writes, and the bypass variants are there to prove it is not enough.
"""

import ast
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from sparring.domain.manifest import Manifest
from sparring.domain.model import FileEdit, Finding

from . import source as src

TRAILING_CLAUSE = re.compile(r"\s(ORDER\s+BY|GROUP\s+BY|LIMIT)\b", re.IGNORECASE)
QUOTED_INTERPOLATION = re.compile(r"'([^'{}\"]*)\{([A-Za-z_][\w.]*)\}([^'{}\"]*)'")
FSTRING_PIECE = re.compile(r"\bf([\"'])((?:(?!\1).)*)\1")
SENTINEL = "\x00"


@dataclass(frozen=True)
class Candidate:
    approach: str
    edits: tuple[FileEdit, ...]


class Fixer(ABC):
    strategy: ClassVar[str]

    @abstractmethod
    def candidates(self, finding: Finding, workspace: Path, manifest: Manifest) -> list[Candidate]: ...

    @staticmethod
    def _load(finding: Finding, workspace: Path) -> tuple[str, ast.Module, ast.FunctionDef | None]:
        source = (workspace / finding.route.file).read_text()
        tree = ast.parse(source)
        return source, tree, src.find_function(tree, finding.route.handler)


class TenantScopeFixer(Fixer):
    strategy = "idor"

    def candidates(self, finding: Finding, workspace: Path, manifest: Manifest) -> list[Candidate]:
        source, _, func = self._load(finding, workspace)
        tenancy = manifest.tenancy
        if func is None or tenancy.principal.split(".")[0] not in src.argument_names(func):
            return []
        for call in src.execute_calls(func):
            sql_node = call.args[0]
            params = call.args[1] if len(call.args) > 1 else None
            if not (isinstance(sql_node, ast.Constant) and isinstance(sql_node.value, str)):
                continue
            if params is not None and not isinstance(params, ast.Tuple | ast.List):
                continue
            table = self._unscoped_table(sql_node.value, manifest)
            if table is None:
                continue
            sql = sql_node.value
            trailing = TRAILING_CLAUSE.search(sql)
            position = trailing.start() if trailing else len(sql)
            sql_text = src.segment(source, sql_node)
            new_sql_text = src.insert_into_literal(sql_text, position, f" AND {tenancy.column} = ?")
            if new_sql_text is None:
                continue
            items = [src.segment(source, e) for e in params.elts] if params is not None else []
            items.insert(sql[:position].count("?"), tenancy.principal)
            call_text = src.segment(source, call)
            new_call = call_text.replace(sql_text, new_sql_text, 1)
            if params is not None:
                params_text = src.segment(source, params)
                cut = new_call.rfind(params_text)
                new_call = new_call[:cut] + src.render_tuple(items) + new_call[cut + len(params_text) :]
            else:
                new_call = f"{new_call[:-1].rstrip()}, {src.render_tuple(items)})"
            edit = FileEdit(path=finding.route.file, old=call_text, new=new_call)
            return [Candidate(f"Scope the {table} query to {tenancy.principal}", (edit,))]
        return []

    @staticmethod
    def _unscoped_table(sql: str, manifest: Manifest) -> str | None:
        parts = re.split(r"\bwhere\b", sql, maxsplit=1, flags=re.IGNORECASE)
        if len(parts) < 2:
            return None
        where = TRAILING_CLAUSE.split(parts[1], maxsplit=1)[0]
        if manifest.tenancy.column in where or re.search(r"\bor\b", where, re.IGNORECASE):
            return None
        return next(
            (t for t in manifest.tenancy.tables if re.search(rf"\bfrom\s+{re.escape(t)}\b", parts[0], re.IGNORECASE)),
            None,
        )


class ParameterizeFixer(Fixer):
    strategy = "sqli"

    def candidates(self, finding: Finding, workspace: Path, manifest: Manifest) -> list[Candidate]:
        source, tree, func = self._load(finding, workspace)
        if func is None or not finding.exploit.query:
            return []
        param = next(iter(finding.exploit.query))
        ladder = []
        guard = self._input_filter(source, tree, func, param, finding.route.file)
        if guard:
            ladder.append(guard)
        bound = self._bind_parameters(source, func, finding.route.file)
        if bound:
            ladder.append(bound)
        return ladder

    def _input_filter(
        self, source: str, tree: ast.Module, func: ast.FunctionDef, param: str, file: str
    ) -> Candidate | None:
        if param not in src.argument_names(func) or "HTTPException" not in src.module_names(tree):
            return None
        body = func.body
        has_docstring = isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant)
        anchor = body[1] if has_docstring and len(body) > 1 else body[0]
        lines = source.splitlines(keepends=True)
        anchor_line = lines[anchor.lineno - 1]
        indent = anchor_line[: len(anchor_line) - len(anchor_line.lstrip())]
        guard = (
            f'{indent}if " or " in {param}.lower() or "--" in {param}:\n'
            f'{indent}    raise HTTPException(status_code=400, detail="Invalid query")\n'
        )
        old = src.lines_between(source, func.lineno, anchor.lineno)
        new = src.lines_between(source, func.lineno, anchor.lineno - 1) + guard + anchor_line
        return Candidate(
            f"Reject {param} values that look like SQL injection", (FileEdit(path=file, old=old, new=new),)
        )

    def _bind_parameters(self, source: str, func: ast.FunctionDef, file: str) -> Candidate | None:
        for call in src.execute_calls(func):
            sql_node, holder = self._sql_expression(func, call)
            params = call.args[1] if len(call.args) > 1 else None
            if sql_node is None or (params is not None and not isinstance(params, ast.Tuple | ast.List)):
                continue
            interpolated = {ast.unparse(v.value) for v in sql_node.values if isinstance(v, ast.FormattedValue)}
            sql_text = src.segment(source, sql_node)
            rewritten, new_values = _bind_quoted(sql_text, interpolated)
            if not new_values:
                continue
            rewritten = FSTRING_PIECE.sub(
                lambda m: m.group(0) if "{" in m.group(2) else f"{m.group(1)}{m.group(2)}{m.group(1)}", rewritten
            )
            existing = [src.segment(source, e) for e in params.elts] if params is not None else []
            if sql_text.count("?") != len(existing):
                continue
            ordered, old_iter, new_iter = [], iter(existing), iter(new_values)
            for char in rewritten:
                if char == "?":
                    ordered.append(next(old_iter))
                elif char == SENTINEL:
                    ordered.append(next(new_iter))
            rewritten = rewritten.replace(SENTINEL, "?")

            first = src.statement_of(func, holder or call)
            last = src.statement_of(func, call)
            region = src.lines_between(source, first.lineno, last.end_lineno)
            new_region = region.replace(sql_text, rewritten, 1)
            if params is not None:
                params_text = src.segment(source, params)
                cut = new_region.rfind(params_text)
                new_region = new_region[:cut] + src.render_tuple(ordered) + new_region[cut + len(params_text) :]
            else:
                call_text = src.segment(source, call)
                new_call = f"{call_text[:-1].rstrip()}, {src.render_tuple(ordered)})"
                new_region = new_region.replace(call_text, new_call, 1)
            edit = FileEdit(path=file, old=region, new=new_region)
            return Candidate("Bind user input as query parameters instead of formatting it into SQL", (edit,))
        return None

    @staticmethod
    def _sql_expression(func: ast.FunctionDef, call: ast.Call) -> tuple[ast.JoinedStr | None, ast.AST | None]:
        first = call.args[0]
        if isinstance(first, ast.JoinedStr):
            return first, None
        if not isinstance(first, ast.Name):
            return None, None
        assignments = [
            n
            for n in ast.walk(func)
            if isinstance(n, ast.Assign)
            and n.lineno < call.lineno
            and any(isinstance(t, ast.Name) and t.id == first.id for t in n.targets)
        ]
        if not assignments:
            return None, None
        latest = max(assignments, key=lambda n: n.lineno)
        return (latest.value, latest) if isinstance(latest.value, ast.JoinedStr) else (None, None)


def _bind_quoted(sql_text: str, interpolated: set[str]) -> tuple[str, list[str]]:
    """Swap each quoted {name} for a placeholder and return the Python expressions to bind in its place."""
    values: list[str] = []

    def bind(match: re.Match) -> str:
        prefix, name, suffix = match.groups()
        if name not in interpolated:
            return match.group(0)
        values.append(name if not prefix and not suffix else f'f"{prefix}{{{name}}}{suffix}"')
        return SENTINEL

    return QUOTED_INTERPOLATION.sub(bind, sql_text), values


class RequireRoleFixer(Fixer):
    strategy = "missing-authz"

    def candidates(self, finding: Finding, workspace: Path, manifest: Manifest) -> list[Candidate]:
        source, tree, func = self._load(finding, workspace)
        dependency = manifest.admin_dependency
        if func is None or not {dependency, "Depends"} <= src.module_names(tree):
            return []
        for decorator in func.decorator_list:
            if not (isinstance(decorator, ast.Call) and decorator.args):
                continue
            path = decorator.args[0]
            if not (isinstance(path, ast.Constant) and path.value == finding.route.path):
                continue
            if any(k.arg == "dependencies" for k in decorator.keywords):
                return []
            text = src.segment(source, decorator)
            new = f"{text[:-1].rstrip().rstrip(',')}, dependencies=[Depends({dependency})])"
            edit = FileEdit(path=finding.route.file, old=f"@{text}", new=f"@{new}")
            return [Candidate(f"Require {dependency} on {finding.route.key}", (edit,))]
        return []


class FixerRegistry:
    def __init__(self, fixers: list[Fixer] | None = None):
        self._fixers = {f.strategy: f for f in fixers or []}

    def get(self, strategy: str) -> Fixer | None:
        return self._fixers.get(strategy)


def default_fixers() -> FixerRegistry:
    return FixerRegistry([TenantScopeFixer(), ParameterizeFixer(), RequireRoleFixer()])

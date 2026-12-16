"""Small source-editing helpers shared by the rule-based fixers. They work on exact source text so a patch keeps
the author's formatting and reads like a human edit."""

import ast
import io
import tokenize


def find_function(tree: ast.Module, name: str) -> ast.FunctionDef | None:
    return next(
        (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name == name),
        None,
    )


def argument_names(func: ast.FunctionDef) -> set[str]:
    args = func.args
    return {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}


def module_names(tree: ast.Module) -> set[str]:
    names = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            names.update(a.asname or a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return names


def execute_calls(func: ast.FunctionDef) -> list[ast.Call]:
    calls = [
        n
        for n in ast.walk(func)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "execute" and n.args
    ]
    return sorted(calls, key=lambda c: (c.lineno, c.col_offset))


def segment(source: str, node: ast.AST) -> str:
    return ast.get_source_segment(source, node)


def statement_of(func: ast.FunctionDef, node: ast.AST) -> ast.stmt:
    containing = [
        s
        for s in ast.walk(func)
        if isinstance(s, ast.stmt) and s is not func and s.lineno <= node.lineno and s.end_lineno >= node.end_lineno
    ]
    return min(containing, key=lambda s: s.end_lineno - s.lineno)


def lines_between(source: str, first: int, last: int) -> str:
    return "".join(source.splitlines(keepends=True)[first - 1 : last])


def render_tuple(items: list[str]) -> str:
    if len(items) == 1:
        return f"({items[0]},)"
    return f"({', '.join(items)})"


def string_pieces(text: str) -> list[tuple[int, int, str]]:
    """Start offset, end offset and value of each plain string literal in an expression's source text."""
    wrapped = f"({text})"
    starts = [0]
    for line in wrapped.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    pieces = []
    for token in tokenize.generate_tokens(io.StringIO(wrapped).readline):
        if token.type == tokenize.STRING:
            begin = starts[token.start[0] - 1] + token.start[1] - 1
            end = starts[token.end[0] - 1] + token.end[1] - 1
            pieces.append((begin, end, ast.literal_eval(token.string)))
    return pieces


def insert_into_literal(text: str, position: int, addition: str) -> str | None:
    """Insert `addition` at `position` of the string value that `text` (one or more literals) evaluates to."""
    offset = 0
    for begin, end, value in string_pieces(text):
        if position <= offset + len(value):
            token = text[begin:end]
            if "\\" in token or token[0] not in "'\"":
                return None
            quote = 3 if token[:3] in ('"""', "'''") else 1
            cut = begin + quote + position - offset
            return text[:cut] + addition + text[cut:]
        offset += len(value)
    return None

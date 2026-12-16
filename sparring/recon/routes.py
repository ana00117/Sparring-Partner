import ast
import re

from sparring.domain.model import Param, Route

HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
PRIMITIVES = {"str", "int", "float", "bool"}
INJECTED = {"Depends", "Header", "Body", "Security", "Cookie", "File", "Form"}
PATH_PARAM = re.compile(r"{(\w+)(?::\w+)?}")


def extract_routes(source: str, file: str) -> list[Route]:
    routes = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for decorator in node.decorator_list:
            route = _route_from_decorator(decorator, node, file)
            if route:
                routes.append(route)
    return sorted(routes, key=lambda r: r.line)


def _route_from_decorator(decorator: ast.expr, node: ast.FunctionDef, file: str) -> Route | None:
    if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
        return None
    if decorator.func.attr not in HTTP_METHODS or not decorator.args:
        return None
    path = decorator.args[0]
    if not (isinstance(path, ast.Constant) and isinstance(path.value, str)):
        return None
    first_line = min(d.lineno for d in node.decorator_list)
    return Route(
        method=decorator.func.attr.upper(),
        path=path.value,
        handler=node.name,
        file=file,
        line=first_line,
        end_line=node.end_lineno,
        params=tuple(_params(node, path.value)),
    )


def _params(node: ast.FunctionDef, path: str) -> list[Param]:
    path_names = set(PATH_PARAM.findall(path))
    positional = node.args.posonlyargs + node.args.args
    defaults = [None] * (len(positional) - len(node.args.defaults)) + list(node.args.defaults)
    pairs = list(zip(positional, defaults, strict=True)) + list(
        zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True)
    )
    params = []
    for arg, default in pairs:
        if _is_injected(default):
            continue
        kind = _type_name(arg.annotation, default)
        if arg.arg in path_names:
            params.append(Param(name=arg.arg, location="path", type=kind or "str"))
        elif kind in PRIMITIVES:
            params.append(Param(name=arg.arg, location="query", type=kind))
    return params


def _is_injected(default: ast.expr | None) -> bool:
    if not isinstance(default, ast.Call):
        return False
    func = default.func
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
    return name in INJECTED


def _type_name(annotation: ast.expr | None, default: ast.expr | None) -> str | None:
    if isinstance(annotation, ast.Name):
        return annotation.id
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _type_name(annotation.left, None)
    if (
        isinstance(annotation, ast.Subscript)
        and isinstance(annotation.value, ast.Name)
        and annotation.value.id in {"Optional", "Annotated"}
    ):
        inner = annotation.slice.elts[0] if isinstance(annotation.slice, ast.Tuple) else annotation.slice
        return _type_name(inner, None)
    if annotation is None and isinstance(default, ast.Constant) and default.value is not None:
        return type(default.value).__name__
    return None


def called_names(node: ast.FunctionDef) -> set[str]:
    names = set()
    for call in ast.walk(node):
        if isinstance(call, ast.Call):
            if isinstance(call.func, ast.Name):
                names.add(call.func.id)
            elif isinstance(call.func, ast.Attribute):
                names.add(call.func.attr)
    return names


def functions(source: str) -> list[ast.FunctionDef]:
    return [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]

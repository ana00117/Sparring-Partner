import difflib
import hashlib
import shutil
from pathlib import Path

from sparring.domain.model import FileEdit

SKIP_DIRS = {"__pycache__", ".pytest_cache", ".git", ".venv", "node_modules"}
SKIP_SUFFIXES = {".pyc", ".db", ".sqlite", ".sqlite3"}


class PatchError(Exception):
    pass


def _ignore(_directory: str, names: list[str]) -> set[str]:
    return {n for n in names if n in SKIP_DIRS or Path(n).suffix in SKIP_SUFFIXES}


def fork(source: Path, target: Path) -> Path:
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target, ignore=_ignore)
    return target


def safe_path(root: Path, relative: str) -> Path:
    candidate = (root / relative).resolve()
    if not candidate.is_relative_to(root.resolve()):
        raise PatchError(f"{relative} escapes the workspace")
    return candidate


def apply_edits(root: Path, edits: tuple[FileEdit, ...] | list[FileEdit]) -> None:
    for edit in edits:
        path = safe_path(root, edit.path)
        if not path.is_file():
            raise PatchError(f"{edit.path} does not exist")
        text = path.read_text()
        matches = text.count(edit.old)
        if matches != 1:
            raise PatchError(f"{edit.path}: expected exactly one match for the edit, found {matches}")
        path.write_text(text.replace(edit.old, edit.new, 1))


def text_files(root: Path) -> dict[str, str]:
    files = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if not path.is_file() or SKIP_DIRS.intersection(relative.parts) or path.suffix in SKIP_SUFFIXES:
            continue
        try:
            files[relative.as_posix()] = path.read_text()
        except UnicodeDecodeError:
            continue
    return files


def unified_diff(before: Path, after: Path) -> str:
    old, new = text_files(before), text_files(after)
    chunks = []
    for name in sorted(old.keys() | new.keys()):
        if old.get(name) == new.get(name):
            continue
        chunks.extend(
            difflib.unified_diff(
                old.get(name, "").splitlines(keepends=True),
                new.get(name, "").splitlines(keepends=True),
                fromfile=f"a/{name}" if name in old else "/dev/null",
                tofile=f"b/{name}" if name in new else "/dev/null",
            )
        )
    return "".join(line if line.endswith("\n") else line + "\n" for line in chunks)


def tree_digest(root: Path) -> str:
    digest = hashlib.sha1()
    for name, content in text_files(root).items():
        digest.update(name.encode() + b"\0" + content.encode() + b"\0")
    return digest.hexdigest()


def changed_lines(before: Path, after: Path) -> dict[str, set[int]]:
    """Map each changed file in `after` to the 1-based line numbers the change touched."""
    old, new = text_files(before), text_files(after)
    changes: dict[str, set[int]] = {}
    for name, content in new.items():
        if old.get(name) == content:
            continue
        new_lines = content.splitlines()
        if name not in old:
            changes[name] = set(range(1, len(new_lines) + 1))
            continue
        touched: set[int] = set()
        matcher = difflib.SequenceMatcher(None, old[name].splitlines(), new_lines, autojunk=False)
        for tag, _, _, j1, j2 in matcher.get_opcodes():
            if tag in ("replace", "insert"):
                touched.update(range(j1 + 1, j2 + 1))
            elif tag == "delete":
                touched.update(n for n in (j1, j1 + 1) if 1 <= n <= len(new_lines))
        changes[name] = touched
    return changes

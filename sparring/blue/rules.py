"""Guardrails on blue patches, enforced in code before anything is rebuilt. They assume the blue agent may be
compromised by prompt injection and try to stop a "fix" from smuggling in a backdoor."""

import difflib
import re

from sparring.domain.model import Patch

MAX_CHANGED_LINES = 60
FORBIDDEN_MODULES = {
    "asyncio",
    "builtins",
    "ctypes",
    "http",
    "httpx",
    "httpx2",
    "importlib",
    "marshal",
    "os",
    "pickle",
    "requests",
    "shutil",
    "socket",
    "subprocess",
    "sys",
    "urllib",
}
FORBIDDEN_CALL = re.compile(r"\b(eval|exec|compile|__import__|open|getattr|setattr)\s*\(")
IMPORT = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))")
PROTECTED_PATHS = re.compile(
    r"(^|/)(\.github|\.gitlab-ci\.yml|requirements[^/]*\.txt|pyproject\.toml|setup\.(py|cfg)|Pipfile|\.sparring\.toml)"
)


def check_patch(patch: Patch, allowed_files: set[str], tests_dir: str) -> list[str]:
    problems = []
    changed = 0
    for edit in patch.edits:
        path = edit.path
        if path not in allowed_files:
            problems.append(f"{path} is outside the blast radius of this finding")
        if path == tests_dir or path.startswith(f"{tests_dir.rstrip('/')}/"):
            problems.append(f"{path} is a test file, and blue may not edit tests")
        if PROTECTED_PATHS.search(path):
            problems.append(f"{path} is a CI, dependency or gate config file")
        diff = list(difflib.ndiff(edit.old.splitlines(), edit.new.splitlines()))
        added = [line[2:] for line in diff if line.startswith("+ ")]
        changed += sum(1 for line in diff if line[:2] in ("+ ", "- "))
        for line in added:
            match = IMPORT.match(line)
            if match:
                module = (match.group(1) or match.group(2)).split(".")[0]
                if module in FORBIDDEN_MODULES:
                    problems.append(f"the patch imports {module}")
            if FORBIDDEN_CALL.search(line):
                problems.append(f"the patch adds a dynamic call: {line.strip()}")
    if changed > MAX_CHANGED_LINES:
        problems.append(f"the patch changes {changed} lines, more than the limit of {MAX_CHANGED_LINES}")
    if not patch.edits:
        problems.append("the patch is empty")
    return problems

import sqlite3
import threading
from pathlib import Path

from .store import EventStore, StoredEvent

READ_SCHEMA = """
CREATE TABLE IF NOT EXISTS bout_summary (
    bout_id TEXT PRIMARY KEY,
    repo TEXT, pr_number INTEGER, title TEXT, author TEXT, author_kind TEXT,
    state TEXT, verdict TEXT, conclusion TEXT,
    attempts INTEGER DEFAULT 0, findings INTEGER DEFAULT 0, fixed INTEGER DEFAULT 0,
    escalated INTEGER DEFAULT 0, tests_added INTEGER DEFAULT 0,
    started_at TEXT, finished_at TEXT
);
CREATE TABLE IF NOT EXISTS finding_view (
    bout_id TEXT, finding_id TEXT, strategy TEXT, cwe TEXT, title TEXT, route TEXT, oracle TEXT,
    status TEXT, rounds INTEGER DEFAULT 0, test_path TEXT,
    PRIMARY KEY (bout_id, finding_id)
);
CREATE TABLE IF NOT EXISTS repo_ratchet (
    repo TEXT, test_path TEXT, cwe TEXT, bout_id TEXT, added_at TEXT,
    PRIMARY KEY (repo, test_path)
);
"""


class Projector:
    """CQRS read side. Builds query-friendly tables from the event log and can rebuild them from scratch."""

    def __init__(self, path: Path | str = ":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._db.executescript(READ_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def rebuild(self, store: EventStore) -> int:
        with self._lock:
            self._db.executescript("DELETE FROM bout_summary; DELETE FROM finding_view; DELETE FROM repo_ratchet;")
        records = store.read_all()
        for record in records:
            self.handle(record)
        return len(records)

    def handle(self, record: StoredEvent) -> None:
        handler = getattr(self, f"_on_{record.name}", None)
        if handler:
            with self._lock:
                handler(record.stream_id, record.data, record.occurred_at)

    def _on_BoutRequested(self, bout_id: str, data: dict, at: str) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO bout_summary"
            " (bout_id, repo, pr_number, title, author, author_kind, state, started_at)"
            " VALUES (?, ?, ?, ?, ?, ?, 'running', ?)",
            (bout_id, data["repo"], data["pr_number"], data["title"], data["author"], data["author_kind"], at),
        )

    def _on_AttackAttempted(self, bout_id: str, data: dict, at: str) -> None:
        self._db.execute("UPDATE bout_summary SET attempts = attempts + 1 WHERE bout_id = ?", (bout_id,))

    def _on_ExploitConfirmed(self, bout_id: str, data: dict, at: str) -> None:
        finding = data["finding"]
        route = finding["route"]
        self._db.execute(
            "INSERT OR REPLACE INTO finding_view (bout_id, finding_id, strategy, cwe, title, route, oracle, status)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, 'open')",
            (
                bout_id,
                finding["id"],
                finding["strategy"],
                finding["cwe"],
                finding["title"],
                f"{route['method']} {route['path']}",
                finding["proof"]["oracle"],
            ),
        )
        self._db.execute("UPDATE bout_summary SET findings = findings + 1 WHERE bout_id = ?", (bout_id,))

    def _on_PatchProposed(self, bout_id: str, data: dict, at: str) -> None:
        patch = data["patch"]
        self._db.execute(
            "UPDATE finding_view SET rounds = ?, status = 'verifying' WHERE bout_id = ? AND finding_id = ?",
            (patch["round"], bout_id, patch["finding_id"]),
        )

    def _on_PatchVerified(self, bout_id: str, data: dict, at: str) -> None:
        self._set_status(bout_id, data["finding_id"], "fixed")
        self._db.execute("UPDATE bout_summary SET fixed = fixed + 1 WHERE bout_id = ?", (bout_id,))

    def _on_PatchRejected(self, bout_id: str, data: dict, at: str) -> None:
        self._set_status(bout_id, data["finding_id"], "open")

    def _on_FindingEscalated(self, bout_id: str, data: dict, at: str) -> None:
        self._set_status(bout_id, data["finding_id"], "escalated")
        self._db.execute("UPDATE bout_summary SET escalated = escalated + 1 WHERE bout_id = ?", (bout_id,))

    def _on_RegressionTestSynthesized(self, bout_id: str, data: dict, at: str) -> None:
        test = data["test"]
        if not (test["failed_before"] and test["passed_after"]):
            return
        self._db.execute(
            "UPDATE finding_view SET test_path = ? WHERE bout_id = ? AND finding_id = ?",
            (test["path"], bout_id, test["finding_id"]),
        )
        self._db.execute("UPDATE bout_summary SET tests_added = tests_added + 1 WHERE bout_id = ?", (bout_id,))
        cwe = self._db.execute(
            "SELECT cwe FROM finding_view WHERE bout_id = ? AND finding_id = ?", (bout_id, test["finding_id"])
        ).fetchone()
        repo = self._db.execute("SELECT repo FROM bout_summary WHERE bout_id = ?", (bout_id,)).fetchone()
        self._db.execute(
            "INSERT OR REPLACE INTO repo_ratchet (repo, test_path, cwe, bout_id, added_at) VALUES (?, ?, ?, ?, ?)",
            (repo[0] if repo else "", test["path"], cwe[0] if cwe else "", bout_id, at),
        )

    def _on_VerdictIssued(self, bout_id: str, data: dict, at: str) -> None:
        self._db.execute(
            "UPDATE bout_summary SET state = 'judged', verdict = ?, conclusion = ?, finished_at = ? WHERE bout_id = ?",
            (data["verdict"], data["conclusion"], at, bout_id),
        )

    def _on_BoutCancelled(self, bout_id: str, data: dict, at: str) -> None:
        self._db.execute(
            "UPDATE bout_summary SET state = 'cancelled', conclusion = 'cancelled', finished_at = ? WHERE bout_id = ?",
            (at, bout_id),
        )

    def _set_status(self, bout_id: str, finding_id: str, status: str) -> None:
        self._db.execute(
            "UPDATE finding_view SET status = ? WHERE bout_id = ? AND finding_id = ?", (status, bout_id, finding_id)
        )

    def bouts(self, limit: int = 50) -> list[dict]:
        return self._query("SELECT * FROM bout_summary ORDER BY started_at DESC LIMIT ?", (limit,))

    def bout(self, bout_id: str) -> dict | None:
        rows = self._query("SELECT * FROM bout_summary WHERE bout_id = ?", (bout_id,))
        return rows[0] if rows else None

    def findings(self, bout_id: str) -> list[dict]:
        return self._query("SELECT * FROM finding_view WHERE bout_id = ? ORDER BY finding_id", (bout_id,))

    def ratchet(self, repo: str | None = None) -> list[dict]:
        if repo is None:
            return self._query("SELECT * FROM repo_ratchet ORDER BY added_at", ())
        return self._query("SELECT * FROM repo_ratchet WHERE repo = ? ORDER BY added_at", (repo,))

    def _query(self, sql: str, params: tuple) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, params).fetchall()]

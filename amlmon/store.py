"""SQLite storage with a hash-chained audit log."""
import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS transactions (
    id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, ts REAL NOT NULL, request_hash TEXT NOT NULL,
    data TEXT NOT NULL, decision TEXT NOT NULL, score INTEGER NOT NULL, status TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS transactions_customer ON transactions (customer_id, ts);
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, status TEXT NOT NULL, score INTEGER NOT NULL,
    created_at REAL NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY, ts REAL NOT NULL, type TEXT NOT NULL, actor TEXT NOT NULL, ref TEXT,
    data TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
"""


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._depth = 0
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(SCHEMA)

    @contextmanager
    def transaction(self):
        with self._lock:
            outer = self._depth == 0
            if outer:
                self.db.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if outer:
                    self.db.execute("ROLLBACK")
                raise
            self._depth -= 1
            if outer:
                self.db.execute("COMMIT")

    def rows(self, sql, params=()) -> list:
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, params).fetchall()]

    def run(self, sql, params=()):
        with self._lock:
            return self.db.execute(sql, params)

    def one(self, sql, params=()):
        found = self.rows(sql, params)
        return found[0] if found else None

    def audit(self, type_: str, actor: str, data: dict, now: float, ref: str | None = None) -> None:
        with self.transaction():
            last = self.one("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")
            prev, seq = (last["hash"], last["seq"] + 1) if last else (GENESIS, 1)
            body = json.dumps(data, sort_keys=True, ensure_ascii=False)
            self.run("INSERT INTO audit VALUES (?,?,?,?,?,?,?,?)",
                     (seq, now, type_, actor, ref, body, prev,
                      _digest(prev, seq, round(now, 6), type_, actor, ref, body)))

    def verify_audit(self) -> dict:
        prev, expected, count = GENESIS, 1, 0
        for r in self.rows("SELECT * FROM audit ORDER BY seq"):
            digest = _digest(prev, r["seq"], round(r["ts"], 6), r["type"], r["actor"], r["ref"], r["data"])
            if r["seq"] != expected or r["prev_hash"] != prev or r["hash"] != digest:
                return {"ok": False, "entries": count, "broken_at": r["seq"]}
            prev, expected, count = r["hash"], expected + 1, count + 1
        return {"ok": True, "entries": count, "head": prev}

"""Thread-safe SQLite storage for TrustTrace records, Red-Team runs, and settings."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from backend.config import DATA_DIR, get_default_settings


class Storage:
    """Persistence layer backed by SQLite with thread-safe operations."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or (DATA_DIR / "trusttrace.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS trusttrace_logs (
                        id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        source TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        threat_category TEXT NOT NULL,
                        risk_classification TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        payload TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS redteam_results (
                        test_id TEXT PRIMARY KEY,
                        executed_at TEXT NOT NULL,
                        actual_decision TEXT NOT NULL,
                        passed INTEGER NOT NULL,
                        payload TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS app_settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    )
                    """
                )
                conn.commit()

    def add_trace(self, record: Dict[str, Any]) -> None:
        """Insert a TrustTrace investigation record."""
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO trusttrace_logs
                    (id, timestamp, source, decision, threat_category, risk_classification, risk_score, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record["id"],
                        record["timestamp"],
                        record["source"],
                        record["decision"],
                        record["threat_category"],
                        record["risk_classification"],
                        int(record.get("risk_score", 0)),
                        json.dumps(record),
                    ),
                )
                conn.commit()

    def list_traces(
        self,
        decision: Optional[str] = None,
        source: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve TrustTrace records in reverse chronological order."""
        query = "SELECT payload FROM trusttrace_logs WHERE 1=1"
        params: List[Any] = []
        if decision and decision != "ALL":
            query += " AND decision = ?"
            params.append(decision.upper())
        if source and source != "ALL":
            query += " AND source = ?"
            params.append(source)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))

        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(query, params).fetchall()

        results = [json.loads(row["payload"]) for row in rows]
        if search:
            needle = search.lower().strip()
            results = [
                item
                for item in results
                if needle in item.get("original_input", "").lower()
                or needle in item.get("threat_category", "").lower()
                or needle in item.get("explanation", "").lower()
                or needle in item.get("id", "").lower()
            ]
        return results

    def get_trace(self, trace_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single TrustTrace record by ID."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload FROM trusttrace_logs WHERE id = ?", (trace_id,)
                ).fetchone()
        return json.loads(row["payload"]) if row else None

    def clear_traces(self) -> int:
        """Delete all TrustTrace records and return count deleted."""
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM trusttrace_logs")
                conn.commit()
                return cur.rowcount

    def get_trace_summary(self) -> Dict[str, Any]:
        """Compute live summary counts from stored TrustTrace logs."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT decision, threat_category, source FROM trusttrace_logs"
                ).fetchall()

        counts = {"ALLOW": 0, "FLAG": 0, "BLOCK": 0}
        categories: Dict[str, int] = {}
        sources: Dict[str, int] = {}
        for r in rows:
            dec = r["decision"]
            counts[dec] = counts.get(dec, 0) + 1
            cat = r["threat_category"]
            categories[cat] = categories.get(cat, 0) + 1
            src = r["source"]
            sources[src] = sources.get(src, 0) + 1

        return {
            "total_analyzed": len(rows),
            "decisions": counts,
            "categories": categories,
            "sources": sources,
        }

    def save_redteam_result(self, result: Dict[str, Any]) -> None:
        """Persist a Red-Team test execution result."""
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO redteam_results
                    (test_id, executed_at, actual_decision, passed, payload)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        result["test_id"],
                        result["executed_at"],
                        result["actual_decision"],
                        1 if result["passed"] else 0,
                        json.dumps(result),
                    ),
                )
                conn.commit()

    def get_redteam_results(self) -> Dict[str, Dict[str, Any]]:
        """Return map of test_id -> latest Red-Team test result."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute("SELECT test_id, payload FROM redteam_results").fetchall()
        return {row["test_id"]: json.loads(row["payload"]) for row in rows}

    def reset_redteam_results(self) -> int:
        """Clear all executed Red-Team results."""
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM redteam_results")
                conn.commit()
                return cur.rowcount

    def get_settings(self) -> Dict[str, Any]:
        """Return persisted settings merged over defaults."""
        defaults = get_default_settings()
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT value FROM app_settings WHERE key = 'policy_settings'"
                ).fetchone()
        if not row:
            return defaults
        stored = json.loads(row["value"])
        merged = {**defaults, **stored}
        return merged

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and persist updated settings."""
        current = self.get_settings()
        allowed_modes = {"permissive", "balanced", "strict"}
        allowed_output_actions = {"redact", "block", "warn"}
        allowed_llm_modes = {"simulator", "openai", "gemini"}

        if "policy_mode" in updates and updates["policy_mode"] in allowed_modes:
            current["policy_mode"] = updates["policy_mode"]
        if "output_action" in updates and updates["output_action"] in allowed_output_actions:
            current["output_action"] = updates["output_action"]
        if "scan_outputs" in updates:
            current["scan_outputs"] = bool(updates["scan_outputs"])
        if "llm_mode" in updates and updates["llm_mode"] in allowed_llm_modes:
            current["llm_mode"] = updates["llm_mode"]
        if "system_prompt" in updates and isinstance(updates["system_prompt"], str):
            trimmed = updates["system_prompt"].strip()
            if trimmed:
                current["system_prompt"] = trimmed[:2000]
        if "confidential_patterns" in updates and isinstance(updates["confidential_patterns"], list):
            cleaned = [
                str(p).strip()[:100]
                for p in updates["confidential_patterns"]
                if str(p).strip()
            ]
            current["confidential_patterns"] = cleaned[:25]
        if "block_untrusted_indirect_injection" in updates:
            current["block_untrusted_indirect_injection"] = bool(
                updates["block_untrusted_indirect_injection"]
            )

        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('policy_settings', ?)",
                    (json.dumps(current),),
                )
                conn.commit()
        return current

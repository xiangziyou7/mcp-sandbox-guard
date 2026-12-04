"""Key decoding and persistent replay claims for the standalone approval verifier."""

import sqlite3
from contextlib import closing
from pathlib import Path

from pydantic import TypeAdapter

from ._core import GuardModel, sha256_canonical
from .ask_approval import ApproverKey, SingleUseNonceRegistry


class _KeyMaterial(GuardModel):
    approver_id: str
    role: str
    secret_hex: str


def decode_trusted_keys(value: object) -> dict[str, ApproverKey]:
    records = TypeAdapter(dict[str, _KeyMaterial]).validate_python(value)
    return {
        key_id: ApproverKey(key_id, row.approver_id, row.role, bytes.fromhex(row.secret_hex))
        for key_id, row in records.items()
    }


class CliNonceRegistry(SingleUseNonceRegistry):
    """Implement the verifier's atomic claim operation across CLI processes."""

    def _check_and_record(
        self, nonce: str, session_id: str | None, approval_id: str | None, expires_at_s: int | None
    ) -> bool:
        directory = Path.home() / ".mcp-sandbox-guard"
        directory.mkdir(mode=0o700, exist_ok=True)
        identifiers = (sha256_canonical([session_id, nonce]), sha256_canonical(approval_id))
        with closing(sqlite3.connect(directory / "approval-replay.sqlite3")) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS claims "
                "(session_nonce TEXT PRIMARY KEY, approval_id TEXT UNIQUE NOT NULL)"
            )
            if expires_at_s is None:
                return (
                    db.execute(
                        "SELECT 1 FROM claims WHERE session_nonce = ? OR approval_id = ?",
                        identifiers,
                    ).fetchone()
                    is None
                )
            # Retain claims across invocations, including calls with historical verification times.
            cursor = db.execute(
                "INSERT INTO claims VALUES (?, ?) ON CONFLICT DO NOTHING", identifiers
            )
            return cursor.rowcount == 1

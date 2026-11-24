"""Read-only MySQL access helpers for OpenEMR."""

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
import re
from typing import Any

import mysql.connector

from .config import settings


class DatabaseError(RuntimeError):
    """A database operation could not be completed."""


_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _assert_read_only(sql: str) -> None:
    """Defence in depth: this service only permits SELECT statements."""
    if not sql.lstrip().upper().startswith("SELECT"):
        raise DatabaseError("Only SELECT statements are allowed by this service")


@contextmanager
def cursor(buffered: bool = True) -> Iterator[Any]:
    connection = None
    db_cursor = None
    try:
        connection = mysql.connector.connect(
            host=settings.mysql_host,
            port=settings.mysql_port,
            database=settings.mysql_database,
            user=settings.mysql_user,
            password=settings.mysql_password,
            connection_timeout=5,
        )
        # Unbuffered cursors let long read-only scans consume rows one at a
        # time instead of loading an entire OpenEMR table into application
        # memory.
        db_cursor = connection.cursor(dictionary=True, buffered=buffered)
        yield db_cursor
    except mysql.connector.Error as exc:
        raise DatabaseError(str(exc)) from exc
    finally:
        if db_cursor is not None:
            db_cursor.close()
        if connection is not None and connection.is_connected():
            connection.close()


def fetch_all(sql: str, params: Sequence[Any] | None = None) -> list[dict[str, Any]]:
    _assert_read_only(sql)
    with cursor() as db_cursor:
        db_cursor.execute(sql, params or ())
        return list(db_cursor.fetchall())


def fetch_one(sql: str, params: Sequence[Any] | None = None) -> dict[str, Any] | None:
    _assert_read_only(sql)
    with cursor() as db_cursor:
        db_cursor.execute(sql, params or ())
        return db_cursor.fetchone()


def iter_rows(sql: str, params: Sequence[Any] | None = None) -> Iterator[dict[str, Any]]:
    """Stream rows from a read-only query without buffering its full result."""
    _assert_read_only(sql)
    with cursor(buffered=False) as db_cursor:
        db_cursor.execute(sql, params or ())
        for row in db_cursor:
            yield row


def table_column_exists(table_name: str, column_name: str) -> bool:
    """Validate a dynamic identifier using metadata queried with SELECT."""
    if not _IDENTIFIER.fullmatch(table_name) or not _IDENTIFIER.fullmatch(column_name):
        return False
    row = fetch_one(
        "SELECT 1 FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = %s AND column_name = %s LIMIT 1",
        (settings.mysql_database, table_name, column_name),
    )
    return row is not None


def quote_identifier(identifier: str) -> str:
    if not _IDENTIFIER.fullmatch(identifier):
        raise DatabaseError("Invalid SQL identifier")
    return f"`{identifier}`"


def table_columns(table_name: str) -> set[str]:
    rows = fetch_all(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = %s",
        (settings.mysql_database, table_name),
    )
    return {str(row["column_name"]) for row in rows}

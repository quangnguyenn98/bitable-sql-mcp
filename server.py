#!/usr/bin/env python3
"""Zero-dependency Python 3.11+ tenant-routed Lark Bitable-to-SQLite MCP server.

Implements Streamable HTTP JSON-RPC 2.0 on POST /mcp/<tenant> with per-tenant
Bearer authentication (hmac.compare_digest), read-only in-memory SQLite snapshots
populated exclusively via Lark Bitable GET endpoints, and 4 read-only MCP tools:
list_tables, describe_table, query_sql, and sync_base.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import email.utils
import fnmatch
import hmac
import http.client
import json
import logging
import math
import os
import random
import re
import signal
import sqlite3
import sys
import threading
import time
import unicodedata
import urllib.parse
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

SERVER_NAME = "bitable-sql-mcp"
SERVER_VERSION = "1.0.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
DEFAULT_DISPLAY_TZ = "UTC"
DEFAULT_DATE_FORMAT = "%Y-%m-%d"
DEFAULT_DATE_COLUMN_SUFFIX = ""

DEFAULT_BASE_URL = "https://open.larksuite.com"
DEFAULT_SYNC_TTL_SECS = 300.0
DEFAULT_STALE_AFTER_SECS = 600.0
DEFAULT_REFRESH_JITTER_FRAC = 0.15
DEFAULT_WARMUP_WAIT_SECS = 25.0
DEFAULT_SYNC_CONCURRENCY = 4
DEFAULT_HTTP_TIMEOUT_SECS = 15.0
DEFAULT_HTTP_MAX_ATTEMPTS = 3
DEFAULT_HTTP_RETRY_BASE_SECS = 0.5
DEFAULT_HTTP_RETRY_MAX_SECS = 30.0
DEFAULT_FAILURE_BACKOFF_SECS = (5.0, 10.0, 20.0, 60.0)
DEFAULT_FORCED_SYNC_COOLDOWN_SECS = 15.0
DEFAULT_QUERY_TIMEOUT_SECS = 5.0
DEFAULT_MAX_ROWS = 200
DEFAULT_QUERY_ROWS = 100
DEFAULT_MAX_OUTPUT_BYTES = 24000
DEFAULT_EXPORT_MAX_ROWS = 50000
DEFAULT_EXPORT_MAX_OUTPUT_BYTES = 50 * 1024 * 1024  # 50 MiB
DEFAULT_EXPORT_QUERY_TIMEOUT_SECS = 30.0
MAX_REQUEST_BYTES = 1024 * 1024  # 1 MiB
MAX_SQLITE_VALUE_BYTES = 10 * 1024 * 1024  # 10 MiB (bounds zeroblob/printf allocations)
MAX_PAGINATION_PAGES = 200
LARK_TOKEN_EXPIRED_CODES = {99991661, 99991663, 99991664, 99991668}
RESERVED_TABLE_NAMES = {"sync_meta", "schema_map"}

SQLITE_RESERVED_WORDS = {
    "abort", "action", "add", "after", "all", "alter", "always", "analyze",
    "and", "as", "asc", "attach", "autoincrement", "before", "begin",
    "between", "by", "cascade", "case", "cast", "check", "collate", "column",
    "commit", "conflict", "constraint", "create", "cross", "current",
    "current_date", "current_time", "current_timestamp", "database", "default",
    "deferrable", "deferred", "delete", "desc", "detach", "distinct", "do",
    "drop", "each", "else", "end", "escape", "except", "exclude", "exclusive",
    "exists", "explain", "fail", "filter", "first", "following", "for",
    "foreign", "from", "full", "generated", "glob", "group", "groups",
    "having", "if", "ignore", "immediate", "in", "index", "indexed",
    "initially", "inner", "insert", "instead", "intersect", "into", "is",
    "isnull", "join", "key", "last", "left", "like", "limit", "match",
    "materialized", "natural", "no", "not", "nothing", "notnull", "null",
    "nulls", "of", "offset", "on", "or", "order", "others", "outer", "over",
    "partition", "plan", "pragma", "preceding", "primary", "query", "raise",
    "range", "recursive", "references", "regexp", "reindex", "release",
    "rename", "replace", "restrict", "returning", "right", "rollback", "row",
    "rows", "savepoint", "select", "set", "table", "temp", "temporary", "then",
    "ties", "to", "transaction", "trigger", "unbounded", "union", "unique",
    "update", "using", "vacuum", "values", "view", "virtual", "when", "where",
    "window", "with", "without",
}

ALLOWED_AUTHORIZER_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
    sqlite3.SQLITE_TRANSACTION,
}

# Only reject functions that can touch files, extensions, or side effects.
DENIED_SQL_FUNCTIONS = {
    "load_extension",
    "fts3_tokenizer",
    "sqlite_compileoption_get",
    "sqlite_compileoption_used",
}

_STRICT_NUMBER_RE = re.compile(r"^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_NON_IDENT_RE = re.compile(r"[^a-z0-9_]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")
_LEADING_SQL_COMMENT_RE = re.compile(
    r"^(?:\s+|--[^\n]*(?:\n|$)|/\*.*?\*/)*", re.DOTALL
)
_FIXED_OFFSET_TZ_RE = re.compile(
    r"^(?:(?:utc|gmt))?([+-])(\d{1,2})(?::?(\d{2}))?$", re.IGNORECASE
)
_DATE_SUFFIX_RE = re.compile(r"^_?[a-z0-9][a-z0-9_]*$")

LOG = logging.getLogger(SERVER_NAME)


class LarkAPIError(RuntimeError):
    """Raised when the Lark REST API returns an HTTP or application error."""

    def __init__(self, message: str, *, code: int | None = None, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.status = status


class ToolInputError(ValueError):
    """Raised for invalid MCP tool arguments or disallowed SQL."""


class WarmingError(RuntimeError):
    """Raised when a cold tenant snapshot is still warming past warmup_wait_secs."""

    def __init__(
        self,
        *,
        tenant: str,
        retry_after_secs: float,
        last_sync_attempt_at: str | None = None,
        last_sync_error: str | None = None,
    ):
        message = f"Tenant {tenant!r} snapshot is still warming; retry in {retry_after_secs:.1f}s"
        if last_sync_error:
            message += f" (last_sync_error={last_sync_error})"
        super().__init__(message)
        self.tenant = tenant
        self.retry_after_secs = retry_after_secs
        self.last_sync_attempt_at = last_sync_attempt_at
        self.last_sync_error = last_sync_error

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": "warming",
            "message": str(self),
            "tenant": self.tenant,
            "ready": False,
            "stale": True,
            "retry_after_secs": self.retry_after_secs,
            "last_sync_attempt_at": self.last_sync_attempt_at,
            "last_sync_error": self.last_sync_error,
        }


@dataclass(frozen=True)
class TenantConfig:
    name: str
    app_id: str
    app_secret: str
    app_token: str
    bearer_token: str
    base_url: str = DEFAULT_BASE_URL
    allowed_tables: tuple[str, ...] | None = None
    sync_ttl_secs: float = DEFAULT_SYNC_TTL_SECS
    stale_after_secs: float | None = None
    refresh_jitter_frac: float = DEFAULT_REFRESH_JITTER_FRAC
    warmup_wait_secs: float = DEFAULT_WARMUP_WAIT_SECS
    sync_concurrency: int = DEFAULT_SYNC_CONCURRENCY
    forced_sync_cooldown_secs: float = DEFAULT_FORCED_SYNC_COOLDOWN_SECS
    query_timeout_secs: float = DEFAULT_QUERY_TIMEOUT_SECS
    max_rows: int = DEFAULT_MAX_ROWS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    http_timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS
    http_max_attempts: int = DEFAULT_HTTP_MAX_ATTEMPTS
    http_retry_base_secs: float = DEFAULT_HTTP_RETRY_BASE_SECS
    http_retry_max_secs: float = DEFAULT_HTTP_RETRY_MAX_SECS
    sync_failure_backoff_secs: tuple[float, ...] = DEFAULT_FAILURE_BACKOFF_SECS
    display_tz: str = DEFAULT_DISPLAY_TZ
    date_format: str = DEFAULT_DATE_FORMAT
    date_column_suffix: str = DEFAULT_DATE_COLUMN_SUFFIX
    special_columns: tuple[tuple[str, tuple[str, ...]], ...] = ()
    enable_export: bool = False

    def __post_init__(self) -> None:
        if self.stale_after_secs is None:
            object.__setattr__(self, "stale_after_secs", self.sync_ttl_secs * 2.0)
        tz_spec = self.display_tz.strip() if isinstance(self.display_tz, str) else self.display_tz
        parse_timezone(tz_spec)
        object.__setattr__(self, "display_tz", tz_spec)
        object.__setattr__(self, "date_format", validate_date_format(self.date_format))
        object.__setattr__(
            self,
            "date_column_suffix",
            normalize_date_column_suffix(self.date_column_suffix),
        )
        object.__setattr__(
            self,
            "special_columns",
            normalize_special_columns(self.special_columns),
        )


@dataclass
class Snapshot:
    conn: sqlite3.Connection
    synced_at: str
    synced_epoch: float
    sync_duration_ms: float
    table_meta: list[dict[str, Any]]
    table_lookup: dict[str, str] = field(default_factory=dict)
    revision: int | str | None = None


def _strip_leading_comments(sql: str) -> str:
    return _LEADING_SQL_COMMENT_RE.sub("", sql)


def _readonly_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    dbname: str | None,
    source: str | None,
) -> int:
    if action not in ALLOWED_AUTHORIZER_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and arg2:
        if arg2.lower() in DENIED_SQL_FUNCTIONS:
            return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def sanitize_identifier(raw: str, fallback: str, *, suffix_if_reserved: str = "_col") -> str:
    """Convert an arbitrary Lark table/field name into a clean SQLite identifier."""
    normalized = unicodedata.normalize("NFKD", raw or "")
    ascii_str = normalized.encode("ascii", "ignore").decode("ascii").lower()
    # Replace Vietnamese d-stroke if NFKD did not decompose it.
    if not ascii_str and raw:
        ascii_str = raw.lower().replace("đ", "d")
    else:
        raw_d = raw.lower().replace("đ", "d")
        normalized_d = unicodedata.normalize("NFKD", raw_d)
        ascii_str = normalized_d.encode("ascii", "ignore").decode("ascii")
    cleaned = _NON_IDENT_RE.sub("_", ascii_str)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("_")
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        prefix = "t_" if suffix_if_reserved == "_tbl" else "c_"
        cleaned = f"{prefix}{cleaned}"
    if cleaned in SQLITE_RESERVED_WORDS:
        cleaned = f"{cleaned}{suffix_if_reserved}"
    return cleaned


def allocate_unique_name(candidate: str, used: set[str]) -> str:
    name = candidate
    idx = 2
    while name in used:
        name = f"{candidate}_{idx}"
        idx += 1
    used.add(name)
    return name


def parse_timezone(tz_spec: str) -> dt.tzinfo:
    """Parse a timezone specification into a tzinfo object.

    Supports 'UTC'/'GMT'/'Z', fixed offsets ('+07:00', '-05:00', 'UTC+7', 'UTC+05:30'),
    and IANA timezone names via stdlib zoneinfo (e.g. 'Asia/Ho_Chi_Minh', 'America/New_York').
    """
    if not isinstance(tz_spec, str) or not tz_spec.strip():
        raise ValueError("display_tz must be a non-empty string")
    spec = tz_spec.strip()
    upper = spec.upper()
    if upper in ("UTC", "Z", "GMT", "ETC/UTC"):
        return dt.timezone.utc
    match = _FIXED_OFFSET_TZ_RE.match(spec)
    if match:
        sign = 1 if match.group(1) == "+" else -1
        hours = int(match.group(2))
        minutes = int(match.group(3) or "0")
        if hours > 23 or minutes > 59:
            raise ValueError(f"Invalid UTC offset timezone {tz_spec!r}")
        return dt.timezone(dt.timedelta(hours=hours, minutes=minutes) * sign)
    try:
        return ZoneInfo(spec)
    except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
        raise ValueError(
            f"Unknown or unavailable timezone {tz_spec!r}; use 'UTC', a fixed offset "
            f"like 'UTC+7' or '+07:00', or an installed IANA timezone name"
        ) from exc


def validate_date_format(fmt: str) -> str:
    """Validate a Python strftime format string."""
    if not isinstance(fmt, str) or not fmt.strip():
        raise ValueError("date_format must be a non-empty strftime format string")
    try:
        dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc).strftime(fmt)
    except ValueError as exc:
        raise ValueError(f"Invalid date_format {fmt!r}: {exc}") from exc
    return fmt


def normalize_date_column_suffix(raw: str) -> str:
    """Validate and normalize a formatted date column suffix (e.g. '', '_date', '_local')."""
    if not isinstance(raw, str):
        raise ValueError("date_column_suffix must be a string")
    cleaned = raw.strip().lower()
    if not cleaned:
        return ""
    if not _DATE_SUFFIX_RE.match(cleaned):
        raise ValueError(
            f"Invalid date_column_suffix {raw!r}: must be empty or match _?[a-z0-9][a-z0-9_]*"
        )
    normalized = cleaned if cleaned.startswith("_") else f"_{cleaned}"
    if normalized == "_ms":
        raise ValueError("date_column_suffix cannot be '_ms' (reserved for epoch milliseconds)")
    return normalized


def normalize_special_columns(raw: Any) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Normalize special-column distinct-value tracking rules into immutable tuples.

    Accepts None/{}/(), a dict mapping category -> list of glob patterns, or an
    already-normalized sequence of (category, patterns) pairs.
    """
    if raw is None or raw == {} or raw == ():
        return ()
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    else:
        raise ValueError("special_columns must be a JSON object mapping category names to lists of pattern strings")

    normalized: list[tuple[str, tuple[str, ...]]] = []
    seen_kinds: set[str] = set()
    for item in items:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("special_columns entries must be (category, patterns) pairs")
        kind_raw, pats_raw = item
        if not isinstance(kind_raw, str) or not kind_raw.strip():
            raise ValueError("special_columns category names must be non-empty strings")
        kind = kind_raw.strip()
        if kind in seen_kinds:
            raise ValueError(f"Duplicate special_columns category: {kind!r}")
        seen_kinds.add(kind)
        if not isinstance(pats_raw, (list, tuple)) or not pats_raw:
            raise ValueError(
                f"special_columns[{kind!r}] must be a non-empty list of pattern strings"
            )
        pats: list[str] = []
        for pat in pats_raw:
            if not isinstance(pat, str) or not pat.strip():
                raise ValueError(
                    f"special_columns[{kind!r}] patterns must be non-empty strings"
                )
            pats.append(pat.strip())
        normalized.append((kind, tuple(pats)))
    return tuple(normalized)


def format_epoch_ms(
    value: Any,
    *,
    tz: dt.tzinfo = dt.timezone.utc,
    date_format: str = DEFAULT_DATE_FORMAT,
) -> tuple[int | None, str | None]:
    """Convert an epoch-milliseconds value to (epoch_ms_int, formatted_date_str)."""
    if value is None or isinstance(value, bool):
        return None, None
    ms: float | None = None
    if isinstance(value, (int, float)):
        ms = float(value)
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            return None, None
        try:
            ms = float(s)
        except ValueError:
            return None, None
    if ms is None or not math.isfinite(ms):
        return None, None
    ms_int = int(round(ms))
    try:
        formatted = dt.datetime.fromtimestamp(ms_int / 1000.0, tz=tz).strftime(date_format)
    except (OverflowError, OSError, ValueError):
        return ms_int, None
    return ms_int, formatted


def coerce_float(value: Any) -> tuple[float | None, bool]:
    """Coerce a Lark numeric value (often stringified in GET /records) to finite float.

    Returns (coerced_value, had_issue). Empty/None returns (None, False).
    """
    if value is None:
        return None, False
    if isinstance(value, bool):
        return None, True
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isfinite(fval):
            return fval, False
        return None, True
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None, False
        try:
            fval = float(s)
        except ValueError:
            return None, True
        if math.isfinite(fval):
            return fval, False
        return None, True
    return None, True


def _extract_text_items(value: Any) -> list[str]:
    """Recursively flatten Lark text/lookup/rich-text structures to strings."""
    if value is None:
        return []
    if isinstance(value, bool):
        return ["true" if value else "false"]
    if isinstance(value, (int, float)):
        if math.isfinite(float(value)):
            # Preserve clean integers in display strings.
            if isinstance(value, int) or float(value).is_integer():
                return [str(int(value))]
            return [str(value)]
        return []
    if isinstance(value, str):
        return [value] if value != "" else []
    if isinstance(value, dict):
        if "text_arr" in value and isinstance(value["text_arr"], list):
            items = _extract_text_items(value["text_arr"])
            if items:
                return items
        if "text" in value and value["text"] not in (None, ""):
            return _extract_text_items(value["text"])
        if "value" in value:
            return _extract_text_items(value["value"])
        if "name" in value and value["name"] not in (None, ""):
            return [str(value["name"])]
        if "en_name" in value and value["en_name"] not in (None, ""):
            return [str(value["en_name"])]
        if "link" in value and value["link"] not in (None, ""):
            return [str(value["link"])]
        return [json.dumps(value, ensure_ascii=False)]
    if isinstance(value, list):
        out: list[str] = []
        for elem in value:
            out.extend(_extract_text_items(elem))
        return out
    return [str(value)]


def _unwrap_formula_scalar(value: Any) -> Any:
    """Unwrap common Lark GET /records formula wrappers."""
    cur = value
    for _ in range(4):
        if isinstance(cur, dict) and "value" in cur:
            cur = cur["value"]
            continue
        if isinstance(cur, list) and len(cur) == 1:
            cur = cur[0]
            continue
        break
    if isinstance(cur, dict) and "text" in cur and len(cur) <= 3:
        return cur["text"]
    return cur


def normalize_link(value: Any) -> tuple[str | None, str | None]:
    """Normalize Lark link field (type 18 / 21) into (display_text, record_ids_json).

    Safely handles unpopulated rows where record_ids is missing.
    """
    if value is None:
        return None, None
    items = value if isinstance(value, list) else [value]
    texts: list[str] = []
    record_ids: list[str] = []
    seen_ids: set[str] = set()

    for item in items:
        if item is None:
            continue
        if isinstance(item, str):
            s = item.strip()
            if s:
                texts.append(s)
            continue
        if isinstance(item, dict):
            item_texts: list[str] = []
            text_arr = item.get("text_arr")
            if isinstance(text_arr, list):
                item_texts = [str(t) for t in text_arr if t is not None and str(t) != ""]
            if not item_texts and item.get("text") not in (None, ""):
                item_texts = [str(item["text"])]
            texts.extend(item_texts)

            raw_ids = item.get("record_ids")
            if raw_ids is None:
                raw_ids = item.get("link_record_ids")
            if isinstance(raw_ids, list):
                for rid in raw_ids:
                    if rid is None:
                        continue
                    rid_s = str(rid).strip()
                    if rid_s and rid_s not in seen_ids:
                        seen_ids.add(rid_s)
                        record_ids.append(rid_s)
            elif isinstance(raw_ids, str) and raw_ids.strip():
                rid_s = raw_ids.strip()
                if rid_s not in seen_ids:
                    seen_ids.add(rid_s)
                    record_ids.append(rid_s)
        else:
            texts.append(str(item))

    text_val = ", ".join(texts) if texts else None
    ids_val = json.dumps(record_ids, ensure_ascii=False) if record_ids else None
    return text_val, ids_val


def normalize_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts = _extract_text_items(value)
        return "".join(parts) if parts else None
    if isinstance(value, dict):
        parts = _extract_text_items(value)
        return ", ".join(parts) if parts else None
    return str(value)


def normalize_select(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value if value != "" else None
    parts = _extract_text_items(value)
    return ", ".join(parts) if parts else None


def normalize_lookup(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value if value != "" else None
    parts = _extract_text_items(value)
    return ", ".join(parts) if parts else None


def normalize_formula(value: Any) -> tuple[float | str | None, bool]:
    """Normalize a formula value, returning (normalized_val, is_numeric)."""
    if value is None:
        return None, False
    unwrapped = _unwrap_formula_scalar(value)
    if unwrapped is None:
        return None, False
    if isinstance(unwrapped, bool):
        return ("true" if unwrapped else "false"), False
    if isinstance(unwrapped, (int, float)):
        fval = float(unwrapped)
        if math.isfinite(fval):
            return fval, True
        return None, False
    if isinstance(unwrapped, str):
        s = unwrapped.strip()
        if not s:
            return None, False
        if s.lower() in ("nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"):
            return None, False
        if _STRICT_NUMBER_RE.match(s):
            fval = float(s)
            if math.isfinite(fval):
                return fval, True
            return None, False
        return unwrapped, False
    # Multi-element lists or complex dicts -> flatten as TEXT
    parts = _extract_text_items(unwrapped)
    if not parts:
        return None, False
    return ", ".join(parts), False


def normalize_checkbox(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return 1 if value != 0 else 0
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return 1
        if low in ("false", "0", "no"):
            return 0
    return None


def _is_numeric_string(value: str | None) -> bool:
    if value is None:
        return False
    return bool(_STRICT_NUMBER_RE.match(value.strip()))


def _detect_special_column_kinds(
    field_name: str,
    rules: tuple[tuple[str, tuple[str, ...]], ...],
) -> tuple[str, ...]:
    """Return configured special-column categories matching field_name (case-insensitive glob)."""
    if not rules:
        return ()
    low = field_name.strip().lower()
    if not low:
        return ()
    matched: list[str] = []
    for kind, patterns in rules:
        if any(fnmatch.fnmatchcase(low, pat.lower()) for pat in patterns):
            matched.append(kind)
    return tuple(matched)


def _parse_retry_after(value: str | None) -> float | None:
    """Parse an HTTP Retry-After header (seconds or HTTP-date) into delay seconds."""
    if not value:
        return None
    s = value.strip()
    if not s:
        return None
    try:
        secs = float(s)
        if math.isfinite(secs) and secs >= 0:
            return secs
    except ValueError:
        pass
    try:
        parsed = email.utils.parsedate_to_datetime(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        delta = (parsed - dt.datetime.now(dt.timezone.utc)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError, OverflowError):
        return None


def _sanitize_single_line(text: str) -> str:
    return " ".join(text.splitlines()).strip()


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


class LarkClient:
    """Minimal REST client for Lark Bitable using stdlib http.client with keep-alive & retry."""

    def __init__(self, config: TenantConfig, *, stop_event: threading.Event | None = None):
        self._config = config
        self._stop_event = stop_event or threading.Event()
        self._token_lock = threading.Lock()
        self._tenant_token: str | None = None
        self._token_refresh_after: float = 0.0
        self._base_url = config.base_url.rstrip("/")
        parsed = urllib.parse.urlsplit(self._base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Tenant {config.name!r}: invalid base_url {config.base_url!r}")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self._thread_local = threading.local()
        self._conn_lock = threading.Lock()
        self._connections: set[http.client.HTTPConnection] = set()
        self._closed = False

    def _create_conn(self) -> http.client.HTTPConnection:
        with self._conn_lock:
            if self._closed:
                raise LarkAPIError("Lark client shutting down")
            if self._scheme == "https":
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    self._host,
                    self._port,
                    timeout=self._config.http_timeout_secs,
                )
            else:
                conn = http.client.HTTPConnection(
                    self._host,
                    self._port,
                    timeout=self._config.http_timeout_secs,
                )
            self._connections.add(conn)
        self._thread_local.conn = conn
        return conn

    def _get_conn(self) -> http.client.HTTPConnection:
        conn = getattr(self._thread_local, "conn", None)
        if conn is None:
            return self._create_conn()
        with self._conn_lock:
            if self._closed:
                self._thread_local.conn = None
                raise LarkAPIError("Lark client shutting down")
            active = conn in self._connections
        if not active:
            self._thread_local.conn = None
            return self._create_conn()
        conn.timeout = self._config.http_timeout_secs
        if conn.sock is not None:
            try:
                conn.sock.settimeout(self._config.http_timeout_secs)
            except OSError:
                self._reset_conn()
                return self._create_conn()
        return conn

    def _reset_conn(self) -> None:
        conn = getattr(self._thread_local, "conn", None)
        if conn is not None:
            self._thread_local.conn = None
            with self._conn_lock:
                self._connections.discard(conn)
            try:
                conn.close()
            except Exception:
                pass

    def close(self) -> None:
        with self._conn_lock:
            self._closed = True
            conns = list(self._connections)
            self._connections.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass

    def _compute_retry_delay(self, attempt: int, retry_after: float | None) -> float:
        if retry_after is not None:
            return min(self._config.http_retry_max_secs, max(0.0, retry_after))
        base = max(0.0, self._config.http_retry_base_secs)
        exp_delay = min(self._config.http_retry_max_secs, base * (2 ** attempt))
        if exp_delay <= 0:
            return 0.0
        jittered = exp_delay * random.uniform(0.8, 1.2)
        return min(self._config.http_retry_max_secs, max(0.0, jittered))

    def _sleep_interruptible(self, delay: float) -> None:
        if delay > 0 and self._stop_event.wait(delay):
            raise LarkAPIError("Lark client shutting down")

    def _http_json(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        target_path = f"{self._base_path}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req_headers = {
            "Accept": "application/json",
            "Connection": "keep-alive",
        }
        if body is not None:
            req_headers["Content-Type"] = "application/json; charset=utf-8"
        if headers:
            req_headers.update(headers)

        max_attempts = max(1, self._config.http_max_attempts)
        status = 0
        raw = b""
        for attempt in range(max_attempts):
            if self._stop_event.is_set() or self._closed:
                raise LarkAPIError("Lark client shutting down")
            try:
                conn = self._get_conn()
                conn.request(method, target_path, body=data, headers=req_headers)
                resp = conn.getresponse()
                raw = resp.read()
                status = resp.status
                resp_headers = resp.headers
            except (TimeoutError, OSError, http.client.HTTPException) as exc:
                self._reset_conn()
                if attempt + 1 < max_attempts:
                    delay = self._compute_retry_delay(attempt, None)
                    LOG.warning(
                        "Tenant %s %s %s network error (attempt %d/%d): %s; retrying in %.2fs",
                        self._config.name,
                        method,
                        path,
                        attempt + 1,
                        max_attempts,
                        exc,
                        delay,
                    )
                    self._sleep_interruptible(delay)
                    continue
                raise LarkAPIError(f"Lark network error for {path}: {exc}") from exc

            conn_hdr = (resp_headers.get("Connection") or "").lower()
            if "close" in conn_hdr:
                self._reset_conn()

            if status == 429 or 500 <= status <= 599:
                if attempt + 1 < max_attempts:
                    retry_after = _parse_retry_after(resp_headers.get("Retry-After"))
                    delay = self._compute_retry_delay(attempt, retry_after)
                    LOG.warning(
                        "Tenant %s %s %s returned HTTP %d (attempt %d/%d); retrying in %.2fs",
                        self._config.name,
                        method,
                        path,
                        status,
                        attempt + 1,
                        max_attempts,
                        delay,
                    )
                    self._sleep_interruptible(delay)
                    continue
            break

        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LarkAPIError(
                f"Lark returned non-JSON response (HTTP {status}) for {path}",
                status=status,
            ) from exc
        if not isinstance(payload, dict):
            raise LarkAPIError(
                f"Lark returned unexpected JSON type (HTTP {status}) for {path}",
                status=status,
            )
        return status, payload

    def _get_token(self, *, force_refresh: bool = False, failed_token: str | None = None) -> str:
        with self._token_lock:
            now = time.monotonic()
            if self._tenant_token and now < self._token_refresh_after:
                if not force_refresh:
                    return self._tenant_token
                if failed_token is not None and self._tenant_token != failed_token:
                    return self._tenant_token

            status, payload = self._http_json(
                "POST",
                "/open-apis/auth/v3/tenant_access_token/internal",
                body={
                    "app_id": self._config.app_id,
                    "app_secret": self._config.app_secret,
                },
            )
            code = payload.get("code")
            if status != 200 or code != 0:
                msg = payload.get("msg", "unknown auth error")
                raise LarkAPIError(
                    f"Lark auth failed (HTTP {status}, code={code}): {msg}",
                    code=code if isinstance(code, int) else None,
                    status=status,
                )
            token = payload.get("tenant_access_token")
            if not isinstance(token, str) or not token:
                raise LarkAPIError("Lark auth response missing tenant_access_token")
            expire = payload.get("expire", 7200)
            try:
                expire_secs = float(expire)
            except (TypeError, ValueError):
                expire_secs = 7200.0
            skew = min(300.0, expire_secs * 0.2)
            ttl = max(10.0, expire_secs - skew)
            self._tenant_token = token
            self._token_refresh_after = time.monotonic() + ttl
            return token

    def _get_json(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        full_path = path
        if params:
            query = urllib.parse.urlencode(params)
            full_path = f"{path}?{query}"

        last_token: str | None = None
        for attempt in range(2):
            token = self._get_token(force_refresh=(attempt > 0), failed_token=last_token)
            last_token = token
            status, payload = self._http_json(
                "GET",
                full_path,
                headers={"Authorization": f"Bearer {token}"},
            )
            code = payload.get("code")
            if (status == 401 or code in LARK_TOKEN_EXPIRED_CODES) and attempt == 0:
                LOG.info("Tenant %s token expired (HTTP %s, code=%s); refreshing", self._config.name, status, code)
                continue
            if status != 200 or code != 0:
                msg = payload.get("msg", "unknown error")
                raise LarkAPIError(
                    f"Lark GET {path} failed (HTTP {status}, code={code}): {msg}",
                    code=code if isinstance(code, int) else None,
                    status=status,
                )
            return payload

        raise LarkAPIError(f"Lark GET {path} failed after token refresh retry")

    def _paginate_items(self, path: str, page_size: int) -> tuple[list[dict[str, Any]], int | None]:
        items: list[dict[str, Any]] = []
        page_token: str | None = None
        seen_tokens: set[str] = set()
        total: int | None = None

        for _ in range(MAX_PAGINATION_PAGES):
            params: dict[str, Any] = {"page_size": page_size}
            if page_token:
                params["page_token"] = page_token
            payload = self._get_json(path, params)
            data = payload.get("data") or {}
            if not isinstance(data, dict):
                raise LarkAPIError(f"Lark GET {path} returned malformed data object")

            page_items = data.get("items") or []
            if not isinstance(page_items, list):
                raise LarkAPIError(f"Lark GET {path} returned non-list data.items")
            items.extend(x for x in page_items if isinstance(x, dict))

            if isinstance(data.get("total"), int):
                total = data["total"]

            has_more = bool(data.get("has_more"))
            if not has_more:
                return items, total
            next_token = data.get("page_token")
            if not isinstance(next_token, str) or not next_token:
                raise LarkAPIError(f"Lark GET {path} returned has_more=true without page_token")
            if next_token in seen_tokens:
                raise LarkAPIError(f"Lark GET {path} repeated page_token; aborting pagination")
            seen_tokens.add(next_token)
            page_token = next_token

        raise LarkAPIError(f"Lark GET {path} exceeded max pagination pages ({MAX_PAGINATION_PAGES})")

    def get_app_revision(self) -> int | str | None:
        """Fetch GET /open-apis/bitable/v1/apps/{app_token} and return data.app.revision if present."""
        app_tok = urllib.parse.quote(self._config.app_token, safe="")
        payload = self._get_json(f"/open-apis/bitable/v1/apps/{app_tok}")
        data = payload.get("data")
        if not isinstance(data, dict):
            return None
        app = data.get("app")
        if not isinstance(app, dict):
            return None
        rev = app.get("revision")
        if isinstance(rev, bool) or rev is None:
            return None
        if isinstance(rev, int):
            return rev
        if isinstance(rev, str) and rev.strip():
            return rev.strip()
        return None

    def list_tables(self) -> list[dict[str, Any]]:
        app_tok = urllib.parse.quote(self._config.app_token, safe="")
        items, _ = self._paginate_items(f"/open-apis/bitable/v1/apps/{app_tok}/tables", page_size=100)
        return items

    def list_fields(self, table_id: str) -> list[dict[str, Any]]:
        app_tok = urllib.parse.quote(self._config.app_token, safe="")
        tid = urllib.parse.quote(table_id, safe="")
        items, _ = self._paginate_items(
            f"/open-apis/bitable/v1/apps/{app_tok}/tables/{tid}/fields",
            page_size=100,
        )
        return items

    def list_records(self, table_id: str) -> tuple[list[dict[str, Any]], int | None]:
        """Fetch all records via GET /records?page_size=500 (never POST /records/search)."""
        app_tok = urllib.parse.quote(self._config.app_token, safe="")
        tid = urllib.parse.quote(table_id, safe="")
        return self._paginate_items(
            f"/open-apis/bitable/v1/apps/{app_tok}/tables/{tid}/records",
            page_size=500,
        )


def _build_sqlite_snapshot(
    config: TenantConfig,
    tables: list[dict[str, Any]],
    table_fields: dict[str, list[dict[str, Any]]],
    table_records: dict[str, tuple[list[dict[str, Any]], int | None]],
    *,
    synced_at: str,
    synced_epoch: float,
    sync_duration_ms: float,
    revision: int | str | None = None,
) -> Snapshot:
    display_tzinfo = parse_timezone(config.display_tz)
    date_format = config.date_format
    date_suffix = config.date_column_suffix
    special_rules = config.special_columns

    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE sync_meta (
            sql_table TEXT PRIMARY KEY,
            lark_table_id TEXT NOT NULL,
            lark_table_name TEXT NOT NULL,
            row_count INTEGER NOT NULL,
            api_total INTEGER,
            reconciled INTEGER NOT NULL,
            synced_at TEXT NOT NULL,
            special_values TEXT NOT NULL,
            field_count INTEGER NOT NULL,
            warning TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE schema_map (
            sql_table TEXT NOT NULL,
            lark_table_id TEXT NOT NULL,
            lark_table_name TEXT NOT NULL,
            sql_column TEXT NOT NULL,
            lark_field_name TEXT NOT NULL,
            field_type INTEGER,
            sql_type TEXT NOT NULL,
            linked_table_id TEXT,
            linked_table_name TEXT,
            role TEXT NOT NULL,
            hint TEXT,
            null_count INTEGER NOT NULL
        )
        """
    )

    used_table_names: set[str] = set(RESERVED_TABLE_NAMES)
    table_meta_list: list[dict[str, Any]] = []
    table_lookup: dict[str, str] = {}

    for table in tables:
        table_id = str(table.get("table_id") or "").strip()
        table_name = str(table.get("name") or table_id).strip()
        if not table_id:
            continue

        base_sql_table = sanitize_identifier(table_name, f"tbl_{table_id.lower()}", suffix_if_reserved="_tbl")
        sql_table = allocate_unique_name(base_sql_table, used_table_names)
        table_lookup[sql_table.lower()] = sql_table
        table_lookup[table_id.lower()] = sql_table
        table_lookup[table_name.lower()] = sql_table

        fields = table_fields.get(table_id, [])
        records, api_total = table_records.get(table_id, ([], 0))
        warnings: list[str] = []

        if not fields:
            warnings.append("Table exposed zero fields; skipped table creation")
            meta_row = {
                "sql_table": sql_table,
                "lark_table_id": table_id,
                "lark_table_name": table_name,
                "row_count": 0,
                "api_total": api_total,
                "reconciled": 1 if (api_total in (None, 0)) else 0,
                "synced_at": synced_at,
                "special_values": {},
                "field_count": 0,
                "warning": "; ".join(warnings),
            }
            cur.execute(
                """
                INSERT INTO sync_meta (
                    sql_table, lark_table_id, lark_table_name, row_count,
                    api_total, reconciled, synced_at, special_values,
                    field_count, warning
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    meta_row["sql_table"],
                    meta_row["lark_table_id"],
                    meta_row["lark_table_name"],
                    meta_row["row_count"],
                    meta_row["api_total"],
                    meta_row["reconciled"],
                    meta_row["synced_at"],
                    "{}",
                    0,
                    meta_row["warning"],
                ),
            )
            table_meta_list.append({**meta_row, "reconciled": bool(meta_row["reconciled"])})
            continue

        # Plan SQL columns for this table.
        used_cols: set[str] = {"_record_id"}
        col_defs: list[tuple[str, str]] = [("_record_id", "TEXT PRIMARY KEY")]
        field_specs: list[dict[str, Any]] = []
        schema_rows: list[dict[str, Any]] = [
            {
                "sql_table": sql_table,
                "lark_table_id": table_id,
                "lark_table_name": table_name,
                "sql_column": "_record_id",
                "lark_field_name": "_record_id",
                "field_type": None,
                "sql_type": "TEXT",
                "linked_table_id": None,
                "linked_table_name": None,
                "role": "record_id",
                "hint": "Lark record_id primary key; matches JSON entries in <link_col>_ids",
                "null_count": 0,
            }
        ]

        # Pre-pass formulas to decide REAL vs TEXT affinity without silent mangling.
        formula_values_by_field: dict[str, list[tuple[float | str | None, bool]]] = {}
        formula_affinity: dict[str, str] = {}
        for f in fields:
            fname = str(f.get("field_name") or "").strip()
            ftype = f.get("type")
            if ftype == 20 and fname:
                vals: list[tuple[float | str | None, bool]] = []
                has_text = False
                has_num = False
                for rec in records:
                    rf = rec.get("fields") or {}
                    val, is_num = normalize_formula(rf.get(fname))
                    vals.append((val, is_num))
                    if val is not None:
                        if is_num:
                            has_num = True
                        else:
                            has_text = True
                formula_values_by_field[fname] = vals
                prop = f.get("property") or {}
                if has_text:
                    formula_affinity[fname] = "TEXT"
                elif has_num or (isinstance(prop, dict) and prop.get("data_type") == 2):
                    formula_affinity[fname] = "REAL"
                else:
                    formula_affinity[fname] = "TEXT"

        col_special_kinds: dict[str, tuple[str, ...]] = {}

        for f in fields:
            fname = str(f.get("field_name") or "").strip()
            if not fname:
                continue
            fid = str(f.get("field_id") or "")
            ftype = f.get("type")
            prop = f.get("property") or {}
            linked_tid = prop.get("table_id") if isinstance(prop, dict) else None
            linked_tname = prop.get("table_name") if isinstance(prop, dict) else None
            base_col = sanitize_identifier(fname, f"col_{fid.lower() or 'field'}")
            special_kinds = _detect_special_column_kinds(fname, special_rules)

            if ftype in (5, 1001, 1002):
                ms_col = allocate_unique_name(f"{base_col}_ms", used_cols)
                fmt_col = allocate_unique_name(f"{base_col}{date_suffix}", used_cols)
                col_defs.append((ms_col, "INTEGER"))
                col_defs.append((fmt_col, "TEXT"))
                field_specs.append({
                    "kind": "date",
                    "field_name": fname,
                    "field_type": ftype,
                    "cols": (ms_col, fmt_col),
                    "null_count": 0,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": ms_col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": "INTEGER",
                    "linked_table_id": None,
                    "linked_table_name": None,
                    "role": "date_ms",
                    "hint": f"Epoch milliseconds UTC; pair with {fmt_col} for {config.display_tz} ({date_format})",
                    "null_count": 0,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": fmt_col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": "TEXT",
                    "linked_table_id": None,
                    "linked_table_name": None,
                    "role": "date_formatted",
                    "hint": f"Formatted {date_format} in {config.display_tz}",
                    "null_count": 0,
                })
            elif ftype in (18, 21):
                txt_col = allocate_unique_name(base_col, used_cols)
                ids_col = allocate_unique_name(f"{base_col}_ids", used_cols)
                col_defs.append((txt_col, "TEXT"))
                col_defs.append((ids_col, "TEXT"))
                link_hint = f"Link display text (join via {ids_col} JSON array against target _record_id)"
                ids_hint = "JSON array of linked record_ids (NULL when absent)"
                if linked_tid:
                    link_hint = f"Link to table {linked_tname or linked_tid} ({linked_tid}); display text"
                    ids_hint = f"JSON array of {linked_tname or linked_tid} ({linked_tid}) record_ids; NULL when absent"
                field_specs.append({
                    "kind": "link",
                    "field_name": fname,
                    "field_type": ftype,
                    "cols": (txt_col, ids_col),
                    "null_count": 0,
                    "ids_null_count": 0,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": txt_col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": "TEXT",
                    "linked_table_id": linked_tid,
                    "linked_table_name": linked_tname,
                    "role": "primary",
                    "hint": link_hint,
                    "null_count": 0,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": ids_col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": "TEXT",
                    "linked_table_id": linked_tid,
                    "linked_table_name": linked_tname,
                    "role": "link_ids",
                    "hint": ids_hint,
                    "null_count": 0,
                })
                if special_kinds:
                    col_special_kinds[txt_col] = special_kinds
            elif ftype == 2:
                col = allocate_unique_name(base_col, used_cols)
                col_defs.append((col, "REAL"))
                field_specs.append({
                    "kind": "number",
                    "field_name": fname,
                    "field_type": ftype,
                    "cols": (col,),
                    "null_count": 0,
                    "issues": 0,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": "REAL",
                    "linked_table_id": None,
                    "linked_table_name": None,
                    "role": "primary",
                    "hint": "Number coerced to REAL (GET /records returns numbers as strings)",
                    "null_count": 0,
                })
                if special_kinds:
                    col_special_kinds[col] = special_kinds
            elif ftype == 7:
                col = allocate_unique_name(base_col, used_cols)
                col_defs.append((col, "INTEGER"))
                field_specs.append({
                    "kind": "checkbox",
                    "field_name": fname,
                    "field_type": ftype,
                    "cols": (col,),
                    "null_count": 0,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": "INTEGER",
                    "linked_table_id": None,
                    "linked_table_name": None,
                    "role": "primary",
                    "hint": "Checkbox boolean stored as 1/0",
                    "null_count": 0,
                })
                if special_kinds:
                    col_special_kinds[col] = special_kinds
            elif ftype == 19:
                col = allocate_unique_name(base_col, used_cols)
                col_defs.append((col, "TEXT"))
                field_specs.append({
                    "kind": "lookup",
                    "field_name": fname,
                    "field_type": ftype,
                    "cols": (col,),
                    "null_count": 0,
                    "all_numeric": True,
                    "has_value": False,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": "TEXT",
                    "linked_table_id": linked_tid,
                    "linked_table_name": linked_tname,
                    "role": "primary",
                    "hint": "Flattened lookup TEXT",
                    "null_count": 0,
                })
                if special_kinds:
                    col_special_kinds[col] = special_kinds
            elif ftype == 20:
                col = allocate_unique_name(base_col, used_cols)
                affinity = formula_affinity.get(fname, "TEXT")
                col_defs.append((col, affinity))
                field_specs.append({
                    "kind": "formula",
                    "field_name": fname,
                    "field_type": ftype,
                    "cols": (col,),
                    "affinity": affinity,
                    "null_count": 0,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": affinity,
                    "linked_table_id": None,
                    "linked_table_name": None,
                    "role": "primary",
                    "hint": f"Formula normalized as {affinity}",
                    "null_count": 0,
                })
                if special_kinds:
                    col_special_kinds[col] = special_kinds
            else:
                col = allocate_unique_name(base_col, used_cols)
                col_defs.append((col, "TEXT"))
                kind = "select" if ftype in (3, 4) else "text"
                hint = None
                if ftype == 3:
                    hint = "Single select TEXT"
                elif ftype == 4:
                    hint = "Multi select flattened to comma-separated TEXT"
                elif ftype == 1:
                    hint = "Text"
                field_specs.append({
                    "kind": kind,
                    "field_name": fname,
                    "field_type": ftype,
                    "cols": (col,),
                    "null_count": 0,
                })
                schema_rows.append({
                    "sql_table": sql_table,
                    "lark_table_id": table_id,
                    "lark_table_name": table_name,
                    "sql_column": col,
                    "lark_field_name": fname,
                    "field_type": ftype,
                    "sql_type": "TEXT",
                    "linked_table_id": linked_tid,
                    "linked_table_name": linked_tname,
                    "role": "primary",
                    "hint": hint,
                    "null_count": 0,
                })
                if special_kinds:
                    col_special_kinds[col] = special_kinds

        ddl_cols = ", ".join(f'"{c}" {t}' for c, t in col_defs)
        cur.execute(f'CREATE TABLE "{sql_table}" ({ddl_cols})')

        insert_cols = [c for c, _ in col_defs]
        placeholders = ", ".join("?" for _ in insert_cols)
        quoted_cols = ", ".join(f'"{c}"' for c in insert_cols)
        insert_sql = f'INSERT OR REPLACE INTO "{sql_table}" ({quoted_cols}) VALUES ({placeholders})'

        special_seen: dict[str, set[str]] = {}

        def _record_special(col_name: str, val: Any) -> None:
            if val is None:
                return
            kinds = col_special_kinds.get(col_name)
            if not kinds:
                return
            sval = str(val)
            for kind_name in kinds:
                special_seen.setdefault(kind_name, set()).add(sval)

        batch_rows: list[tuple[Any, ...]] = []
        for rec_idx, rec in enumerate(records):
            rec_id = str(rec.get("record_id") or rec.get("id") or f"row_{rec_idx}")
            rf = rec.get("fields") or {}
            row_vals: list[Any] = [rec_id]
            for spec in field_specs:
                kind = spec["kind"]
                fname = spec["field_name"]
                raw = rf.get(fname)
                if kind == "date":
                    ms_val, fmt_val = format_epoch_ms(raw, tz=display_tzinfo, date_format=date_format)
                    if ms_val is None:
                        spec["null_count"] += 1
                    row_vals.extend((ms_val, fmt_val))
                elif kind == "link":
                    txt_val, ids_val = normalize_link(raw)
                    if txt_val is None:
                        spec["null_count"] += 1
                    if ids_val is None:
                        spec["ids_null_count"] += 1
                    row_vals.extend((txt_val, ids_val))
                    _record_special(spec["cols"][0], txt_val)
                elif kind == "number":
                    num_val, had_issue = coerce_float(raw)
                    if num_val is None:
                        spec["null_count"] += 1
                    if had_issue:
                        spec["issues"] += 1
                    row_vals.append(num_val)
                    _record_special(spec["cols"][0], num_val)
                elif kind == "checkbox":
                    cb_val = normalize_checkbox(raw)
                    if cb_val is None:
                        spec["null_count"] += 1
                    row_vals.append(cb_val)
                    _record_special(spec["cols"][0], cb_val)
                elif kind == "lookup":
                    lk_val = normalize_lookup(raw)
                    if lk_val is None:
                        spec["null_count"] += 1
                    else:
                        spec["has_value"] = True
                        if not _is_numeric_string(lk_val):
                            spec["all_numeric"] = False
                    row_vals.append(lk_val)
                    _record_special(spec["cols"][0], lk_val)
                elif kind == "formula":
                    fval, _ = formula_values_by_field[fname][rec_idx]
                    if spec["affinity"] == "TEXT" and isinstance(fval, float):
                        # Preserve clean int formatting when column is TEXT affinity.
                        fval = str(int(fval)) if fval.is_integer() else str(fval)
                    if fval is None:
                        spec["null_count"] += 1
                    row_vals.append(fval)
                    _record_special(spec["cols"][0], fval)
                elif kind == "select":
                    sel_val = normalize_select(raw)
                    if sel_val is None:
                        spec["null_count"] += 1
                    row_vals.append(sel_val)
                    _record_special(spec["cols"][0], sel_val)
                else:
                    txt_val = normalize_text(raw)
                    if txt_val is None:
                        spec["null_count"] += 1
                    row_vals.append(txt_val)
                    _record_special(spec["cols"][0], txt_val)
            batch_rows.append(tuple(row_vals))

        if batch_rows:
            cur.executemany(insert_sql, batch_rows)

        # Backfill null counts & dynamic lookup/coercion hints into schema_map.
        schema_by_col = {sr["sql_column"]: sr for sr in schema_rows}
        for spec in field_specs:
            if spec["kind"] == "date":
                for col_name in spec["cols"]:
                    schema_by_col[col_name]["null_count"] = spec["null_count"]
            elif spec["kind"] == "link":
                schema_by_col[spec["cols"][0]]["null_count"] = spec["null_count"]
                schema_by_col[spec["cols"][1]]["null_count"] = spec["ids_null_count"]
            elif spec["kind"] == "number":
                col_name = spec["cols"][0]
                schema_by_col[col_name]["null_count"] = spec["null_count"]
                if spec["issues"] > 0:
                    warnings.append(f"Column {col_name} had {spec['issues']} non-finite/unparseable value(s) coerced to NULL")
            elif spec["kind"] == "lookup":
                col_name = spec["cols"][0]
                schema_by_col[col_name]["null_count"] = spec["null_count"]
                if spec["has_value"] and spec["all_numeric"]:
                    schema_by_col[col_name]["hint"] = (
                        f"Flattened lookup TEXT (numeric values detected; use CAST(\"{col_name}\" AS REAL) for sums)"
                    )
            else:
                schema_by_col[spec["cols"][0]]["null_count"] = spec["null_count"]

        for sr in schema_rows:
            cur.execute(
                """
                INSERT INTO schema_map (
                    sql_table, lark_table_id, lark_table_name, sql_column,
                    lark_field_name, field_type, sql_type, linked_table_id,
                    linked_table_name, role, hint, null_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sr["sql_table"],
                    sr["lark_table_id"],
                    sr["lark_table_name"],
                    sr["sql_column"],
                    sr["lark_field_name"],
                    sr["field_type"],
                    sr["sql_type"],
                    sr["linked_table_id"],
                    sr["linked_table_name"],
                    sr["role"],
                    sr["hint"],
                    sr["null_count"],
                ),
            )

        actual_row_count = cur.execute(f'SELECT COUNT(*) FROM "{sql_table}"').fetchone()[0]
        if len(records) != actual_row_count:
            warnings.append(f"Deduplicated record_ids: fetched {len(records)}, stored {actual_row_count}")
        reconciled = 1 if (api_total is not None and actual_row_count == api_total and len(records) == api_total) else (
            1 if api_total is None else 0
        )
        if api_total is not None and actual_row_count != api_total:
            warnings.append(f"Row count mismatch: row_count={actual_row_count}, api_total={api_total}")

        special_values = {
            kind_name: sorted(special_seen[kind_name])
            for kind_name, _ in special_rules
            if special_seen.get(kind_name)
        }
        warning_text = "; ".join(warnings) if warnings else None

        cur.execute(
            """
            INSERT INTO sync_meta (
                sql_table, lark_table_id, lark_table_name, row_count,
                api_total, reconciled, synced_at, special_values,
                field_count, warning
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sql_table,
                table_id,
                table_name,
                actual_row_count,
                api_total,
                reconciled,
                synced_at,
                json.dumps(special_values, ensure_ascii=False),
                len(fields),
                warning_text,
            ),
        )
        table_meta_list.append({
            "sql_table": sql_table,
            "lark_table_id": table_id,
            "lark_table_name": table_name,
            "row_count": actual_row_count,
            "api_total": api_total,
            "reconciled": bool(reconciled),
            "synced_at": synced_at,
            "special_values": special_values,
            "field_count": len(fields),
            "warning": warning_text,
        })

    # Pre-connect built-in JSON table-valued functions before installing the
    # strict authorizer. Older SQLite builds (e.g. 3.40.x on Debian 12 / Python 3.11)
    # check SQLITE_UPDATE on sqlite_master during the first eponymous vtab
    # declaration; warming them here preserves strict read-only authorization.
    for vtab in ("json_each", "json_tree"):
        try:
            conn.execute(f"SELECT 1 FROM {vtab}('[]')").fetchall()
        except sqlite3.OperationalError:
            pass

    # Lock snapshot down to strict read-only before exposing it to queries.
    conn.commit()
    cur.close()
    conn.execute("PRAGMA query_only = ON")
    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES)
    conn.set_authorizer(_readonly_authorizer)

    return Snapshot(
        conn=conn,
        synced_at=synced_at,
        synced_epoch=synced_epoch,
        sync_duration_ms=sync_duration_ms,
        table_meta=table_meta_list,
        table_lookup=table_lookup,
        revision=revision,
    )


class TenantStore:
    """Manages one tenant's Lark client, SWR background refresh, atomic SQLite snapshot, and MCP tools."""

    def __init__(self, config: TenantConfig, client: LarkClient | None = None):
        self.config = config
        self._stop_event = threading.Event()
        self._client = client or LarkClient(config, stop_event=self._stop_event)
        self._sync_lock = threading.Lock()
        self._query_lock = threading.Lock()
        self._ready_cond = threading.Condition(self._query_lock)
        self._bg_lock = threading.Lock()
        self._bg_thread: threading.Thread | None = None
        self._warmup_thread: threading.Thread | None = None
        self._snapshot: Snapshot | None = None
        self._verified_at: str | None = None
        self._verified_epoch: float = 0.0
        self._last_sync_attempt_at: str | None = None
        self._last_sync_error: str | None = None
        self._consecutive_failures: int = 0
        self._last_forced_sync: float = 0.0

    def is_ready(self) -> bool:
        with self._query_lock:
            return self._snapshot is not None

    def start(self) -> None:
        """Start the daemon background refresh thread (idempotent)."""
        with self._bg_lock:
            if self._stop_event.is_set():
                return
            if self._bg_thread is not None and self._bg_thread.is_alive():
                return
            t = threading.Thread(
                target=self._refresh_loop,
                name=f"lark-refresh-{self.config.name}",
                daemon=True,
            )
            self._bg_thread = t
            t.start()

    def _ensure_warmup_started(self) -> None:
        """Ensure an initial warmup thread is running if start() was not called."""
        with self._bg_lock:
            if self._stop_event.is_set():
                return
            if self._bg_thread is not None and self._bg_thread.is_alive():
                return
            if self._warmup_thread is not None and self._warmup_thread.is_alive():
                return
            t = threading.Thread(
                target=self._warmup_loop,
                name=f"lark-warmup-{self.config.name}",
                daemon=True,
            )
            self._warmup_thread = t
            t.start()

    def _next_refresh_delay(self, failure_count: int) -> float:
        if failure_count > 0:
            sched = self.config.sync_failure_backoff_secs
            idx = min(failure_count - 1, len(sched) - 1)
            return max(0.0, sched[idx])
        jitter = self.config.refresh_jitter_frac
        factor = 1.0 + random.uniform(-jitter, jitter) if jitter > 0 else 1.0
        return max(0.0, self.config.sync_ttl_secs * factor)

    def _estimate_retry_after(self) -> float:
        if self._consecutive_failures > 0:
            sched = self.config.sync_failure_backoff_secs
            idx = min(self._consecutive_failures - 1, len(sched) - 1)
            return round(max(1.0, sched[idx]), 1)
        return 1.0

    def _refresh_loop(self) -> None:
        LOG.info(
            "Tenant %s background refresh started (interval=%.1fs, jitter=+/-%.0f%%, stale_after=%.1fs, concurrency=%d)",
            self.config.name,
            self.config.sync_ttl_secs,
            self.config.refresh_jitter_frac * 100.0,
            self.config.stale_after_secs or (self.config.sync_ttl_secs * 2.0),
            self.config.sync_concurrency,
        )
        while not self._stop_event.is_set():
            try:
                self._refresh_once(check_revision=True)
            except Exception as exc:
                # _refresh_once records state; guard against unexpected exceptions.
                LOG.exception("Tenant %s unexpected error in background refresh: %s", self.config.name, exc)
            with self._query_lock:
                failures = self._consecutive_failures
            delay = self._next_refresh_delay(failures)
            if self._stop_event.wait(delay):
                break

    def _warmup_loop(self) -> None:
        while not self._stop_event.is_set() and not self.is_ready():
            try:
                self._refresh_once(check_revision=True)
            except Exception as exc:
                LOG.exception("Tenant %s unexpected error in cold-pod warmup: %s", self.config.name, exc)
            if self.is_ready():
                break
            with self._query_lock:
                failures = self._consecutive_failures
            delay = self._next_refresh_delay(failures)
            if self._stop_event.wait(delay):
                break

    def _is_stale_locked(self, snap: Snapshot | None) -> bool:
        if snap is None:
            return True
        if self._last_sync_error is not None:
            return True
        stale_after = (
            self.config.stale_after_secs
            if self.config.stale_after_secs is not None
            else self.config.sync_ttl_secs * 2.0
        )
        ref_epoch = max(snap.synced_epoch, self._verified_epoch)
        return (time.monotonic() - ref_epoch) >= stale_after

    def _record_sync_failure(self, err: Exception) -> None:
        attempt_at = _utc_now_iso()
        err_msg = _sanitize_single_line(str(err)) or err.__class__.__name__
        with self._query_lock:
            self._last_sync_attempt_at = attempt_at
            self._last_sync_error = err_msg
            self._consecutive_failures += 1
            failures = self._consecutive_failures
            has_snap = self._snapshot is not None
        next_delay = self._next_refresh_delay(failures)
        LOG.warning(
            "Tenant %s sync failed (attempt #%d, keeping_last_good=%s, next_backoff=%.1fs): %s",
            self.config.name,
            failures,
            has_snap,
            next_delay,
            err_msg,
        )

    def _refresh_once(self, *, check_revision: bool = True) -> Snapshot | None:
        """Run one sync/verification cycle, capturing errors without dropping last-good snapshot."""
        with self._sync_lock:
            if self._stop_event.is_set():
                return self._snapshot
            try:
                return self._do_sync_locked(check_revision=check_revision)
            except Exception as exc:
                self._record_sync_failure(exc)
                return self._snapshot

    def _ensure_synced(self) -> Snapshot:
        """Return active snapshot immediately if warmed; otherwise bounded singleflight wait."""
        with self._query_lock:
            if self._snapshot is not None:
                return self._snapshot

        self._ensure_warmup_started()
        deadline = time.monotonic() + max(0.0, self.config.warmup_wait_secs)
        with self._ready_cond:
            while self._snapshot is None and not self._stop_event.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise WarmingError(
                        tenant=self.config.name,
                        retry_after_secs=self._estimate_retry_after(),
                        last_sync_attempt_at=self._last_sync_attempt_at,
                        last_sync_error=self._last_sync_error,
                    )
                self._ready_cond.wait(timeout=remaining)
            if self._snapshot is not None:
                return self._snapshot
            raise WarmingError(
                tenant=self.config.name,
                retry_after_secs=self._estimate_retry_after(),
                last_sync_attempt_at=self._last_sync_attempt_at,
                last_sync_error=self._last_sync_error,
            )

    def _do_sync_locked(self, *, check_revision: bool = False) -> Snapshot | None:
        started = time.monotonic()
        with self._query_lock:
            existing_snap = self._snapshot

        current_rev: int | str | None = None
        if check_revision:
            try:
                current_rev = self._client.get_app_revision()
            except Exception as exc:
                LOG.warning(
                    "Tenant %s revision check unavailable; falling back to full sync: %s",
                    self.config.name,
                    exc,
                )
                current_rev = None

            if (
                existing_snap is not None
                and current_rev is not None
                and existing_snap.revision is not None
                and current_rev == existing_snap.revision
            ):
                verified_at = _utc_now_iso()
                verified_epoch = time.monotonic()
                with self._ready_cond:
                    self._verified_at = verified_at
                    self._verified_epoch = verified_epoch
                    self._last_sync_attempt_at = verified_at
                    self._last_sync_error = None
                    self._consecutive_failures = 0
                    self._ready_cond.notify_all()
                LOG.info(
                    "Tenant %s revision %r unchanged; skipped full sync (verified_at=%s)",
                    self.config.name,
                    current_rev,
                    verified_at,
                )
                return existing_snap

        raw_tables = self._client.list_tables()
        if self.config.allowed_tables is not None:
            allowed = set(self.config.allowed_tables)
            tables = [
                t for t in raw_tables
                if str(t.get("table_id") or "") in allowed or str(t.get("name") or "") in allowed
            ]
        else:
            tables = raw_tables

        table_ids: list[str] = []
        for t in tables:
            tid = str(t.get("table_id") or "").strip()
            if tid:
                table_ids.append(tid)

        table_fields: dict[str, list[dict[str, Any]]] = {}
        table_records: dict[str, tuple[list[dict[str, Any]], int | None]] = {}

        if table_ids:
            abort_event = threading.Event()

            def _fetch_table(tid: str) -> tuple[str, list[dict[str, Any]], tuple[list[dict[str, Any]], int | None]]:
                if abort_event.is_set() or self._stop_event.is_set():
                    raise LarkAPIError(f"Sync aborted for table {tid}")
                fields = self._client.list_fields(tid)
                if abort_event.is_set() or self._stop_event.is_set():
                    raise LarkAPIError(f"Sync aborted for table {tid}")
                records = self._client.list_records(tid) if fields else ([], 0)
                return tid, fields, records

            max_workers = max(1, min(self.config.sync_concurrency, len(table_ids)))
            executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=max_workers,
                thread_name_prefix=f"lark-sync-{self.config.name}",
            )
            future_to_tid: dict[concurrent.futures.Future[Any], str] = {}
            try:
                future_to_tid = {executor.submit(_fetch_table, tid): tid for tid in table_ids}
                for fut in concurrent.futures.as_completed(future_to_tid):
                    tid, fields, records = fut.result()
                    table_fields[tid] = fields
                    table_records[tid] = records
            except Exception:
                abort_event.set()
                for fut in future_to_tid:
                    fut.cancel()
                executor.shutdown(wait=False, cancel_futures=True)
                raise
            else:
                executor.shutdown(wait=True)

        synced_at = _utc_now_iso()
        synced_epoch = time.monotonic()
        duration_ms = round((synced_epoch - started) * 1000.0, 2)

        new_snap = _build_sqlite_snapshot(
            self.config,
            tables,
            table_fields,
            table_records,
            synced_at=synced_at,
            synced_epoch=synced_epoch,
            sync_duration_ms=duration_ms,
            revision=current_rev,
        )

        with self._ready_cond:
            if self._stop_event.is_set():
                try:
                    new_snap.conn.close()
                except Exception:
                    pass
                return self._snapshot
            old_snap = self._snapshot
            self._snapshot = new_snap
            self._verified_at = synced_at
            self._verified_epoch = synced_epoch
            self._last_sync_attempt_at = synced_at
            self._last_sync_error = None
            self._consecutive_failures = 0
            if old_snap is not None:
                try:
                    old_snap.conn.close()
                except Exception:
                    pass
            self._ready_cond.notify_all()
        LOG.info(
            "Tenant %s synced %d tables in %.1f ms (revision=%r, concurrency=%d)",
            self.config.name,
            len(new_snap.table_meta),
            duration_ms,
            current_rev,
            self.config.sync_concurrency,
        )
        return new_snap

    def _reconciliation_summary_locked(self, snap: Snapshot) -> dict[str, Any]:
        stale = self._is_stale_locked(snap)
        verified_at = self._verified_at
        last_sync_attempt_at = self._last_sync_attempt_at
        last_sync_error = self._last_sync_error
        mismatched = [
            f"{t['sql_table']}({t['row_count']}/{t['api_total']})"
            for t in snap.table_meta
            if not t["reconciled"]
        ]
        all_reconciled = len(mismatched) == 0
        line = (
            f"synced_at={snap.synced_at} | tables={len(snap.table_meta)} | "
            f"stale={str(stale).lower()} | all_reconciled={str(all_reconciled).lower()}"
        )
        if mismatched:
            line += f" | mismatches={', '.join(mismatched)}"
        if verified_at:
            line += f" | verified_at={verified_at}"
        if last_sync_error:
            line += f" | last_sync_error={_sanitize_single_line(last_sync_error)}"
        return {
            "synced_at": snap.synced_at,
            "verified_at": verified_at,
            "last_sync_attempt_at": last_sync_attempt_at,
            "last_sync_error": last_sync_error,
            "stale": stale,
            "all_reconciled": all_reconciled,
            "mismatched_tables": mismatched,
            "reconciliation_line": line,
        }

    def list_tables(self) -> dict[str, Any]:
        snap = self._ensure_synced()
        with self._query_lock:
            active_snap = self._snapshot or snap
            rec = self._reconciliation_summary_locked(active_snap)
            tables = active_snap.table_meta
        return {
            "tenant": self.config.name,
            "ttl_secs": self.config.sync_ttl_secs,
            **rec,
            "tables": tables,
            "metadata_tables": ["sync_meta", "schema_map"],
        }

    def describe_table(self, table: str) -> dict[str, Any]:
        if not isinstance(table, str) or not table.strip():
            raise ToolInputError("Parameter 'table' must be a non-empty string")
        snap = self._ensure_synced()
        key = table.strip().lower()
        with self._query_lock:
            active_snap = self._snapshot or snap
            sql_table = active_snap.table_lookup.get(key)
            if sql_table is None:
                available = ", ".join(t["sql_table"] for t in active_snap.table_meta)
                raise ToolInputError(f"Unknown table {table!r}. Available tables: {available}")
            meta = next(t for t in active_snap.table_meta if t["sql_table"] == sql_table)
            rows = active_snap.conn.execute(
                """
                SELECT sql_column, lark_field_name, field_type, sql_type,
                       linked_table_id, linked_table_name, role, hint, null_count
                FROM schema_map
                WHERE sql_table = ?
                ORDER BY rowid
                """,
                (sql_table,),
            ).fetchall()
            rec_summary = self._reconciliation_summary_locked(active_snap)

        columns = [
            {
                "sql_column": r["sql_column"],
                "lark_field_name": r["lark_field_name"],
                "field_type": r["field_type"],
                "sql_type": r["sql_type"],
                "linked_table_id": r["linked_table_id"],
                "linked_table_name": r["linked_table_name"],
                "role": r["role"],
                "hint": r["hint"],
                "null_count": r["null_count"],
            }
            for r in rows
        ]
        hints = [
            "Use query_sql with read-only SELECT/WITH statements.",
            "Join link fields via target._record_id = json_each.value on <link_col>_ids (check <link_col>_ids IS NOT NULL).",
        ]
        if any(c["role"] == "date_formatted" for c in columns):
            fmt_pattern = f"<col>{self.config.date_column_suffix}" if self.config.date_column_suffix else "<col>"
            hints.append(
                f"Date columns come in pairs: <col>_ms (INTEGER UTC epoch ms) and "
                f"{fmt_pattern} ({self.config.date_format} in {self.config.display_tz})."
            )
        if any(c["field_type"] == 19 and c["hint"] and "CAST(" in c["hint"] for c in columns):
            hints.append("Numeric lookup columns are stored as TEXT; wrap with CAST(col AS REAL) before aggregating.")
        for kind, vals in (meta.get("special_values") or {}).items():
            if vals:
                hints.append(f"Distinct {kind} values in this table: {vals}")

        return {
            "tenant": self.config.name,
            **rec_summary,
            "table": meta,
            "columns": columns,
            "sample_shape_hints": hints,
        }

    def query_sql(
        self,
        sql: str,
        max_rows: int = DEFAULT_QUERY_ROWS,
        *,
        max_rows_cap: int | None = None,
        max_output_bytes_cap: int | None = None,
        timeout_secs: float | None = None,
    ) -> dict[str, Any]:
        if not isinstance(sql, str) or not sql.strip():
            raise ToolInputError("Parameter 'sql' must be a non-empty string")
        if isinstance(max_rows, bool) or not isinstance(max_rows, int):
            raise ToolInputError("Parameter 'max_rows' must be an integer")
        effective_max_rows = self.config.max_rows if max_rows_cap is None else max_rows_cap
        effective_max_bytes = (
            self.config.max_output_bytes if max_output_bytes_cap is None else max_output_bytes_cap
        )
        effective_timeout = self.config.query_timeout_secs if timeout_secs is None else timeout_secs
        row_limit = max(1, min(max_rows, effective_max_rows))

        stripped = _strip_leading_comments(sql).lstrip()
        first_token_match = re.match(r"([A-Za-z]+)", stripped)
        if not first_token_match or first_token_match.group(1).upper() not in ("SELECT", "WITH"):
            raise ToolInputError("Only read-only SELECT or WITH queries are allowed")

        snap = self._ensure_synced()
        deadline = time.monotonic() + effective_timeout
        timed_out = False

        def _progress() -> int:
            nonlocal timed_out
            if time.monotonic() > deadline:
                timed_out = True
                return 1
            return 0

        with self._query_lock:
            active_snap = self._snapshot or snap
            conn = active_snap.conn
            conn.set_progress_handler(_progress, 1000)
            try:
                cursor = conn.execute(sql)
                col_names = [desc[0] for desc in (cursor.description or ())]
                fetched = cursor.fetchmany(row_limit + 1)
                cursor.close()
            except sqlite3.OperationalError as exc:
                if timed_out or "interrupted" in str(exc).lower():
                    raise ToolInputError(
                        f"Query exceeded timeout ({effective_timeout:.1f}s)"
                    ) from exc
                raise ToolInputError(f"SQL error: {exc}") from exc
            except sqlite3.DatabaseError as exc:
                raise ToolInputError(f"SQL rejected: {exc}") from exc
            except sqlite3.ProgrammingError as exc:
                raise ToolInputError(f"SQL error (only a single statement is allowed): {exc}") from exc
            finally:
                conn.set_progress_handler(None, 0)
            rec = self._reconciliation_summary_locked(active_snap)

        truncated = False
        truncation_reason: str | None = None
        if len(fetched) > row_limit:
            fetched = fetched[:row_limit]
            truncated = True
            truncation_reason = f"row_cap ({row_limit})"

        rows_out: list[list[Any]] = []
        used_bytes = 0
        budget_bytes = max(512, effective_max_bytes - 1024)
        for row in fetched:
            row_list = [row[i] for i in range(len(col_names))]
            encoded = json.dumps(row_list, ensure_ascii=False).encode("utf-8")
            if rows_out and (used_bytes + len(encoded) + 2) > budget_bytes:
                truncated = True
                truncation_reason = (
                    f"{truncation_reason}; byte_cap ({effective_max_bytes})"
                    if truncation_reason
                    else f"byte_cap ({effective_max_bytes})"
                )
                break
            rows_out.append(row_list)
            used_bytes += len(encoded) + 2

        return {
            "tenant": self.config.name,
            "columns": col_names,
            "rows": rows_out,
            "row_count": len(rows_out),
            "truncated": truncated,
            "truncation_reason": truncation_reason,
            "sync_meta": rec,
        }

    def sync_base(self) -> dict[str, Any]:
        with self._sync_lock:
            now = time.monotonic()
            with self._query_lock:
                existing_snap = self._snapshot
                last_forced = self._last_forced_sync
                if existing_snap is not None and last_forced > 0:
                    elapsed = now - last_forced
                    if elapsed < self.config.forced_sync_cooldown_secs:
                        retry_after = round(self.config.forced_sync_cooldown_secs - elapsed, 1)
                        rec = self._reconciliation_summary_locked(existing_snap)
                        return {
                            "tenant": self.config.name,
                            "throttled": True,
                            "retry_after_secs": retry_after,
                            **rec,
                            "tables": existing_snap.table_meta,
                        }
            try:
                snap = self._do_sync_locked(check_revision=False)
            except Exception as exc:
                self._record_sync_failure(exc)
                raise
            if snap is None:
                raise LarkAPIError("Tenant store shutting down")
            self._last_forced_sync = time.monotonic()
        with self._query_lock:
            rec = self._reconciliation_summary_locked(snap)
        return {
            "tenant": self.config.name,
            "throttled": False,
            "sync_duration_ms": snap.sync_duration_ms,
            **rec,
            "tables": snap.table_meta,
        }

    def close(self) -> None:
        self._stop_event.set()
        with self._ready_cond:
            self._ready_cond.notify_all()
        self._client.close()
        with self._bg_lock:
            bg = self._bg_thread
            warmup = self._warmup_thread
        cur_thread = threading.current_thread()
        for t in (bg, warmup):
            if t is not None and t is not cur_thread and t.is_alive():
                t.join(timeout=1.0)
        with self._query_lock:
            if self._snapshot is not None:
                try:
                    self._snapshot.conn.close()
                except Exception:
                    pass
                self._snapshot = None


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_tables",
        "description": (
            "List all tables in this tenant's synced Lark Base along with row counts, "
            "api_total, reconciliation status (row_count == api_total), synced_at, "
            "verified_at, last_sync_attempt_at, last_sync_error, stale flag, "
            "and any configured distinct-value summaries (special_values)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "describe_table",
        "description": (
            "Inspect SQLite column names, original Lark field names, Lark field types, "
            "linked target table_ids, null counts, and shape hints for a table "
            "(accepts SQL table name, Lark table_id, or Lark table name)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "description": "SQL table name, Lark table_id, or original Lark table name.",
                }
            },
            "required": ["table"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "query_sql",
        "description": (
            "Execute a read-only SQLite SELECT or WITH query against this tenant's synced "
            "Lark Base snapshot (also contains sync_meta and schema_map tables). "
            "Returns columns, rows, truncation flag, and reconciliation metadata."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "Read-only SQLite SELECT or WITH query.",
                },
                "max_rows": {
                    "type": "integer",
                    "description": "Maximum rows to return (default 100, capped at tenant max_rows).",
                    "minimum": 1,
                    "maximum": DEFAULT_MAX_ROWS,
                    "default": DEFAULT_QUERY_ROWS,
                },
            },
            "required": ["sql"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "sync_base",
        "description": (
            "Force an immediate re-sync of this tenant's Lark Base into in-memory SQLite "
            "(rate-limited with a cooldown between forced syncs) and return per-table "
            "row_count vs api_total reconciliation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
]


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _mcp_tool_text(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def dispatch_jsonrpc(store: TenantStore, message: dict[str, Any]) -> dict[str, Any] | None:
    """Dispatch a single JSON-RPC 2.0 request. Returns None for notifications."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _jsonrpc_error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")

    method = message.get("method")
    has_id = "id" in message
    req_id = message.get("id")
    params = message.get("params")

    if not isinstance(method, str) or not method:
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

    # Notifications (no id) require no JSON-RPC response body.
    if not has_id:
        return None

    if params is not None and not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected object")
    params_obj = params or {}

    if method == "initialize":
        requested = params_obj.get("protocolVersion")
        if requested in SUPPORTED_PROTOCOL_VERSIONS:
            protocol_version = requested
        else:
            protocol_version = DEFAULT_PROTOCOL_VERSION
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": protocol_version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": MCP_TOOLS})

    if method == "tools/call":
        name = params_obj.get("name")
        arguments = params_obj.get("arguments")
        if not isinstance(name, str) or not name:
            return _jsonrpc_error(req_id, -32602, "Invalid params: missing tool name")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be an object")
        try:
            if name == "list_tables":
                if arguments:
                    raise ToolInputError(f"Unexpected arguments for list_tables: {sorted(arguments.keys())}")
                result = store.list_tables()
            elif name == "describe_table":
                unexpected = set(arguments.keys()) - {"table"}
                if unexpected:
                    raise ToolInputError(f"Unexpected arguments for describe_table: {sorted(unexpected)}")
                result = store.describe_table(arguments.get("table", ""))
            elif name == "query_sql":
                unexpected = set(arguments.keys()) - {"sql", "max_rows"}
                if unexpected:
                    raise ToolInputError(f"Unexpected arguments for query_sql: {sorted(unexpected)}")
                max_rows = arguments.get("max_rows", DEFAULT_QUERY_ROWS)
                result = store.query_sql(arguments.get("sql", ""), max_rows=max_rows)
            elif name == "sync_base":
                if arguments:
                    raise ToolInputError(f"Unexpected arguments for sync_base: {sorted(arguments.keys())}")
                result = store.sync_base()
            else:
                return _jsonrpc_error(req_id, -32602, f"Unknown tool: {name}")
        except ToolInputError as exc:
            return _jsonrpc_result(req_id, _mcp_tool_text(str(exc), is_error=True))
        except WarmingError as exc:
            return _jsonrpc_result(req_id, _mcp_tool_text(exc.to_dict(), is_error=True))
        except LarkAPIError as exc:
            LOG.warning("Tenant %s Lark API error in %s: %s", store.config.name, name, exc)
            return _jsonrpc_result(req_id, _mcp_tool_text(f"Lark API error: {exc}", is_error=True))
        except Exception as exc:
            LOG.exception("Tenant %s unexpected error in %s", store.config.name, name)
            return _jsonrpc_result(req_id, _mcp_tool_text(f"Internal tool error: {exc}", is_error=True))

        return _jsonrpc_result(req_id, _mcp_tool_text(result, is_error=False))

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


class MCPHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], stores: dict[str, TenantStore]):
        self.stores = stores
        super().__init__(server_address, MCPRequestHandler)


class MCPRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: MCPHTTPServer

    def log_message(self, fmt: str, *args: Any) -> None:
        LOG.info("%s - %s", self.address_string(), fmt % args)

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status: int, *, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _resolve_tenant(self, prefix: str = "/mcp/") -> tuple[str | None, TenantStore | None]:
        path = urllib.parse.urlsplit(self.path).path
        if not path.startswith(prefix):
            return None, None
        tenant = path[len(prefix):]
        if not tenant or "/" in tenant:
            return None, None
        store = self.server.stores.get(tenant)
        if store is None:
            return tenant, None
        return tenant, store

    def _check_auth(self, store: TenantStore) -> bool:
        auth_header = self.headers.get("Authorization")
        if not auth_header:
            return False
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        supplied = parts[1].strip()
        if not supplied:
            return False
        return hmac.compare_digest(supplied.encode("utf-8"), store.config.bearer_token.encode("utf-8"))

    def _authorize_tenant_request(self, prefix: str = "/mcp/") -> TenantStore | None:
        _, store = self._resolve_tenant(prefix=prefix)
        if store is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown tenant"})
            return None
        if not self._check_auth(store):
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "unauthorized"},
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return None
        return store

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/healthz":
            self._send_json(
                HTTPStatus.OK,
                {"status": "ok", "tenants": sorted(self.server.stores.keys())},
            )
            return
        if path == "/readyz":
            ready_map = {name: store.is_ready() for name, store in sorted(self.server.stores.items())}
            all_ready = bool(ready_map) and all(ready_map.values())
            status = HTTPStatus.OK if all_ready else HTTPStatus.SERVICE_UNAVAILABLE
            self._send_json(
                status,
                {"status": "ready" if all_ready else "warming", "tenants": ready_map},
            )
            return
        if path.startswith("/mcp/"):
            store = self._authorize_tenant_request()
            if store is None:
                return
            self._send_empty(HTTPStatus.METHOD_NOT_ALLOWED, extra_headers={"Allow": "POST, DELETE"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        store = self._authorize_tenant_request()
        if store is None:
            return
        self._send_empty(HTTPStatus.NO_CONTENT)

    def _handle_internal_export(self, store: TenantStore) -> None:
        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            self._send_json(HTTPStatus.LENGTH_REQUIRED, {"error": "Missing Content-Length"})
            return
        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
            return
        if content_length < 0 or content_length > MAX_REQUEST_BYTES:
            self.close_connection = True
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": f"Request body exceeds {MAX_REQUEST_BYTES} bytes"},
                extra_headers={"Connection": "close"},
            )
            return
        raw_body = self.rfile.read(content_length)
        try:
            decoded = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return
        if not isinstance(decoded, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Body must be a JSON object"})
            return
        sql = decoded.get("sql")
        max_rows = decoded.get("max_rows", DEFAULT_EXPORT_MAX_ROWS)
        if isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows < 1:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "max_rows must be a positive integer"})
            return
        try:
            result = store.query_sql(
                sql,
                max_rows=max_rows,
                max_rows_cap=DEFAULT_EXPORT_MAX_ROWS,
                max_output_bytes_cap=DEFAULT_EXPORT_MAX_OUTPUT_BYTES,
                timeout_secs=DEFAULT_EXPORT_QUERY_TIMEOUT_SECS,
            )
        except ToolInputError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        except (LarkAPIError, WarmingError) as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return
        self._send_json(HTTPStatus.OK, result)

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/internal/export/"):
            _, store = self._resolve_tenant(prefix="/internal/export/")
            if store is None or not store.config.enable_export:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            if not self._check_auth(store):
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "unauthorized"},
                    extra_headers={"WWW-Authenticate": "Bearer"},
                )
                return
            self._handle_internal_export(store)
            return
        store = self._authorize_tenant_request()
        if store is None:
            return

        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            self._send_json(HTTPStatus.LENGTH_REQUIRED, _jsonrpc_error(None, -32600, "Missing Content-Length"))
            return
        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, _jsonrpc_error(None, -32600, "Invalid Content-Length"))
            return
        if content_length < 0 or content_length > MAX_REQUEST_BYTES:
            self.close_connection = True
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                _jsonrpc_error(None, -32600, f"Request body exceeds {MAX_REQUEST_BYTES} bytes"),
                extra_headers={"Connection": "close"},
            )
            return

        raw_body = self.rfile.read(content_length)
        try:
            decoded = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, _jsonrpc_error(None, -32700, "Parse error"))
            return

        incoming_session = self.headers.get("Mcp-Session-Id")
        session_id = incoming_session if incoming_session else None

        if isinstance(decoded, list):
            if not decoded:
                self._send_json(HTTPStatus.BAD_REQUEST, _jsonrpc_error(None, -32600, "Empty batch"))
                return
            responses: list[dict[str, Any]] = []
            for item in decoded:
                if isinstance(item, dict) and item.get("method") == "initialize" and not session_id:
                    session_id = uuid.uuid4().hex
                resp = dispatch_jsonrpc(store, item)
                if resp is not None:
                    responses.append(resp)
            extra = {"Mcp-Session-Id": session_id} if session_id else None
            if not responses:
                self._send_empty(HTTPStatus.ACCEPTED, extra_headers=extra)
                return
            self._send_json(HTTPStatus.OK, responses, extra_headers=extra)
            return

        if not isinstance(decoded, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, _jsonrpc_error(None, -32600, "Invalid Request"))
            return

        if decoded.get("method") == "initialize" and not session_id:
            session_id = uuid.uuid4().hex
        extra = {"Mcp-Session-Id": session_id} if session_id else None
        resp = dispatch_jsonrpc(store, decoded)
        if resp is None:
            self._send_empty(HTTPStatus.ACCEPTED, extra_headers=extra)
            return
        self._send_json(HTTPStatus.OK, resp, extra_headers=extra)


def _resolve_config_str(obj: dict[str, Any], key: str, tenant: str) -> str:
    val = obj.get(key)
    if isinstance(val, str) and val.strip():
        return val.strip()
    env_key = f"{key}_env"
    env_name = obj.get(env_key)
    if isinstance(env_name, str) and env_name.strip():
        env_val = os.environ.get(env_name.strip())
        if isinstance(env_val, str) and env_val.strip():
            return env_val.strip()
        raise ValueError(
            f"Tenant {tenant!r}: environment variable {env_name.strip()!r} (from {env_key!r}) is missing or empty"
        )
    raise ValueError(f"Tenant {tenant!r}: missing or empty required field {key!r} (or {env_key!r})")


def load_tenant_configs(
    path: str,
    *,
    server_defaults: dict[str, Any] | None = None,
) -> dict[str, TenantConfig]:
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict) or not raw:
        raise ValueError("tenants.json must be a non-empty JSON object")

    json_defaults: dict[str, Any] = {}
    source: dict[str, Any]
    if "tenants" in raw and isinstance(raw["tenants"], dict) and set(raw.keys()) <= {"tenants", "defaults"}:
        source = raw["tenants"]
        if "defaults" in raw:
            if not isinstance(raw["defaults"], dict):
                raise ValueError("tenants.json top-level 'defaults' must be a JSON object")
            json_defaults = raw["defaults"]
    else:
        source = raw

    effective_defaults: dict[str, Any] = dict(json_defaults)
    if server_defaults:
        for k, v in server_defaults.items():
            if v is not None:
                effective_defaults[k] = v

    configs: dict[str, TenantConfig] = {}
    for tenant_name, raw_entry in source.items():
        if not isinstance(tenant_name, str) or not tenant_name or "/" in tenant_name:
            raise ValueError(f"Invalid tenant name: {tenant_name!r}")
        if not isinstance(raw_entry, dict):
            raise ValueError(f"Tenant {tenant_name!r}: configuration must be a JSON object")
        entry = {**effective_defaults, **raw_entry}

        allowed_raw = entry.get("allowed_tables")
        allowed_tables: tuple[str, ...] | None = None
        if allowed_raw is not None:
            if not isinstance(allowed_raw, list) or not all(isinstance(x, str) and x.strip() for x in allowed_raw):
                raise ValueError(f"Tenant {tenant_name!r}: allowed_tables must be a list of strings or null")
            allowed_tables = tuple(x.strip() for x in allowed_raw)

        sync_ttl_secs = float(entry.get("sync_ttl_secs", DEFAULT_SYNC_TTL_SECS))
        if sync_ttl_secs <= 0:
            raise ValueError(f"Tenant {tenant_name!r}: sync_ttl_secs must be > 0")

        stale_raw = entry.get("stale_after_secs")
        stale_after_secs = float(stale_raw) if stale_raw is not None else sync_ttl_secs * 2.0
        if stale_after_secs <= 0:
            raise ValueError(f"Tenant {tenant_name!r}: stale_after_secs must be > 0")

        refresh_jitter_frac = float(entry.get("refresh_jitter_frac", DEFAULT_REFRESH_JITTER_FRAC))
        if not (0.0 <= refresh_jitter_frac <= 0.5):
            raise ValueError(f"Tenant {tenant_name!r}: refresh_jitter_frac must be in [0.0, 0.5]")

        warmup_wait_secs = float(entry.get("warmup_wait_secs", DEFAULT_WARMUP_WAIT_SECS))
        if warmup_wait_secs < 0:
            raise ValueError(f"Tenant {tenant_name!r}: warmup_wait_secs must be >= 0")

        sync_concurrency = int(entry.get("sync_concurrency", DEFAULT_SYNC_CONCURRENCY))
        if sync_concurrency < 1:
            raise ValueError(f"Tenant {tenant_name!r}: sync_concurrency must be >= 1")

        http_timeout_secs = float(entry.get("http_timeout_secs", DEFAULT_HTTP_TIMEOUT_SECS))
        if http_timeout_secs <= 0:
            raise ValueError(f"Tenant {tenant_name!r}: http_timeout_secs must be > 0")

        http_max_attempts = int(entry.get("http_max_attempts", DEFAULT_HTTP_MAX_ATTEMPTS))
        if http_max_attempts < 1:
            raise ValueError(f"Tenant {tenant_name!r}: http_max_attempts must be >= 1")

        http_retry_base_secs = float(entry.get("http_retry_base_secs", DEFAULT_HTTP_RETRY_BASE_SECS))
        if http_retry_base_secs < 0:
            raise ValueError(f"Tenant {tenant_name!r}: http_retry_base_secs must be >= 0")

        http_retry_max_secs = float(entry.get("http_retry_max_secs", DEFAULT_HTTP_RETRY_MAX_SECS))
        if http_retry_max_secs < 0:
            raise ValueError(f"Tenant {tenant_name!r}: http_retry_max_secs must be >= 0")

        backoff_raw = entry.get("sync_failure_backoff_secs")
        if backoff_raw is None:
            sync_failure_backoff_secs = DEFAULT_FAILURE_BACKOFF_SECS
        else:
            if (
                not isinstance(backoff_raw, list)
                or not backoff_raw
                or not all(isinstance(x, (int, float)) and not isinstance(x, bool) and float(x) >= 0 for x in backoff_raw)
            ):
                raise ValueError(
                    f"Tenant {tenant_name!r}: sync_failure_backoff_secs must be a non-empty list of numbers >= 0"
                )
            sync_failure_backoff_secs = tuple(float(x) for x in backoff_raw)

        display_tz_raw = entry.get("display_tz")
        display_tz = DEFAULT_DISPLAY_TZ if display_tz_raw is None else display_tz_raw
        date_format_raw = entry.get("date_format")
        date_format = DEFAULT_DATE_FORMAT if date_format_raw is None else date_format_raw
        date_suffix_raw = entry.get("date_column_suffix")
        date_column_suffix = DEFAULT_DATE_COLUMN_SUFFIX if date_suffix_raw is None else date_suffix_raw
        special_columns_raw = entry.get("special_columns")
        enable_export_raw = entry.get("enable_export", False)
        if not isinstance(enable_export_raw, bool):
            raise ValueError(f"Tenant {tenant_name!r}: enable_export must be a boolean")

        try:
            configs[tenant_name] = TenantConfig(
                name=tenant_name,
                app_id=_resolve_config_str(entry, "app_id", tenant_name),
                app_secret=_resolve_config_str(entry, "app_secret", tenant_name),
                app_token=_resolve_config_str(entry, "app_token", tenant_name),
                bearer_token=_resolve_config_str(entry, "bearer_token", tenant_name),
                base_url=str(entry.get("base_url") or DEFAULT_BASE_URL).strip(),
                allowed_tables=allowed_tables,
                sync_ttl_secs=sync_ttl_secs,
                stale_after_secs=stale_after_secs,
                refresh_jitter_frac=refresh_jitter_frac,
                warmup_wait_secs=warmup_wait_secs,
                sync_concurrency=sync_concurrency,
                forced_sync_cooldown_secs=float(
                    entry.get("forced_sync_cooldown_secs", DEFAULT_FORCED_SYNC_COOLDOWN_SECS)
                ),
                query_timeout_secs=float(entry.get("query_timeout_secs", DEFAULT_QUERY_TIMEOUT_SECS)),
                max_rows=int(entry.get("max_rows", DEFAULT_MAX_ROWS)),
                max_output_bytes=int(entry.get("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)),
                http_timeout_secs=http_timeout_secs,
                http_max_attempts=http_max_attempts,
                http_retry_base_secs=http_retry_base_secs,
                http_retry_max_secs=http_retry_max_secs,
                sync_failure_backoff_secs=sync_failure_backoff_secs,
                display_tz=display_tz,
                date_format=date_format,
                date_column_suffix=date_column_suffix,
                special_columns=normalize_special_columns(special_columns_raw),
                enable_export=enable_export_raw,
            )
        except ValueError as exc:
            msg = str(exc)
            if msg.startswith(f"Tenant {tenant_name!r}:"):
                raise
            raise ValueError(f"Tenant {tenant_name!r}: {msg}") from exc
    if not configs:
        raise ValueError("tenants.json contained zero tenants")
    return configs


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Tenant-routed Lark Bitable-to-SQLite MCP server")
    parser.add_argument(
        "--config",
        default=os.environ.get("LARK_MCP_CONFIG", "/etc/lark-mcp/tenants.json"),
        help="Path to tenants.json (env: LARK_MCP_CONFIG)",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("LARK_MCP_HOST", "127.0.0.1"),
        help="Bind host (env: LARK_MCP_HOST, default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("LARK_MCP_PORT", "8080")),
        help="Bind port (env: LARK_MCP_PORT, default: 8080)",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("LARK_MCP_LOG_LEVEL", "INFO"),
        help="Log level (env: LARK_MCP_LOG_LEVEL, default: INFO)",
    )
    parser.add_argument(
        "--display-tz",
        default=os.environ.get("LARK_MCP_DISPLAY_TZ"),
        help=(
            f"Default display timezone for formatted date columns, e.g. 'UTC', 'UTC+7', "
            f"'Asia/Ho_Chi_Minh' (env: LARK_MCP_DISPLAY_TZ, default: {DEFAULT_DISPLAY_TZ})"
        ),
    )
    parser.add_argument(
        "--date-format",
        default=os.environ.get("LARK_MCP_DATE_FORMAT"),
        help=(
            f"Default strftime format for formatted date columns "
            f"(env: LARK_MCP_DATE_FORMAT, default: {DEFAULT_DATE_FORMAT.replace('%', '%%')!r})"
        ),
    )
    parser.add_argument(
        "--date-column-suffix",
        default=os.environ.get("LARK_MCP_DATE_COLUMN_SUFFIX"),
        help=(
            "Default suffix for formatted date columns alongside <col>_ms, e.g. '', '_date', "
            "'_local' (env: LARK_MCP_DATE_COLUMN_SUFFIX, default: '')"
        ),
    )
    parser.add_argument(
        "--special-columns",
        default=os.environ.get("LARK_MCP_SPECIAL_COLUMNS"),
        help=(
            "Default JSON object mapping category names to glob pattern lists for distinct-value "
            "tracking, e.g. '{\"currency\": [\"currency\", \"* currency\"]}' "
            "(env: LARK_MCP_SPECIAL_COLUMNS, default: disabled)"
        ),
    )
    parser.add_argument(
        "--enable-export",
        action="store_true",
        default=False,
        help=(
            "Enable opt-in POST /internal/export/<tenant> for all tenants unless a tenant "
            "explicitly sets enable_export=false (default: disabled)"
        ),
    )
    return parser.parse_args(argv)


def _server_defaults_from_args(args: argparse.Namespace) -> dict[str, Any]:
    defaults: dict[str, Any] = {}
    if args.display_tz is not None:
        defaults["display_tz"] = args.display_tz
    if args.date_format is not None:
        defaults["date_format"] = args.date_format
    if args.date_column_suffix is not None:
        defaults["date_column_suffix"] = args.date_column_suffix
    if args.special_columns is not None:
        raw_sc = args.special_columns.strip()
        if not raw_sc:
            defaults["special_columns"] = {}
        else:
            try:
                parsed_sc = json.loads(raw_sc)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid --special-columns / LARK_MCP_SPECIAL_COLUMNS JSON: {exc}") from exc
            defaults["special_columns"] = parsed_sc
    if getattr(args, "enable_export", False):
        defaults["enable_export"] = True
    return defaults


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    configs = load_tenant_configs(args.config, server_defaults=_server_defaults_from_args(args))
    stores = {name: TenantStore(cfg) for name, cfg in configs.items()}
    for store in stores.values():
        store.start()
    httpd = MCPHTTPServer((args.host, args.port), stores)

    def _shutdown(signum: int, _frame: Any) -> None:
        LOG.info("Received signal %s; shutting down", signum)
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    LOG.info(
        "Listening on http://%s:%d with tenants=%s",
        args.host,
        args.port,
        sorted(stores.keys()),
    )
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        for store in stores.values():
            store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

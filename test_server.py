#!/usr/bin/env python3
"""Automated unit, security, reconciliation, and Streamable HTTP JSON-RPC tests
for bitable-sql-mcp (server.py). Zero external dependencies.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server as mcp_server  # noqa: E402


class MockLarkState:
    def __init__(
        self,
        tables: list[dict[str, Any]],
        fields: dict[str, list[dict[str, Any]]],
        records: dict[str, list[dict[str, Any]]],
        *,
        valid_app_id: str,
        valid_app_secret: str,
        page_size_override: int = 2,
        total_override: dict[str, int] | None = None,
        expire_once_with_99991663: bool = False,
        expire_once_with_401: bool = False,
        revision: int | str | None = 1,
        omit_revision: bool = False,
        fail_revision_status: int | None = None,
        fail_table_records: dict[str, list[tuple[int, str | None]]] | None = None,
        always_fail_table: str | None = None,
        records_delay_secs: float = 0.0,
        revision_delay_secs: float = 0.0,
        drop_connection_once: bool = False,
        timeout_once: bool = False,
    ):
        self.tables = tables
        self.fields = fields
        self.records = records
        self.valid_app_id = valid_app_id
        self.valid_app_secret = valid_app_secret
        self.page_size_override = page_size_override
        self.total_override = total_override or {}
        self.expire_once_with_99991663 = expire_once_with_99991663
        self.expire_once_with_401 = expire_once_with_401
        self.revision = revision
        self.omit_revision = omit_revision
        self.fail_revision_status = fail_revision_status
        self.fail_table_records = {k: list(v) for k, v in (fail_table_records or {}).items()}
        self.always_fail_table = always_fail_table
        self.records_delay_secs = records_delay_secs
        self.revision_delay_secs = revision_delay_secs
        self.drop_connection_once = drop_connection_once
        self.timeout_once = timeout_once
        self.token_counter = 0
        self.active_token: str | None = None
        self.requests: list[tuple[str, str]] = []
        self.client_ports: list[int] = []
        self.active_record_fetches = 0
        self.max_concurrent_record_fetches = 0
        self.lock = threading.Lock()


def start_mock_lark_server(state: MockLarkState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send(self, status: int, body: dict[str, Any], *, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _record_req(self, method: str) -> None:
            with state.lock:
                state.requests.append((method, self.path))
                state.client_ports.append(self.client_address[1])

        def do_POST(self) -> None:  # noqa: N802
            self._record_req("POST")
            if self.path == "/open-apis/auth/v3/tenant_access_token/internal":
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if body.get("app_id") != state.valid_app_id or body.get("app_secret") != state.valid_app_secret:
                    self._send(401, {"code": 10003, "msg": "invalid app creds"})
                    return
                with state.lock:
                    state.token_counter += 1
                    state.active_token = f"tok_{state.token_counter}"
                    tok = state.active_token
                self._send(200, {"code": 0, "msg": "ok", "tenant_access_token": tok, "expire": 7200})
                return
            self._send(403, {"code": 99999, "msg": "POST endpoints forbidden in mock"})

        def do_GET(self) -> None:  # noqa: N802
            self._record_req("GET")
            with state.lock:
                if state.drop_connection_once:
                    state.drop_connection_once = False
                    self.close_connection = True
                    return
                if state.timeout_once:
                    state.timeout_once = False
                    do_timeout = True
                else:
                    do_timeout = False
                if state.expire_once_with_99991663:
                    state.expire_once_with_99991663 = False
                    self._send(200, {"code": 99991663, "msg": "tenant access token invalid"})
                    return
                if state.expire_once_with_401:
                    state.expire_once_with_401 = False
                    self._send(401, {"code": 99991663, "msg": "unauthorized"})
                    return
                expected_auth = f"Bearer {state.active_token}"
            if do_timeout:
                time.sleep(1.5)
            if self.headers.get("Authorization") != expected_auth:
                self._send(401, {"code": 99991663, "msg": "invalid token"})
                return

            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            parts = [p for p in parsed.path.split("/") if p]
            # /open-apis/bitable/v1/apps/{app_token}
            if len(parts) == 5 and parts[:4] == ["open-apis", "bitable", "v1", "apps"]:
                if state.revision_delay_secs > 0:
                    time.sleep(state.revision_delay_secs)
                with state.lock:
                    fail_status = state.fail_revision_status
                    omit = state.omit_revision
                    rev = state.revision
                if fail_status is not None:
                    self._send(fail_status, {"code": fail_status, "msg": "revision unavailable"})
                    return
                app_obj: dict[str, Any] = {"app_token": parts[4], "name": "Mock App"}
                if not omit:
                    app_obj["revision"] = rev
                self._send(200, {"code": 0, "data": {"app": app_obj}})
                return
            # /open-apis/bitable/v1/apps/{app_token}/tables[/{table_id}/(fields|records)]
            if len(parts) == 6 and parts[:4] == ["open-apis", "bitable", "v1", "apps"] and parts[5] == "tables":
                self._send(200, {"code": 0, "data": {"items": state.tables, "has_more": False, "total": len(state.tables)}})
                return
            if len(parts) == 8 and parts[5] == "tables" and parts[7] == "fields":
                tid = parts[6]
                items = state.fields.get(tid, [])
                self._send(200, {"code": 0, "data": {"items": items, "has_more": False, "total": len(items)}})
                return
            if len(parts) == 8 and parts[5] == "tables" and parts[7] == "records":
                tid = parts[6]
                with state.lock:
                    if state.always_fail_table == tid:
                        self._send(503, {"code": 503, "msg": f"table {tid} unavailable"})
                        return
                    queued = state.fail_table_records.get(tid)
                    if queued:
                        fail_code, retry_after = queued.pop(0)
                        extra = {"Retry-After": retry_after} if retry_after is not None else None
                        self._send(fail_code, {"code": fail_code, "msg": f"injected {fail_code}"}, extra_headers=extra)
                        return
                    state.active_record_fetches += 1
                    if state.active_record_fetches > state.max_concurrent_record_fetches:
                        state.max_concurrent_record_fetches = state.active_record_fetches
                    delay = state.records_delay_secs
                try:
                    if delay > 0:
                        time.sleep(delay)
                    all_rows = state.records.get(tid, [])
                    ps = min(int(qs.get("page_size", ["500"])[0]), state.page_size_override)
                    tok = qs.get("page_token", [None])[0]
                    offset = int(tok.replace("pg_", "")) if tok else 0
                    page = all_rows[offset : offset + ps]
                    has_more = (offset + ps) < len(all_rows)
                    next_tok = f"pg_{offset + ps}" if has_more else ""
                    total = state.total_override.get(tid, len(all_rows))
                    self._send(
                        200,
                        {
                            "code": 0,
                            "data": {
                                "items": page,
                                "has_more": has_more,
                                "page_token": next_tok,
                                "total": total,
                            },
                        },
                    )
                finally:
                    with state.lock:
                        state.active_record_fetches -= 1
                return
            self._send(404, {"code": 91402, "msg": "NOTEXIST"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def build_sample_mock_data() -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    tables = [
        {"table_id": "tblPO001", "name": "Purchase Order Line"},
        {"table_id": "tblAlloc002", "name": "Order Line Allocation"},
        {"table_id": "tblProfit003", "name": "Trade Line Profitability"},
        {"table_id": "tblSup004", "name": "Suppliers"},
        {"table_id": "tblEmpty005", "name": "Empty Linked Table"},
    ]
    fields = {
        "tblPO001": [
            {"field_id": "f1", "field_name": "PO Line ID", "type": 20, "property": {}},
            {"field_id": "f2", "field_name": "Supplier", "type": 18, "property": {"table_id": "tblSup004", "table_name": "Suppliers"}},
            {"field_id": "f3", "field_name": "Ordered Quantity", "type": 2, "property": {}},
            {"field_id": "f4", "field_name": "Shipped Quantity", "type": 20, "property": {"data_type": 2}},
            {"field_id": "f5", "field_name": "Ordered Line Amount", "type": 2, "property": {}},
            {"field_id": "f6", "field_name": "Shipped Line Amount", "type": 2, "property": {}},
            {"field_id": "f7", "field_name": "UOM", "type": 3, "property": {}},
            {"field_id": "f8", "field_name": "Order Date", "type": 5, "property": {}},
            {"field_id": "f9", "field_name": "Supplier Code Lookup", "type": 19, "property": {"table_id": "tblSup004"}},
            {"field_id": "f10", "field_name": "Notes", "type": 1, "property": {}},
            {"field_id": "f11", "field_name": "Tags", "type": 4, "property": {}},
            {"field_id": "f12", "field_name": "Approved", "type": 7, "property": {}},
            {"field_id": "f13", "field_name": "Lookup Weight", "type": 19, "property": {}},
        ],
        "tblAlloc002": [
            {"field_id": "a1", "field_name": "Allocation ID", "type": 1, "property": {}},
            {"field_id": "a2", "field_name": "Supplier", "type": 18, "property": {"table_id": "tblSup004"}},
            {"field_id": "a3", "field_name": "PO Line Ref", "type": 18, "property": {"table_id": "tblPO001"}},
            {"field_id": "a4", "field_name": "SO Line Ref", "type": 18, "property": {"table_id": "tblSO999"}},
            {"field_id": "a5", "field_name": "Allocated Quantity", "type": 2, "property": {}},
            {"field_id": "a6", "field_name": "Shipment Line - Shipped Quantity", "type": 19, "property": {}},
        ],
        "tblProfit003": [
            {"field_id": "p1", "field_name": "TLP ID", "type": 1, "property": {}},
            {"field_id": "p2", "field_name": "Currency", "type": 3, "property": {}},
            {"field_id": "p3", "field_name": "Gross Profit", "type": 2, "property": {}},
        ],
        "tblSup004": [
            {"field_id": "s1", "field_name": "Supplier Name", "type": 1, "property": {}},
            {"field_id": "s2", "field_name": "Country", "type": 3, "property": {}},
        ],
        "tblEmpty005": [],
    }
    # 2026-11-15T20:00:00Z == 2026-11-15 in UTC, 16/11/2026 03:00 in UTC+7 (day-boundary test)
    ts_utc_eve = int(1794772800 * 1000)
    records = {
        "tblPO001": [
            {
                "record_id": "recPOL1",
                "fields": {
                    "PO Line ID": [{"text": "PO-2026-01-L1", "type": "text"}],
                    "Supplier": [{"record_ids": ["recSUP1"], "table_id": "tblSup004", "text": "Supplier Alpha", "text_arr": ["Supplier Alpha"]}],
                    "Ordered Quantity": "1000",  # stringified number from GET /records
                    "Shipped Quantity": "1000",
                    "Ordered Line Amount": "2500.50",
                    "Shipped Line Amount": "2500.50",
                    "UOM": "kg",
                    "Order Date": ts_utc_eve,
                    "Supplier Code Lookup": [{"text": "ALP"}],
                    "Notes": "First batch",
                    "Tags": ["priority", "export"],
                    "Approved": True,
                    "Lookup Weight": [{"text": "12.5"}],
                },
            },
            {
                "record_id": "recPOL2",
                "fields": {
                    "PO Line ID": "PO-2026-02-L1",
                    "Supplier": [{"record_ids": ["recSUP2"], "table_id": "tblSup004", "text": "Supplier Beta", "text_arr": ["Supplier Beta"]}],
                    "Ordered Quantity": "2000",
                    "Shipped Quantity": 1500,
                    "Ordered Line Amount": "4000.00",
                    "Shipped Line Amount": "3000.00",
                    "UOM": "kg",
                    "Order Date": str(ts_utc_eve),
                    "Supplier Code Lookup": ["BET"],
                    "Notes": [{"text": "Rich "}, {"text": "text"}],
                    "Tags": ["sea"],
                    "Approved": False,
                    "Lookup Weight": ["7.5"],
                },
            },
            {
                "record_id": "recPOL3",
                "fields": {
                    "PO Line ID": "PO-2026-03-L1",
                    "Supplier": [{"record_ids": ["recSUP3"], "table_id": "tblSup004", "text": "ZeroShip Co"}],
                    "Ordered Quantity": "500",
                    "Shipped Quantity": "0",
                    "Ordered Line Amount": "900.25",
                    "Shipped Line Amount": "0",
                    "UOM": "kg",
                    "Order Date": None,
                    "Supplier Code Lookup": None,
                    "Notes": None,
                    "Tags": [],
                    "Approved": None,
                    "Lookup Weight": None,
                },
            },
        ],
        "tblAlloc002": [
            {
                "record_id": "recOLA1",
                "fields": {
                    "Allocation ID": "OLA-2026-000001",
                    "Supplier": [{"record_ids": ["recSUP1"], "text": "Supplier Alpha", "text_arr": ["Supplier Alpha"]}],
                    "PO Line Ref": [{"record_ids": ["recPOL1"], "text": "PO-2026-01-L1"}],
                    # Unpopulated SO Line Ref with NO record_ids key!
                    "SO Line Ref": [{"table_id": "tblSO999", "text": ""}],
                    "Allocated Quantity": "1000",
                    "Shipment Line - Shipped Quantity": [{"text": "1000"}],
                },
            },
            {
                "record_id": "recOLA2",
                "fields": {
                    "Allocation ID": "OLA-2026-000002",
                    "Supplier": [{"record_ids": ["recSUP2"], "text": "Supplier Beta", "text_arr": ["Supplier Beta"]}],
                    "PO Line Ref": [{"record_ids": ["recPOL2"], "text": "PO-2026-02-L1"}],
                    "SO Line Ref": None,
                    "Allocated Quantity": "1500",
                    "Shipment Line - Shipped Quantity": ["1500"],
                },
            },
        ],
        "tblProfit003": [
            {"record_id": "recTLP1", "fields": {"TLP ID": "TLP-202611-000001", "Currency": "USD", "Gross Profit": "320.5"}},
            {"record_id": "recTLP2", "fields": {"TLP ID": "TLP-202611-000002", "Currency": "USD", "Gross Profit": "410.0"}},
        ],
        "tblSup004": [
            {"record_id": "recSUP1", "fields": {"Supplier Name": "Supplier Alpha", "Country": "US"}},
            {"record_id": "recSUP2", "fields": {"Supplier Name": "Supplier Beta", "Country": "DE"}},
            {"record_id": "recSUP3", "fields": {"Supplier Name": "ZeroShip Co", "Country": "SG"}},
        ],
    }
    return tables, fields, records


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: Any = None,
    raw_body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    data = raw_body if raw_body is not None else (json.dumps(body).encode("utf-8") if body is not None else None)
    hdrs = dict(headers or {})
    if body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


class TestNormalizationAndSanitization(unittest.TestCase):
    def test_sanitize_identifier(self) -> None:
        self.assertEqual(mcp_server.sanitize_identifier("Purchase Order Line", "x"), "purchase_order_line")
        self.assertEqual(mcp_server.sanitize_identifier("Order", "x", suffix_if_reserved="_tbl"), "order_tbl")
        self.assertEqual(mcp_server.sanitize_identifier("Select", "x"), "select_col")
        self.assertEqual(mcp_server.sanitize_identifier("2026 Plan", "x"), "c_2026_plan")
        self.assertEqual(mcp_server.sanitize_identifier("Đơn hàng số", "x"), "don_hang_so")
        self.assertEqual(mcp_server.sanitize_identifier("!!!", "fallback_name"), "fallback_name")

    def test_coerce_float(self) -> None:
        self.assertEqual(mcp_server.coerce_float("123.45"), (123.45, False))
        self.assertEqual(mcp_server.coerce_float(10), (10.0, False))
        self.assertEqual(mcp_server.coerce_float("  "), (None, False))
        self.assertEqual(mcp_server.coerce_float(None), (None, False))
        self.assertEqual(mcp_server.coerce_float("NaN"), (None, True))
        self.assertEqual(mcp_server.coerce_float("Infinity"), (None, True))
        self.assertEqual(mcp_server.coerce_float("abc"), (None, True))
        self.assertEqual(mcp_server.coerce_float(True), (None, True))

    def test_format_epoch_ms_and_timezone_parsing(self) -> None:
        # 2026-11-15T20:00:00Z -> 2026-11-15 in UTC, 16/11/2026 in UTC+7
        ms, formatted_utc = mcp_server.format_epoch_ms(1794772800000)
        self.assertEqual(ms, 1794772800000)
        self.assertEqual(formatted_utc, "2026-11-15")
        self.assertEqual(mcp_server.format_epoch_ms("1794772800000"), (1794772800000, "2026-11-15"))

        tz_plus7 = mcp_server.parse_timezone("UTC+7")
        self.assertEqual(
            mcp_server.format_epoch_ms(1794772800000, tz=tz_plus7, date_format="%d/%m/%Y"),
            (1794772800000, "16/11/2026"),
        )
        tz_offset = mcp_server.parse_timezone("+07:00")
        self.assertEqual(
            mcp_server.format_epoch_ms(1794772800000, tz=tz_offset, date_format="%Y-%m-%d %H:%M"),
            (1794772800000, "2026-11-16 03:00"),
        )
        tz_neg = mcp_server.parse_timezone("-05:00")
        self.assertEqual(
            mcp_server.format_epoch_ms(1794772800000, tz=tz_neg, date_format="%Y-%m-%d %H:%M"),
            (1794772800000, "2026-11-15 15:00"),
        )
        tz_half = mcp_server.parse_timezone("UTC+05:30")
        self.assertEqual(
            mcp_server.format_epoch_ms(1794772800000, tz=tz_half, date_format="%Y-%m-%d %H:%M"),
            (1794772800000, "2026-11-16 01:30"),
        )
        tz_iana = mcp_server.parse_timezone("Asia/Ho_Chi_Minh")
        self.assertEqual(
            mcp_server.format_epoch_ms(1794772800000, tz=tz_iana, date_format="%d/%m/%Y"),
            (1794772800000, "16/11/2026"),
        )

        self.assertEqual(mcp_server.format_epoch_ms(None), (None, None))
        self.assertEqual(mcp_server.format_epoch_ms("bad"), (None, None))

        for bad_tz in ("", "   ", "UTC+25", "UTC+07:60", "Mars/Olympus_Mons"):
            with self.assertRaises(ValueError):
                mcp_server.parse_timezone(bad_tz)

        # Date suffix normalization & validation
        self.assertEqual(mcp_server.normalize_date_column_suffix(""), "")
        self.assertEqual(mcp_server.normalize_date_column_suffix("  "), "")
        self.assertEqual(mcp_server.normalize_date_column_suffix("local"), "_local")
        self.assertEqual(mcp_server.normalize_date_column_suffix("_Saigon"), "_saigon")
        for bad_suffix in ("_ms", "ms", "_", "foo bar", ";drop"):
            with self.assertRaises(ValueError):
                mcp_server.normalize_date_column_suffix(bad_suffix)

    def test_special_column_detection_and_normalization(self) -> None:
        # Disabled by default when rules are empty
        self.assertEqual(mcp_server._detect_special_column_kinds("Currency", ()), ())
        self.assertEqual(mcp_server._detect_special_column_kinds("UOM", ()), ())

        rules = mcp_server.normalize_special_columns({
            "currency": ["currency", "* currency"],
            "uom": ["uom", "unit of measure", "* uom"],
        })
        self.assertEqual(mcp_server._detect_special_column_kinds("Currency", rules), ("currency",))
        self.assertEqual(mcp_server._detect_special_column_kinds("Billing Currency", rules), ("currency",))
        self.assertEqual(mcp_server._detect_special_column_kinds("Cryptocurrency", rules), ())
        self.assertEqual(mcp_server._detect_special_column_kinds("Currency Rate", rules), ())
        self.assertEqual(mcp_server._detect_special_column_kinds("UOM", rules), ("uom",))
        self.assertEqual(mcp_server._detect_special_column_kinds("Unit of Measure", rules), ("uom",))
        self.assertEqual(mcp_server._detect_special_column_kinds("Order UOM", rules), ("uom",))

        self.assertEqual(mcp_server.normalize_special_columns(None), ())
        self.assertEqual(mcp_server.normalize_special_columns({}), ())
        for bad_rules in ("currency", {"": ["x"]}, {"currency": []}, {"currency": [""]}, {"currency": "currency"}):
            with self.assertRaises(ValueError):
                mcp_server.normalize_special_columns(bad_rules)

    def test_normalize_link_with_and_without_record_ids(self) -> None:
        txt, ids = mcp_server.normalize_link([
            {"record_ids": ["recA", "recB"], "table_id": "tbl1", "text": "A", "text_arr": ["Alpha", "Beta"]},
        ])
        self.assertEqual(txt, "Alpha, Beta")
        self.assertEqual(json.loads(ids or "[]"), ["recA", "recB"])

        # Unpopulated link with missing record_ids key (like SO Line Ref)
        txt2, ids2 = mcp_server.normalize_link([{"table_id": "tbl1", "text": ""}])
        self.assertIsNone(txt2)
        self.assertIsNone(ids2)

        txt3, ids3 = mcp_server.normalize_link([{"table_id": "tbl1", "text": "LabelOnly"}])
        self.assertEqual(txt3, "LabelOnly")
        self.assertIsNone(ids3)

    def test_normalize_lookup_and_formula(self) -> None:
        self.assertEqual(mcp_server.normalize_lookup([{"text": "USD"}]), "USD")
        self.assertEqual(mcp_server.normalize_lookup({"type": 2, "value": [100, 200]}), "100, 200")
        self.assertEqual(mcp_server.normalize_formula({"type": 2, "value": ["42.5"]}), (42.5, True))
        self.assertEqual(mcp_server.normalize_formula([{"text": "MMS - 26 - 01"}]), ("MMS - 26 - 01", False))
        # Leading zero code stays text (not silently stripped as float)
        self.assertEqual(mcp_server.normalize_formula("00123"), ("00123", False))
        self.assertEqual(mcp_server.normalize_formula("NaN"), (None, False))


class TestEndToEndMCPServer(unittest.TestCase):
    def setUp(self) -> None:
        tables, fields, records = build_sample_mock_data()
        self.acme_state = MockLarkState(
            tables, fields, records,
            valid_app_id="acme_app", valid_app_secret="acme_secret",
            page_size_override=2,  # forces pagination on 3-row PO Line table!
            expire_once_with_99991663=True,
        )
        self.acme_lark_srv, self.acme_lark_url = start_mock_lark_server(self.acme_state)

        globex_tables = [{"table_id": "tblGX1", "name": "GX Orders"}]
        globex_fields = {"tblGX1": [{"field_id": "n1", "field_name": "Order No", "type": 1, "property": {}}]}
        globex_records = {"tblGX1": [{"record_id": "recGX1", "fields": {"Order No": "GX-001"}}]}
        self.globex_state = MockLarkState(
            globex_tables, globex_fields, globex_records,
            valid_app_id="gx_app", valid_app_secret="gx_secret",
            expire_once_with_401=True,
        )
        self.globex_lark_srv, self.globex_lark_url = start_mock_lark_server(self.globex_state)

        self.acme_cfg = mcp_server.TenantConfig(
            name="acme",
            app_id="acme_app",
            app_secret="acme_secret",
            app_token="appAcmeTok",
            bearer_token="acme_bearer_secret_token_1234567890",
            base_url=self.acme_lark_url,
            sync_ttl_secs=300.0,
            forced_sync_cooldown_secs=15.0,
            query_timeout_secs=1.0,
            max_rows=200,
            max_output_bytes=24000,
        )
        self.globex_cfg = mcp_server.TenantConfig(
            name="globex",
            app_id="gx_app",
            app_secret="gx_secret",
            app_token="appGlobexTok",
            bearer_token="gx_bearer_secret_token_0987654321",
            base_url=self.globex_lark_url,
        )
        self.stores = {
            "acme": mcp_server.TenantStore(self.acme_cfg),
            "globex": mcp_server.TenantStore(self.globex_cfg),
        }
        self.mcp_srv = mcp_server.MCPHTTPServer(("127.0.0.1", 0), self.stores)
        self.mcp_port = self.mcp_srv.server_address[1]
        self.mcp_url = f"http://127.0.0.1:{self.mcp_port}"
        self.mcp_thread = threading.Thread(target=self.mcp_srv.serve_forever, daemon=True)
        self.mcp_thread.start()

    def tearDown(self) -> None:
        self.mcp_srv.shutdown()
        self.mcp_srv.server_close()
        for s in self.stores.values():
            s.close()
        self.acme_lark_srv.shutdown()
        self.acme_lark_srv.server_close()
        self.globex_lark_srv.shutdown()
        self.globex_lark_srv.server_close()

    def _mcp_call(
        self,
        tenant: str,
        token: str | None,
        payload: Any,
        *,
        session_id: str | None = None,
    ) -> tuple[int, dict[str, str], Any]:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        status, resp_hdrs, raw = http_request(
            f"{self.mcp_url}/mcp/{tenant}",
            method="POST",
            headers=headers,
            body=payload,
        )
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return status, resp_hdrs, parsed

    def test_healthz_and_auth_and_tenant_isolation(self) -> None:
        status, _, raw = http_request(f"{self.mcp_url}/healthz")
        self.assertEqual(status, 200)
        health = json.loads(raw.decode("utf-8"))
        self.assertEqual(health, {"status": "ok", "tenants": ["acme", "globex"]})
        self.assertNotIn("acme_secret", raw.decode("utf-8"))
        self.assertNotIn("acme_bearer", raw.decode("utf-8"))

        init_req = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}

        # Missing Bearer token -> 401
        st, hdrs, _ = self._mcp_call("acme", None, init_req)
        self.assertEqual(st, 401)
        self.assertEqual(hdrs.get("WWW-Authenticate"), "Bearer")

        # Wrong Bearer token -> 401
        st, _, _ = self._mcp_call("acme", "wrong_token", init_req)
        self.assertEqual(st, 401)

        # Non-Bearer scheme -> 401
        st, _, _ = http_request(
            f"{self.mcp_url}/mcp/acme",
            method="POST",
            headers={"Authorization": "Basic abc", "Content-Type": "application/json"},
            body=init_req,
        )
        self.assertEqual(st, 401)

        # Unknown tenant -> 404
        st, _, _ = self._mcp_call("ghost", self.acme_cfg.bearer_token, init_req)
        self.assertEqual(st, 404)

        # Cross-tenant token -> 401
        st, _, _ = self._mcp_call("globex", self.acme_cfg.bearer_token, init_req)
        self.assertEqual(st, 401)

        # GET/DELETE auth checks and Streamable HTTP status codes
        st, _, _ = http_request(f"{self.mcp_url}/mcp/acme", method="GET")
        self.assertEqual(st, 401)
        st, hdrs, _ = http_request(
            f"{self.mcp_url}/mcp/acme",
            method="GET",
            headers={"Authorization": f"Bearer {self.acme_cfg.bearer_token}"},
        )
        self.assertEqual(st, 405)
        self.assertEqual(hdrs.get("Allow"), "POST, DELETE")
        st, _, _ = http_request(
            f"{self.mcp_url}/mcp/acme",
            method="DELETE",
            headers={"Authorization": f"Bearer {self.acme_cfg.bearer_token}"},
        )
        self.assertEqual(st, 204)

        # Separate SQLite DBs: acme cannot see gx_orders and vice versa
        st, _, res_gx = self._mcp_call(
            "globex",
            self.globex_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_tables", "arguments": {}}},
        )
        self.assertEqual(st, 200)
        gx_payload = json.loads(res_gx["result"]["content"][0]["text"])
        self.assertEqual([t["sql_table"] for t in gx_payload["tables"]], ["gx_orders"])

        st, _, res_cross = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "query_sql", "arguments": {"sql": "SELECT * FROM gx_orders"}},
            },
        )
        self.assertEqual(st, 200)
        self.assertTrue(res_cross["result"]["isError"])

    def test_full_mcp_lifecycle_and_reconciliation(self) -> None:
        # 1. initialize
        st, hdrs, init_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test-client", "version": "1.0.0"}},
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")
        session_id = hdrs.get("Mcp-Session-Id")
        self.assertTrue(session_id)

        # 2. notifications/initialized -> 202 empty
        st, _, body = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            session_id=session_id,
        )
        self.assertEqual(st, 202)
        self.assertIsNone(body)

        # 3. tools/list -> 4 exact tools
        st, _, tools_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            session_id=session_id,
        )
        self.assertEqual(st, 200)
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertEqual(tool_names, ["list_tables", "describe_table", "query_sql", "sync_base"])

        # 4. list_tables triggers GET pagination + 99991663 retry
        st, _, lt_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_tables", "arguments": {}}},
            session_id=session_id,
        )
        self.assertEqual(st, 200)
        self.assertFalse(lt_resp["result"]["isError"])
        lt = json.loads(lt_resp["result"]["content"][0]["text"])
        self.assertTrue(lt["all_reconciled"])
        self.assertEqual(lt["stale"], False)
        by_name = {t["sql_table"]: t for t in lt["tables"]}
        self.assertEqual(by_name["purchase_order_line"]["row_count"], 3)
        self.assertEqual(by_name["purchase_order_line"]["api_total"], 3)
        # special_columns is disabled by default -> special_values is empty
        self.assertEqual(by_name["purchase_order_line"]["special_values"], {})
        self.assertEqual(by_name["trade_line_profitability"]["special_values"], {})
        self.assertIn("zero fields", by_name["empty_linked_table"]["warning"])

        # Verify Lark REST client used ONLY GET /records?page_size=500 (never POST /records/search)
        for method, path in self.acme_state.requests:
            if "bitable" in path:
                self.assertEqual(method, "GET")
                self.assertNotIn("/search", path)
            if "/records" in path:
                self.assertIn("page_size=500", path)
        self.assertGreaterEqual(self.acme_state.token_counter, 2)  # retried after 99991663

        # 5. describe_table works by sql_table, lark_table_id, and lark_table_name
        for lookup_key in ("purchase_order_line", "tblPO001", "Purchase Order Line"):
            st, _, dt_resp = self._mcp_call(
                "acme",
                self.acme_cfg.bearer_token,
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "describe_table", "arguments": {"table": lookup_key}}},
                session_id=session_id,
            )
            self.assertEqual(st, 200)
            self.assertFalse(dt_resp["result"]["isError"])
            dt_data = json.loads(dt_resp["result"]["content"][0]["text"])
            cols = {c["sql_column"]: c for c in dt_data["columns"]}
            self.assertEqual(cols["supplier"]["linked_table_id"], "tblSup004")
            self.assertEqual(cols["supplier_ids"]["role"], "link_ids")
            self.assertEqual(cols["order_date"]["role"], "date_formatted")
            self.assertIn("UTC", cols["order_date"]["hint"])
            self.assertEqual(cols["ordered_quantity"]["sql_type"], "REAL")
            self.assertEqual(cols["shipped_quantity"]["sql_type"], "REAL")
            self.assertEqual(cols["po_line_id"]["sql_type"], "TEXT")
            self.assertIn("CAST(", cols["lookup_weight"]["hint"])

        # 6. Multi-table SQL join + supplier-inbound-outbound-ranking reconciliation
        ranking_sql = """
            WITH po_by_sup AS (
                SELECT supplier,
                       SUM(ordered_quantity) AS ordered_qty,
                       SUM(shipped_quantity) AS inbound_shipped_qty,
                       SUM(ordered_line_amount) AS ordered_val,
                       SUM(shipped_line_amount) AS shipped_val
                FROM purchase_order_line
                GROUP BY supplier
            ),
            alloc_by_sup AS (
                SELECT supplier,
                       SUM(CAST(shipment_line_shipped_quantity AS REAL)) AS outbound_shipped_qty
                FROM order_line_allocation
                GROUP BY supplier
            )
            SELECT p.supplier,
                   p.ordered_qty,
                   p.inbound_shipped_qty,
                   COALESCE(a.outbound_shipped_qty, 0.0) AS outbound_shipped_qty,
                   p.ordered_val,
                   p.shipped_val
            FROM po_by_sup p
            LEFT JOIN alloc_by_sup a ON a.supplier = p.supplier
            ORDER BY p.inbound_shipped_qty DESC
        """
        st, _, q_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "query_sql", "arguments": {"sql": ranking_sql}}},
            session_id=session_id,
        )
        self.assertEqual(st, 200)
        q = json.loads(q_resp["result"]["content"][0]["text"])
        self.assertEqual(q["row_count"], 3)
        self.assertFalse(q["truncated"])
        self.assertTrue(q["sync_meta"]["all_reconciled"])
        sum_ordered_qty = sum(r[1] for r in q["rows"])
        sum_inbound_qty = sum(r[2] for r in q["rows"])
        sum_outbound_qty = sum(r[3] for r in q["rows"])
        sum_ordered_val = round(sum(r[4] for r in q["rows"]), 2)
        sum_shipped_val = round(sum(r[5] for r in q["rows"]), 2)
        self.assertEqual(sum_ordered_qty, 3500.0)
        self.assertEqual(sum_inbound_qty, 2500.0)
        self.assertEqual(sum_outbound_qty, 2500.0)
        self.assertEqual(sum_ordered_val, 7400.75)
        self.assertEqual(sum_shipped_val, 5500.50)

        # Zero-ship supplier present
        zero_row = [r for r in q["rows"] if r[0] == "ZeroShip Co"][0]
        self.assertEqual(zero_row[2], 0.0)
        self.assertEqual(zero_row[4], 900.25)

        # 7. Join via json_each on <link_col>_ids against target _record_id + unpopulated link NULL check
        join_sql = """
            SELECT a.allocation_id, p.po_line_id, a.so_line_ref_ids
            FROM order_line_allocation a
            JOIN json_each(a.po_line_ref_ids) je
            JOIN purchase_order_line p ON p._record_id = je.value
            WHERE a.po_line_ref_ids IS NOT NULL
            ORDER BY a.allocation_id
        """
        st, _, j_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "query_sql", "arguments": {"sql": join_sql}}},
        )
        self.assertFalse(j_resp["result"]["isError"], j_resp["result"]["content"][0]["text"])
        j = json.loads(j_resp["result"]["content"][0]["text"])
        self.assertEqual(
            j["rows"],
            [
                ["OLA-2026-000001", "PO-2026-01-L1", None],
                ["OLA-2026-000002", "PO-2026-02-L1", None],
            ],
        )

        # Check default UTC ISO date rendering & rich text & checkbox
        date_sql = "SELECT po_line_id, order_date, notes, tags, approved FROM purchase_order_line ORDER BY po_line_id"
        _, _, d_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "query_sql", "arguments": {"sql": date_sql}}},
        )
        self.assertFalse(d_resp["result"]["isError"], d_resp["result"]["content"][0]["text"])
        d = json.loads(d_resp["result"]["content"][0]["text"])
        self.assertEqual(d["rows"][0][1], "2026-11-15")
        self.assertEqual(d["rows"][0][3], "priority, export")
        self.assertEqual(d["rows"][0][4], 1)
        self.assertEqual(d["rows"][1][2], "Rich text")
        self.assertEqual(d["rows"][1][4], 0)

        # 8. sync_base + cooldown throttling
        _, _, s1_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "sync_base", "arguments": {}}},
        )
        s1 = json.loads(s1_resp["result"]["content"][0]["text"])
        self.assertFalse(s1["throttled"])
        self.assertTrue(s1["all_reconciled"])

        _, _, s2_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "sync_base", "arguments": {}}},
        )
        s2 = json.loads(s2_resp["result"]["content"][0]["text"])
        self.assertTrue(s2["throttled"])
        self.assertGreater(s2["retry_after_secs"], 0)

        # 9. Batch JSON-RPC + protocol errors
        st, _, batch = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            [
                {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 11, "method": "no/such/method"},
                {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "bogus_tool", "arguments": {}}},
            ],
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(batch), 3)
        self.assertEqual(batch[0]["result"], {})
        self.assertEqual(batch[1]["error"]["code"], -32601)
        self.assertEqual(batch[2]["error"]["code"], -32602)

    def test_sql_security_and_caps(self) -> None:
        forbidden_queries = [
            "INSERT INTO suppliers (_record_id) VALUES ('evil')",
            "UPDATE suppliers SET supplier_name = 'hacked'",
            "DELETE FROM suppliers",
            "DROP TABLE suppliers",
            "CREATE TABLE evil (id INT)",
            "ALTER TABLE suppliers ADD COLUMN x TEXT",
            "ATTACH DATABASE ':memory:' AS other",
            "DETACH DATABASE main",
            "PRAGMA table_info(suppliers)",
            "PRAGMA query_only = OFF",
            "VACUUM",
            "WITH x AS (SELECT 1) DELETE FROM suppliers",
            "SELECT 1; DROP TABLE suppliers",
            "SELECT load_extension('evil.so')",
            "/* comment */ DELETE FROM suppliers",
        ]
        for idx, sql in enumerate(forbidden_queries, start=1):
            st, _, resp = self._mcp_call(
                "acme",
                self.acme_cfg.bearer_token,
                {"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": "query_sql", "arguments": {"sql": sql}}},
            )
            self.assertEqual(st, 200, f"HTTP failure on {sql}")
            self.assertTrue(resp["result"]["isError"], f"Query should have been rejected: {sql}")

        # Verify suppliers table untouched
        _, _, check_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "query_sql", "arguments": {"sql": "SELECT COUNT(*) FROM suppliers"}}},
        )
        self.assertEqual(json.loads(check_resp["result"]["content"][0]["text"])["rows"], [[3]])

        # Row cap truncation
        _, _, cap_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": "query_sql", "arguments": {"sql": "SELECT _record_id FROM suppliers", "max_rows": 2}}},
        )
        cap_data = json.loads(cap_resp["result"]["content"][0]["text"])
        self.assertEqual(cap_data["row_count"], 2)
        self.assertTrue(cap_data["truncated"])
        self.assertIn("row_cap", cap_data["truncation_reason"])

        # Recursive CTE denied by strict 4-action authorizer (DoS hardening)
        rec_sql = """
            WITH RECURSIVE cnt(x) AS (
                SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 10
            )
            SELECT COUNT(*) FROM cnt
        """
        _, _, rec_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 102, "method": "tools/call", "params": {"name": "query_sql", "arguments": {"sql": rec_sql}}},
        )
        self.assertTrue(rec_resp["result"]["isError"])
        self.assertIn("not authorized", rec_resp["result"]["content"][0]["text"].lower())

        # Timeout via progress_handler on expensive non-recursive cross-join
        slow_sql = """
            WITH t10 AS (
                SELECT 1 AS n UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5
                UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9 UNION ALL SELECT 10
            )
            SELECT COUNT(*) FROM t10 a, t10 b, t10 c, t10 d, t10 e, t10 f, t10 g, t10 h, t10 i, t10 j
        """
        _, _, slow_resp = self._mcp_call(
            "acme",
            self.acme_cfg.bearer_token,
            {"jsonrpc": "2.0", "id": 103, "method": "tools/call", "params": {"name": "query_sql", "arguments": {"sql": slow_sql}}},
        )
        self.assertTrue(slow_resp["result"]["isError"])
        self.assertIn("timeout", slow_resp["result"]["content"][0]["text"].lower())

        # Oversized request body -> 413. Send headers only: the server rejects
        # on Content-Length before reading the body, so this avoids a client
        # BrokenPipeError racing the early response/close.
        conn = http.client.HTTPConnection("127.0.0.1", self.mcp_port, timeout=10)
        conn.putrequest("POST", "/mcp/acme")
        conn.putheader("Authorization", f"Bearer {self.acme_cfg.bearer_token}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(mcp_server.MAX_REQUEST_BYTES + 10))
        conn.endheaders()
        resp = conn.getresponse()
        try:
            self.assertEqual(resp.status, 413)
            self.assertEqual((resp.getheader("Connection") or "").lower(), "close")
            resp.read()
        finally:
            conn.close()

    def test_custom_timezone_date_suffix_and_special_columns(self) -> None:
        tables, fields, records = build_sample_mock_data()
        custom_state = MockLarkState(
            tables, fields, records,
            valid_app_id="c_app", valid_app_secret="c_sec",
            page_size_override=500,
        )
        srv, url = start_mock_lark_server(custom_state)
        try:
            cfg = mcp_server.TenantConfig(
                name="custom_tz",
                app_id="c_app",
                app_secret="c_sec",
                app_token="tok",
                bearer_token="btok",
                base_url=url,
                display_tz="Asia/Ho_Chi_Minh",
                date_format="%d/%m/%Y",
                date_column_suffix="_local",
                special_columns={
                    "currency": ["currency", "* currency"],
                    "uom": ["uom", "unit of measure", "* uom"],
                },
            )
            store = mcp_server.TenantStore(cfg)
            try:
                lt = store.list_tables()
                by_name = {t["sql_table"]: t for t in lt["tables"]}
                self.assertEqual(by_name["purchase_order_line"]["special_values"], {"uom": ["kg"]})
                self.assertEqual(by_name["trade_line_profitability"]["special_values"], {"currency": ["USD"]})
                self.assertEqual(by_name["suppliers"]["special_values"], {})

                dt_po = store.describe_table("purchase_order_line")
                cols = {c["sql_column"]: c for c in dt_po["columns"]}
                self.assertIn("order_date_local", cols)
                self.assertEqual(cols["order_date_local"]["role"], "date_formatted")
                self.assertIn("Asia/Ho_Chi_Minh", cols["order_date_local"]["hint"])
                self.assertIn("%d/%m/%Y", cols["order_date_local"]["hint"])
                self.assertTrue(any("<col>_local" in h for h in dt_po["sample_shape_hints"]))
                self.assertTrue(any("Distinct uom values" in h for h in dt_po["sample_shape_hints"]))

                dt_tlp = store.describe_table("trade_line_profitability")
                self.assertTrue(any("Distinct currency values" in h for h in dt_tlp["sample_shape_hints"]))

                q = store.query_sql(
                    "SELECT po_line_id, order_date_local FROM purchase_order_line ORDER BY po_line_id"
                )
                self.assertEqual(q["rows"][0][1], "16/11/2026")
                self.assertEqual(q["rows"][1][1], "16/11/2026")
                self.assertIsNone(q["rows"][2][1])

                # Also verify sync_meta stores special_values JSON
                meta_q = store.query_sql(
                    "SELECT sql_table, special_values FROM sync_meta WHERE sql_table = 'trade_line_profitability'"
                )
                self.assertEqual(json.loads(meta_q["rows"][0][1]), {"currency": ["USD"]})
            finally:
                store.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_mismatch_reconciliation_and_allowed_tables_and_config_loader(self) -> None:
        tables, fields, records = build_sample_mock_data()
        mismatch_state = MockLarkState(
            tables, fields, records,
            valid_app_id="m_app", valid_app_secret="m_sec",
            total_override={"tblPO001": 99},  # simulate missing row!
        )
        srv, url = start_mock_lark_server(mismatch_state)
        try:
            cfg = mcp_server.TenantConfig(
                name="mismatch",
                app_id="m_app",
                app_secret="m_sec",
                app_token="tok",
                bearer_token="btok",
                base_url=url,
                allowed_tables=("tblPO001", "Suppliers"),
            )
            store = mcp_server.TenantStore(cfg)
            try:
                lt = store.list_tables()
                self.assertEqual([t["lark_table_id"] for t in lt["tables"]], ["tblPO001", "tblSup004"])
                self.assertFalse(lt["all_reconciled"])
                self.assertIn("purchase_order_line(3/99)", lt["reconciliation_line"])
            finally:
                store.close()
        finally:
            srv.shutdown()
            srv.server_close()

        # Byte cap truncation
        big_records = {
            "tblBig": [
                {"record_id": f"r{i}", "fields": {"Blob": "X" * 200}}
                for i in range(50)
            ]
        }
        big_tables = [{"table_id": "tblBig", "name": "Big Table"}]
        big_fields = {"tblBig": [{"field_id": "b1", "field_name": "Blob", "type": 1, "property": {}}]}
        big_state = MockLarkState(big_tables, big_fields, big_records, valid_app_id="b", valid_app_secret="s", page_size_override=500)
        srv2, url2 = start_mock_lark_server(big_state)
        try:
            cfg2 = mcp_server.TenantConfig(
                name="big", app_id="b", app_secret="s", app_token="t", bearer_token="bt",
                base_url=url2, max_output_bytes=2500, max_rows=200,
            )
            st2 = mcp_server.TenantStore(cfg2)
            try:
                q = st2.query_sql("SELECT blob FROM big_table", max_rows=100)
                self.assertTrue(q["truncated"])
                self.assertIn("byte_cap", q["truncation_reason"])
                self.assertLess(q["row_count"], 50)
            finally:
                st2.close()
        finally:
            srv2.shutdown()
            srv2.server_close()

        # Config loader test
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(
                {
                    "acme": {
                        "app_id": "aid",
                        "app_secret": "asec",
                        "app_token": "atok",
                        "bearer_token": "btok",
                        "allowed_tables": ["Purchase Order Line"],
                    }
                },
                tf,
            )
            cfg_path = tf.name
        try:
            loaded = mcp_server.load_tenant_configs(cfg_path)
            self.assertEqual(loaded["acme"].allowed_tables, ("Purchase Order Line",))
            self.assertEqual(loaded["acme"].base_url, mcp_server.DEFAULT_BASE_URL)
            self.assertEqual(loaded["acme"].display_tz, "UTC")
            self.assertEqual(loaded["acme"].date_format, "%Y-%m-%d")
            self.assertEqual(loaded["acme"].date_column_suffix, "")
            self.assertEqual(loaded["acme"].special_columns, ())
        finally:
            os.unlink(cfg_path)

        # Env-var indirection (*_env) loader test (no secrets in tenants.json)
        env_vars = {
            "TEST_LARK_APP_ID": "env_aid",
            "TEST_LARK_APP_SECRET": "env_asec",
            "TEST_LARK_APP_TOKEN": "env_atok",
            "TEST_LARK_MCP_TOKEN": "env_btok",
        }
        old_env = {k: os.environ.get(k) for k in env_vars}
        os.environ.update(env_vars)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf2:
            json.dump(
                {
                    "acme": {
                        "app_id_env": "TEST_LARK_APP_ID",
                        "app_secret_env": "TEST_LARK_APP_SECRET",
                        "app_token_env": "TEST_LARK_APP_TOKEN",
                        "bearer_token_env": "TEST_LARK_MCP_TOKEN",
                    }
                },
                tf2,
            )
            env_cfg_path = tf2.name
        try:
            loaded_env = mcp_server.load_tenant_configs(env_cfg_path)
            self.assertEqual(loaded_env["acme"].app_id, "env_aid")
            self.assertEqual(loaded_env["acme"].app_secret, "env_asec")
            self.assertEqual(loaded_env["acme"].app_token, "env_atok")
            self.assertEqual(loaded_env["acme"].bearer_token, "env_btok")
            os.environ.pop("TEST_LARK_MCP_TOKEN")
            with self.assertRaises(ValueError):
                mcp_server.load_tenant_configs(env_cfg_path)
        finally:
            os.unlink(env_cfg_path)
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_sql_value_limit_and_non_dict_formula_property(self) -> None:
        tables = [{"table_id": "tbl_f", "name": "Formulas"}]
        fields = {
            "tbl_f": [
                {"field_id": "f1", "field_name": "Bad Prop", "type": 20, "property": "not-a-dict"},
            ]
        }
        records = {"tbl_f": ([{"record_id": "rec1", "fields": {}}], 1)}
        snap = mcp_server._build_sqlite_snapshot(
            self.acme_cfg,
            tables,
            fields,
            records,
            synced_at="2026-12-28T00:00:00Z",
            synced_epoch=0.0,
            sync_duration_ms=1.0,
        )
        try:
            with self.assertRaisesRegex(mcp_server.sqlite3.DatabaseError, "too big"):
                snap.conn.execute("SELECT zeroblob(1000000000)").fetchall()
            # Both json_each and json_tree work under strict read-only authorizer
            self.assertEqual(
                [tuple(r) for r in snap.conn.execute("SELECT value FROM json_each('[1,2]')").fetchall()],
                [(1,), (2,)],
            )
            self.assertEqual(
                [tuple(r) for r in snap.conn.execute("SELECT value FROM json_tree('{\"a\":10}') WHERE atom IS NOT NULL").fetchall()],
                [(10,)],
            )
        finally:
            snap.conn.close()


class TestSWRParallelRetryAndReadiness(unittest.TestCase):
    def _make_simple_data(self, count: int = 4) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
        tables = [{"table_id": f"tbl{i}", "name": f"Table {i}"} for i in range(count)]
        fields = {
            f"tbl{i}": [{"field_id": f"f{i}", "field_name": "Name", "type": 1, "property": {}}]
            for i in range(count)
        }
        records = {
            f"tbl{i}": [{"record_id": f"rec{i}_1", "fields": {"Name": f"val_{i}_v1"}}]
            for i in range(count)
        }
        return tables, fields, records

    def _make_cfg(self, name: str, base_url: str, **overrides: Any) -> mcp_server.TenantConfig:
        kwargs: dict[str, Any] = {
            "name": name,
            "app_id": "aid",
            "app_secret": "asec",
            "app_token": "atok",
            "bearer_token": f"bearer_{name}",
            "base_url": base_url,
            "http_retry_base_secs": 0.01,
            "http_retry_max_secs": 2.0,
        }
        kwargs.update(overrides)
        return mcp_server.TenantConfig(**kwargs)

    def test_swr_non_blocking_reads_and_stale_threshold(self) -> None:
        tables, fields, records = self._make_simple_data(2)
        state = MockLarkState(tables, fields, records, valid_app_id="aid", valid_app_secret="asec", page_size_override=500)
        srv, url = start_mock_lark_server(state)
        try:
            cfg = self._make_cfg("swr", url, sync_ttl_secs=0.2, stale_after_secs=0.4)
            store = mcp_server.TenantStore(cfg)
            try:
                lt1 = store.list_tables()
                self.assertFalse(lt1["stale"])
                self.assertIsNotNone(lt1["verified_at"])
                self.assertIsNone(lt1["last_sync_error"])
                req_count_after_warm = len(state.requests)

                # Force snapshot + verified_epoch past stale_after_secs (0.4s)
                with store._query_lock:
                    assert store._snapshot is not None
                    store._snapshot.synced_epoch = time.monotonic() - 10.0
                    store._verified_epoch = time.monotonic() - 10.0

                # Reads must be non-blocking (zero new Lark requests) and report stale=true
                lt2 = store.list_tables()
                dt2 = store.describe_table("table_0")
                q2 = store.query_sql("SELECT name FROM table_0")
                self.assertTrue(lt2["stale"])
                self.assertTrue(dt2["stale"])
                self.assertTrue(q2["sync_meta"]["stale"])
                self.assertEqual(q2["rows"], [["val_0_v1"]])
                self.assertEqual(len(state.requests), req_count_after_warm)
            finally:
                store.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_whole_snapshot_atomicity_and_failed_refresh_recovery(self) -> None:
        tables, fields, records = self._make_simple_data(3)
        state = MockLarkState(tables, fields, records, valid_app_id="aid", valid_app_secret="asec", page_size_override=500, revision=1)
        srv, url = start_mock_lark_server(state)
        try:
            cfg = self._make_cfg("atomic", url, sync_ttl_secs=300.0, http_max_attempts=2, http_retry_base_secs=0.01)
            store = mcp_server.TenantStore(cfg)
            try:
                # Initial good sync at revision 1
                store._refresh_once(check_revision=True)
                lt0 = store.list_tables()
                self.assertFalse(lt0["stale"])
                self.assertEqual(len(lt0["tables"]), 3)
                old_synced_at = lt0["synced_at"]

                # Mutate tbl0 AND make tbl2 fail permanently; bump revision so full sync runs
                with state.lock:
                    state.revision = 2
                    state.records["tbl0"] = [{"record_id": "rec0_1", "fields": {"Name": "val_0_v2"}}]
                    state.always_fail_table = "tbl2"

                store._refresh_once(check_revision=True)

                # Whole-snapshot atomicity: old tbl0 data kept, all 3 tables kept, stale=true + error exposed
                q_after_fail = store.query_sql("SELECT name FROM table_0")
                self.assertEqual(q_after_fail["rows"], [["val_0_v1"]])
                meta_fail = q_after_fail["sync_meta"]
                self.assertTrue(meta_fail["stale"])
                self.assertEqual(meta_fail["synced_at"], old_synced_at)
                self.assertIsNotNone(meta_fail["last_sync_attempt_at"])
                self.assertIsNotNone(meta_fail["last_sync_error"])
                self.assertIn("last_sync_error=", meta_fail["reconciliation_line"])
                self.assertIn("tbl2", meta_fail["last_sync_error"])

                # Recover tbl2 -> next refresh swaps cleanly and clears error & stale
                with state.lock:
                    state.always_fail_table = None
                store._refresh_once(check_revision=True)
                q_recovered = store.query_sql("SELECT name FROM table_0")
                self.assertEqual(q_recovered["rows"], [["val_0_v2"]])
                meta_ok = q_recovered["sync_meta"]
                self.assertFalse(meta_ok["stale"])
                self.assertIsNone(meta_ok["last_sync_error"])
                self.assertNotIn("last_sync_error=", meta_ok["reconciliation_line"])
            finally:
                store.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cold_pod_bounded_singleflight_wait_and_warming_error(self) -> None:
        tables, fields, records = self._make_simple_data(1)
        state = MockLarkState(
            tables, fields, records,
            valid_app_id="aid", valid_app_secret="asec",
            page_size_override=500,
            records_delay_secs=0.5,
        )
        srv, url = start_mock_lark_server(state)
        try:
            # 1. Timeout returns structured warming error via MCP dispatch_jsonrpc
            cfg_short = self._make_cfg("cold_err", url, warmup_wait_secs=0.1)
            store_short = mcp_server.TenantStore(cfg_short)
            try:
                store_short.start()
                rpc_resp = mcp_server.dispatch_jsonrpc(
                    store_short,
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_tables", "arguments": {}}},
                )
                assert rpc_resp is not None
                self.assertTrue(rpc_resp["result"]["isError"])
                err_payload = json.loads(rpc_resp["result"]["content"][0]["text"])
                self.assertEqual(err_payload["error"], "warming")
                self.assertFalse(err_payload["ready"])
                self.assertTrue(err_payload["stale"])
                self.assertGreater(err_payload["retry_after_secs"], 0)
            finally:
                store_short.close()

            # 2. Singleflight wait: two concurrent cold callers share one warmup sync
            with state.lock:
                state.requests.clear()
                state.records_delay_secs = 0.25
            cfg_wait = self._make_cfg("cold_ok", url, warmup_wait_secs=5.0)
            store_wait = mcp_server.TenantStore(cfg_wait)
            try:
                store_wait.start()
                results: list[dict[str, Any]] = []
                errors: list[Exception] = []

                def _caller() -> None:
                    try:
                        results.append(store_wait.list_tables())
                    except Exception as exc:
                        errors.append(exc)

                t1 = threading.Thread(target=_caller)
                t2 = threading.Thread(target=_caller)
                t1.start()
                t2.start()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)
                self.assertEqual(errors, [])
                self.assertEqual(len(results), 2)
                table_list_calls = [p for m, p in state.requests if "/tables?" in p]
                self.assertEqual(len(table_list_calls), 1)
            finally:
                store_wait.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_failed_refresh_backoff_schedule_and_fast_recovery(self) -> None:
        tables, fields, records = self._make_simple_data(1)
        state = MockLarkState(
            tables, fields, records,
            valid_app_id="aid", valid_app_secret="asec",
            page_size_override=500,
            always_fail_table="tbl0",
        )
        srv, url = start_mock_lark_server(state)
        try:
            cfg = self._make_cfg("backoff", url, sync_ttl_secs=300.0, http_max_attempts=1)
            store = mcp_server.TenantStore(cfg)
            try:
                self.assertEqual(store._next_refresh_delay(1), 5.0)
                self.assertEqual(store._next_refresh_delay(2), 10.0)
                self.assertEqual(store._next_refresh_delay(3), 20.0)
                self.assertEqual(store._next_refresh_delay(4), 60.0)
                self.assertEqual(store._next_refresh_delay(10), 60.0)

                # Healthy jitter bounds: 300s +/- 15%
                for _ in range(50):
                    d = store._next_refresh_delay(0)
                    self.assertGreaterEqual(d, 255.0)
                    self.assertLessEqual(d, 345.0)
            finally:
                store.close()

            # Fast recovery with small backoff schedule instead of waiting 300s
            cfg_fast = self._make_cfg(
                "backoff_fast",
                url,
                sync_ttl_secs=300.0,
                http_max_attempts=1,
                sync_failure_backoff_secs=(0.05, 0.1, 0.2),
            )
            store_fast = mcp_server.TenantStore(cfg_fast)
            try:
                store_fast.start()
                deadline = time.monotonic() + 2.0
                while store_fast._consecutive_failures < 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertGreaterEqual(store_fast._consecutive_failures, 1)
                self.assertFalse(store_fast.is_ready())

                with state.lock:
                    state.always_fail_table = None
                deadline = time.monotonic() + 2.0
                while not store_fast.is_ready() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(store_fast.is_ready())
                self.assertFalse(store_fast.list_tables()["stale"])
            finally:
                store_fast.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_revision_short_circuit_and_fallback_and_sync_base_bypass(self) -> None:
        tables, fields, records = self._make_simple_data(2)
        state = MockLarkState(
            tables, fields, records,
            valid_app_id="aid", valid_app_secret="asec",
            page_size_override=500,
            revision=10,
        )
        srv, url = start_mock_lark_server(state)
        try:
            cfg = self._make_cfg("rev", url, forced_sync_cooldown_secs=15.0)
            store = mcp_server.TenantStore(cfg)
            try:
                # 1. Cold background refresh captures revision=10
                store._refresh_once(check_revision=True)
                lt1 = store.list_tables()
                synced_at_1 = lt1["synced_at"]
                verified_at_1 = lt1["verified_at"]
                self.assertIsNotNone(verified_at_1)
                with state.lock:
                    state.requests.clear()

                # 2. Unchanged revision skips tables/fields/records, preserves synced_at, updates verified_at
                time.sleep(0.02)
                store._refresh_once(check_revision=True)
                lt2 = store.list_tables()
                self.assertEqual(lt2["synced_at"], synced_at_1)
                self.assertNotEqual(lt2["verified_at"], verified_at_1)
                self.assertFalse(lt2["stale"])
                with state.lock:
                    paths = [p for m, p in state.requests]
                self.assertEqual(paths, ["/open-apis/bitable/v1/apps/atok"])

                # 3. Changed revision triggers full sync
                with state.lock:
                    state.requests.clear()
                    state.revision = 11
                    state.records["tbl0"] = [{"record_id": "rec0_1", "fields": {"Name": "val_0_rev11"}}]
                time.sleep(0.02)
                store._refresh_once(check_revision=True)
                q3 = store.query_sql("SELECT name FROM table_0")
                self.assertEqual(q3["rows"], [["val_0_rev11"]])
                self.assertNotEqual(q3["sync_meta"]["synced_at"], synced_at_1)

                # 4. Missing revision falls back to full sync
                with state.lock:
                    state.requests.clear()
                    state.omit_revision = True
                    state.records["tbl0"] = [{"record_id": "rec0_1", "fields": {"Name": "val_0_norev"}}]
                store._refresh_once(check_revision=True)
                self.assertEqual(store.query_sql("SELECT name FROM table_0")["rows"], [["val_0_norev"]])

                # 5. Revision endpoint error falls back to full sync
                with state.lock:
                    state.omit_revision = False
                    state.fail_revision_status = 403
                    state.records["tbl0"] = [{"record_id": "rec0_1", "fields": {"Name": "val_0_rev_err"}}]
                store._refresh_once(check_revision=True)
                self.assertEqual(store.query_sql("SELECT name FROM table_0")["rows"], [["val_0_rev_err"]])
                self.assertFalse(store.list_tables()["stale"])

                # 6. sync_base() bypasses revision check completely and enforces cooldown
                with state.lock:
                    state.fail_revision_status = None
                    state.requests.clear()
                    state.records["tbl0"] = [{"record_id": "rec0_1", "fields": {"Name": "val_0_forced"}}]
                sb1 = store.sync_base()
                self.assertFalse(sb1["throttled"])
                with state.lock:
                    rev_calls = [p for m, p in state.requests if p == "/open-apis/bitable/v1/apps/atok"]
                self.assertEqual(rev_calls, [])
                self.assertEqual(store.query_sql("SELECT name FROM table_0")["rows"], [["val_0_forced"]])

                sb2 = store.sync_base()
                self.assertTrue(sb2["throttled"])
                self.assertGreater(sb2["retry_after_secs"], 0)
            finally:
                store.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_parallel_sync_keep_alive_and_retries(self) -> None:
        tables, fields, records = self._make_simple_data(6)
        state = MockLarkState(
            tables, fields, records,
            valid_app_id="aid", valid_app_secret="asec",
            page_size_override=500,
            records_delay_secs=0.15,
        )
        srv, url = start_mock_lark_server(state)
        try:
            # 1. Bounded parallel sync with concurrency=4 runs multiple fetches simultaneously
            cfg = self._make_cfg("parallel", url, sync_concurrency=4)
            store = mcp_server.TenantStore(cfg)
            try:
                sb = store.sync_base()
                self.assertEqual(len(sb["tables"]), 6)
                with state.lock:
                    max_par = state.max_concurrent_record_fetches
                self.assertGreaterEqual(max_par, 2)
                self.assertLessEqual(max_par, 4)
            finally:
                store.close()

            # 2. Keep-alive connection reuse on a single thread + reconnect after drop
            with state.lock:
                state.client_ports.clear()
                state.records_delay_secs = 0.0
                state.drop_connection_once = False
            client = mcp_server.LarkClient(self._make_cfg("ka", url))
            try:
                client.list_tables()
                client.list_fields("tbl0")
                client.list_records("tbl0")
                with state.lock:
                    unique_ports = set(state.client_ports)
                self.assertEqual(len(unique_ports), 1, f"Expected keep-alive reuse, got ports {state.client_ports}")

                # Drop keep-alive socket once -> client resets and retries seamlessly
                with state.lock:
                    state.drop_connection_once = True
                client.list_tables()
            finally:
                client.close()

            # 3. Retry on 429 (honoring Retry-After), 503, and TimeoutError
            with state.lock:
                state.fail_table_records = {
                    "tbl0": [(429, "0.05"), (503, None)],
                }
            client_retry = mcp_server.LarkClient(
                self._make_cfg("retry", url, http_max_attempts=3, http_timeout_secs=0.4, http_retry_base_secs=0.01)
            )
            try:
                t0 = time.monotonic()
                recs, total = client_retry.list_records("tbl0")
                elapsed = time.monotonic() - t0
                self.assertEqual(len(recs), 1)
                self.assertEqual(total, 1)
                self.assertGreaterEqual(elapsed, 0.04)

                # Timeout retry
                with state.lock:
                    state.timeout_once = True
                self.assertEqual(len(client_retry.list_tables()), 6)
            finally:
                client_retry.close()

            # 4. Retry-After parser handles seconds and HTTP-date
            self.assertEqual(mcp_server._parse_retry_after("3"), 3.0)
            self.assertEqual(mcp_server._parse_retry_after("0.5"), 0.5)
            self.assertIsNone(mcp_server._parse_retry_after("not-a-date"))
            self.assertIsNone(mcp_server._parse_retry_after(None))
            future_hdr = mcp_server.email.utils.formatdate(time.time() + 5, usegmt=True)
            parsed_date = mcp_server._parse_retry_after(future_hdr)
            self.assertIsNotNone(parsed_date)
            assert parsed_date is not None
            self.assertGreater(parsed_date, 1.0)
            self.assertLessEqual(parsed_date, 6.0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_envelope_backward_compatibility_and_readiness_probe(self) -> None:
        tables, fields, records = self._make_simple_data(1)
        state1 = MockLarkState(tables, fields, records, valid_app_id="aid", valid_app_secret="asec", page_size_override=500)
        state2 = MockLarkState(tables, fields, records, valid_app_id="aid", valid_app_secret="asec", page_size_override=500)
        srv1, url1 = start_mock_lark_server(state1)
        srv2, url2 = start_mock_lark_server(state2)
        store1 = mcp_server.TenantStore(self._make_cfg("alpha", url1))
        store2 = mcp_server.TenantStore(self._make_cfg("beta", url2))
        httpd = mcp_server.MCPHTTPServer(("127.0.0.1", 0), {"alpha": store1, "beta": store2})
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            # Cold: /healthz=200, /readyz=503
            st, _, raw = http_request(f"http://127.0.0.1:{port}/healthz")
            self.assertEqual(st, 200)
            st, _, raw = http_request(f"http://127.0.0.1:{port}/readyz")
            self.assertEqual(st, 503)
            self.assertEqual(json.loads(raw.decode("utf-8"))["tenants"], {"alpha": False, "beta": False})

            # One tenant ready: /readyz still 503
            store1._refresh_once(check_revision=True)
            st, _, raw = http_request(f"http://127.0.0.1:{port}/readyz")
            self.assertEqual(st, 503)
            self.assertEqual(json.loads(raw.decode("utf-8"))["tenants"], {"alpha": True, "beta": False})

            # Both ready: /readyz is 200
            store2._refresh_once(check_revision=True)
            st, _, raw = http_request(f"http://127.0.0.1:{port}/readyz")
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw.decode("utf-8")), {"status": "ready", "tenants": {"alpha": True, "beta": True}})

            # Stale after failed refresh: /readyz stays 200
            store1._record_sync_failure(RuntimeError("line1\nline2"))
            st, _, _ = http_request(f"http://127.0.0.1:{port}/readyz")
            self.assertEqual(st, 200)

            # Reconciliation line sanitizes newlines and omits optional keys when None
            lt_err = store1.list_tables()
            self.assertNotIn("\n", lt_err["reconciliation_line"])
            self.assertIn("last_sync_error=line1 line2", lt_err["reconciliation_line"])

            with store1._query_lock:
                store1._verified_at = None
                store1._last_sync_error = None
                assert store1._snapshot is not None
                rec_bare = store1._reconciliation_summary_locked(store1._snapshot)
            self.assertNotIn("verified_at=", rec_bare["reconciliation_line"])
            self.assertNotIn("last_sync_error=", rec_bare["reconciliation_line"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            store1.close()
            store2.close()
            srv1.shutdown()
            srv1.server_close()
            srv2.shutdown()
            srv2.server_close()

    def test_optional_config_knobs_defaults_and_overrides(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(
                {
                    "minimal": {
                        "app_id": "aid",
                        "app_secret": "asec",
                        "app_token": "atok",
                        "bearer_token": "btok",
                    },
                    "custom": {
                        "app_id": "aid",
                        "app_secret": "asec",
                        "app_token": "atok",
                        "bearer_token": "btok",
                        "sync_ttl_secs": 120,
                        "refresh_jitter_frac": 0.1,
                        "warmup_wait_secs": 10,
                        "sync_concurrency": 2,
                        "http_timeout_secs": 8,
                        "http_max_attempts": 5,
                        "http_retry_base_secs": 0.2,
                        "http_retry_max_secs": 12,
                        "sync_failure_backoff_secs": [2, 4, 8],
                    },
                },
                tf,
            )
            path = tf.name
        try:
            loaded = mcp_server.load_tenant_configs(path)
            m = loaded["minimal"]
            self.assertEqual(m.sync_ttl_secs, 300.0)
            self.assertEqual(m.stale_after_secs, 600.0)
            self.assertEqual(m.refresh_jitter_frac, 0.15)
            self.assertEqual(m.warmup_wait_secs, 25.0)
            self.assertEqual(m.sync_concurrency, 4)
            self.assertEqual(m.http_timeout_secs, 15.0)
            self.assertEqual(m.http_max_attempts, 3)
            self.assertEqual(m.sync_failure_backoff_secs, (5.0, 10.0, 20.0, 60.0))

            c = loaded["custom"]
            self.assertEqual(c.sync_ttl_secs, 120.0)
            self.assertEqual(c.stale_after_secs, 240.0)
            self.assertEqual(c.refresh_jitter_frac, 0.1)
            self.assertEqual(c.warmup_wait_secs, 10.0)
            self.assertEqual(c.sync_concurrency, 2)
            self.assertEqual(c.http_timeout_secs, 8.0)
            self.assertEqual(c.http_max_attempts, 5)
            self.assertEqual(c.http_retry_base_secs, 0.2)
            self.assertEqual(c.http_retry_max_secs, 12.0)
            self.assertEqual(c.sync_failure_backoff_secs, (2.0, 4.0, 8.0))
        finally:
            os.unlink(path)

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf2:
            json.dump(
                {
                    "bad": {
                        "app_id": "aid",
                        "app_secret": "asec",
                        "app_token": "atok",
                        "bearer_token": "btok",
                        "sync_concurrency": 0,
                    }
                },
                tf2,
            )
            bad_path = tf2.name
        try:
            with self.assertRaises(ValueError):
                mcp_server.load_tenant_configs(bad_path)
        finally:
            os.unlink(bad_path)

        # Top-level defaults + CLI/env server_defaults + per-tenant overrides
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf3:
            json.dump(
                {
                    "defaults": {
                        "display_tz": "UTC+7",
                        "date_format": "%d/%m/%Y",
                        "date_column_suffix": "_local",
                        "special_columns": {
                            "currency": ["currency", "* currency"],
                        },
                    },
                    "tenants": {
                        "inherited": {
                            "app_id": "aid",
                            "app_secret": "asec",
                            "app_token": "atok",
                            "bearer_token": "btok",
                        },
                        "overridden": {
                            "app_id": "aid",
                            "app_secret": "asec",
                            "app_token": "atok",
                            "bearer_token": "btok",
                            "display_tz": "America/New_York",
                            "date_format": "%Y-%m-%d",
                            "date_column_suffix": "",
                            "special_columns": {},
                        },
                    },
                },
                tf3,
            )
            defaults_path = tf3.name
        try:
            loaded_def = mcp_server.load_tenant_configs(defaults_path)
            inh = loaded_def["inherited"]
            self.assertEqual(inh.display_tz, "UTC+7")
            self.assertEqual(inh.date_format, "%d/%m/%Y")
            self.assertEqual(inh.date_column_suffix, "_local")
            self.assertEqual(inh.special_columns, (("currency", ("currency", "* currency")),))

            ovr = loaded_def["overridden"]
            self.assertEqual(ovr.display_tz, "America/New_York")
            self.assertEqual(ovr.date_format, "%Y-%m-%d")
            self.assertEqual(ovr.date_column_suffix, "")
            self.assertEqual(ovr.special_columns, ())

            # CLI args override json defaults, while per-tenant config still wins
            args = mcp_server.parse_args([
                "--config", defaults_path,
                "--display-tz", "UTC+9",
                "--date-column-suffix", "jst",
                "--special-columns", '{"status": ["status"]}',
            ])
            srv_defaults = mcp_server._server_defaults_from_args(args)
            loaded_cli = mcp_server.load_tenant_configs(defaults_path, server_defaults=srv_defaults)
            self.assertEqual(loaded_cli["inherited"].display_tz, "UTC+9")
            self.assertEqual(loaded_cli["inherited"].date_column_suffix, "_jst")
            self.assertEqual(loaded_cli["inherited"].special_columns, (("status", ("status",)),))
            self.assertEqual(loaded_cli["overridden"].display_tz, "America/New_York")
            self.assertEqual(loaded_cli["overridden"].date_column_suffix, "")
            self.assertEqual(loaded_cli["overridden"].special_columns, ())

            # Invalid JSON in --special-columns raises ValueError
            bad_args = mcp_server.parse_args(["--special-columns", "{bad json"])
            with self.assertRaises(ValueError):
                mcp_server._server_defaults_from_args(bad_args)
        finally:
            os.unlink(defaults_path)

    def test_review_fixes_closed_client_revision_fallback_fail_fast_and_shutdown(self) -> None:
        tables, fields, records = self._make_simple_data(2)
        state = MockLarkState(
            tables, fields, records,
            valid_app_id="aid", valid_app_secret="asec",
            page_size_override=500,
            always_fail_table="tbl1",
            records_delay_secs=0.8,
        )
        srv, url = start_mock_lark_server(state)
        try:
            # 1. Closed client rejects _create_conn and _get_conn cleanly
            client = mcp_server.LarkClient(self._make_cfg("closed", url))
            client.list_tables()
            client.close()
            with self.assertRaisesRegex(mcp_server.LarkAPIError, "shutting down"):
                client._get_conn()
            with self.assertRaisesRegex(mcp_server.LarkAPIError, "shutting down"):
                client._create_conn()

            # 2. Parallel sync fails fast without waiting for slow sibling fetch
            store_ff = mcp_server.TenantStore(
                self._make_cfg("failfast", url, sync_concurrency=2, http_max_attempts=1)
            )
            try:
                t0 = time.monotonic()
                with self.assertRaises(mcp_server.LarkAPIError):
                    store_ff._do_sync_locked(check_revision=False)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 0.5, f"Expected fail-fast, waited {elapsed:.2f}s")
            finally:
                store_ff.close()

            # 3. Unexpected exception in revision probe still degrades to full sync
            with state.lock:
                state.always_fail_table = None
                state.records_delay_secs = 0.0
            store_rev = mcp_server.TenantStore(self._make_cfg("rev_exc", url))
            try:
                orig_get_rev = store_rev._client.get_app_revision
                store_rev._client.get_app_revision = lambda: (_ for _ in ()).throw(RuntimeError("unexpected shape"))  # type: ignore[assignment]
                try:
                    snap = store_rev._do_sync_locked(check_revision=True)
                    self.assertIsNotNone(snap)
                    self.assertFalse(store_rev.list_tables()["stale"])
                finally:
                    store_rev._client.get_app_revision = orig_get_rev  # type: ignore[assignment]
            finally:
                store_rev.close()

            # 4. Shutdown right before snapshot install returns existing snapshot (None) instead of closed new_snap
            store_sd = mcp_server.TenantStore(self._make_cfg("shutdown", url))
            try:
                orig_build = mcp_server._build_sqlite_snapshot

                def _build_and_stop(*args: Any, **kwargs: Any) -> mcp_server.Snapshot:
                    snap = orig_build(*args, **kwargs)
                    store_sd._stop_event.set()
                    return snap

                mcp_server._build_sqlite_snapshot = _build_and_stop  # type: ignore[assignment]
                try:
                    with self.assertRaisesRegex(mcp_server.LarkAPIError, "shutting down"):
                        store_sd.sync_base()
                finally:
                    mcp_server._build_sqlite_snapshot = orig_build  # type: ignore[assignment]
                self.assertIsNone(store_sd._snapshot)
            finally:
                store_sd.close()
        finally:
            srv.shutdown()
            srv.server_close()


class TestInternalExportEndpoint(unittest.TestCase):
    def setUp(self) -> None:
        tables = [{"table_id": "tblBulk", "name": "Bulk Items"}]
        fields = {
            "tblBulk": [
                {"field_id": "f1", "field_name": "Item ID", "type": 1, "property": {}},
                {"field_id": "f2", "field_name": "Payload", "type": 1, "property": {}},
            ]
        }
        records = {
            "tblBulk": [
                {
                    "record_id": f"recBulk{i:04d}",
                    "fields": {
                        "Item ID": f"ITEM-{i:04d}",
                        "Payload": "x" * 20,
                    },
                }
                for i in range(250)
            ]
        }
        self.lark_state = MockLarkState(
            tables,
            fields,
            records,
            valid_app_id="bulk_app",
            valid_app_secret="bulk_secret",
            page_size_override=500,
        )
        self.lark_srv, self.lark_url = start_mock_lark_server(self.lark_state)
        self.enabled_token = "bulk_enabled_bearer_token_1234567890"
        self.disabled_token = "bulk_disabled_bearer_token_0987654321"
        self.enabled_cfg = mcp_server.TenantConfig(
            name="enabled",
            app_id="bulk_app",
            app_secret="bulk_secret",
            app_token="appBulkTok",
            bearer_token=self.enabled_token,
            base_url=self.lark_url,
            query_timeout_secs=2.0,
            max_rows=200,
            max_output_bytes=24000,
            enable_export=True,
        )
        self.disabled_cfg = mcp_server.TenantConfig(
            name="disabled",
            app_id="bulk_app",
            app_secret="bulk_secret",
            app_token="appBulkTok",
            bearer_token=self.disabled_token,
            base_url=self.lark_url,
            enable_export=False,
        )
        self.stores = {
            "enabled": mcp_server.TenantStore(self.enabled_cfg),
            "disabled": mcp_server.TenantStore(self.disabled_cfg),
        }
        self.srv = mcp_server.MCPHTTPServer(("127.0.0.1", 0), self.stores)
        self.base_url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        for store in self.stores.values():
            store.close()
        self.lark_srv.shutdown()
        self.lark_srv.server_close()

    def _export(
        self,
        tenant: str,
        token: str | None,
        payload: Any,
        *,
        auth_scheme: str = "Bearer",
    ) -> tuple[int, dict[str, str], Any]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"{auth_scheme} {token}"
        status, resp_hdrs, raw = http_request(
            f"{self.base_url}/internal/export/{tenant}",
            method="POST",
            headers=headers,
            body=payload,
        )
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return status, resp_hdrs, parsed

    def test_disabled_by_default_returns_404(self) -> None:
        self.assertFalse(mcp_server.TenantConfig(
            name="x",
            app_id="a",
            app_secret="s",
            app_token="t",
            bearer_token="b",
        ).enable_export)
        # Disabled tenant returns 404 even with a valid bearer token (no auth leak)
        for token in (self.disabled_token, None):
            st, _, body = self._export(
                "disabled",
                token,
                {"sql": "SELECT 1"},
            )
            self.assertEqual(st, 404)
            self.assertEqual(body, {"error": "not found"})
        # Unknown tenant also returns 404
        st, _, _ = self._export("ghost", self.enabled_token, {"sql": "SELECT 1"})
        self.assertEqual(st, 404)

    def test_enabled_tenant_auth_rejection(self) -> None:
        payload = {"sql": "SELECT 1"}
        st, hdrs, body = self._export("enabled", None, payload)
        self.assertEqual(st, 401)
        self.assertEqual(hdrs.get("WWW-Authenticate"), "Bearer")
        st, _, _ = self._export("enabled", "wrong-token", payload)
        self.assertEqual(st, 401)
        st, _, _ = self._export("enabled", self.enabled_token, payload, auth_scheme="Basic")
        self.assertEqual(st, 401)
        # Cross-tenant token is rejected
        st, _, _ = self._export("enabled", self.disabled_token, payload)
        self.assertEqual(st, 401)

    def test_successful_bulk_query_over_200_rows(self) -> None:
        st, _, body = self._export(
            "enabled",
            self.enabled_token,
            {"sql": "SELECT item_id, payload FROM bulk_items ORDER BY item_id"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["columns"], ["item_id", "payload"])
        self.assertEqual(len(body["rows"]), 250)
        self.assertGreater(len(body["rows"]), 200)
        self.assertEqual(body["rows"][0], ["ITEM-0000", "x" * 20])
        self.assertEqual(body["rows"][-1], ["ITEM-0249", "x" * 20])
        self.assertFalse(body["truncated"])
        for key in ("columns", "rows", "truncated"):
            self.assertIn(key, body)

    def test_row_byte_caps_and_readonly_sql(self) -> None:
        # Reference defaults are preserved
        self.assertEqual(mcp_server.DEFAULT_EXPORT_MAX_ROWS, 50000)
        self.assertEqual(mcp_server.DEFAULT_EXPORT_MAX_OUTPUT_BYTES, 50 * 1024 * 1024)
        self.assertEqual(mcp_server.DEFAULT_EXPORT_QUERY_TIMEOUT_SECS, 30.0)
        # Export default cap is much higher than MCP tenant max_rows (200)
        st, _, body = self._export(
            "enabled",
            self.enabled_token,
            {"sql": "SELECT item_id FROM bulk_items", "max_rows": 300},
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(body["rows"]), 250)
        self.assertFalse(body["truncated"])

        # Row cap from requested max_rows
        st, _, body = self._export(
            "enabled",
            self.enabled_token,
            {"sql": "SELECT item_id FROM bulk_items", "max_rows": 5},
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(body["rows"]), 5)
        self.assertTrue(body["truncated"])
        self.assertIn("row_cap (5)", body["truncation_reason"])

        # Hard export row cap (DEFAULT_EXPORT_MAX_ROWS) is enforced
        with mock.patch.object(mcp_server, "DEFAULT_EXPORT_MAX_ROWS", 7):
            st, _, body = self._export(
                "enabled",
                self.enabled_token,
                {"sql": "SELECT item_id FROM bulk_items", "max_rows": 100},
            )
        self.assertEqual(st, 200)
        self.assertEqual(len(body["rows"]), 7)
        self.assertTrue(body["truncated"])
        self.assertIn("row_cap (7)", body["truncation_reason"])

        # Hard export byte cap (DEFAULT_EXPORT_MAX_OUTPUT_BYTES) is enforced
        with mock.patch.object(mcp_server, "DEFAULT_EXPORT_MAX_OUTPUT_BYTES", 2000):
            st, _, body = self._export(
                "enabled",
                self.enabled_token,
                {"sql": "SELECT item_id, payload FROM bulk_items ORDER BY item_id"},
            )
        self.assertEqual(st, 200)
        self.assertLess(len(body["rows"]), 250)
        self.assertTrue(body["truncated"])
        self.assertIn("byte_cap (2000)", body["truncation_reason"])

        # Read-only SQL enforcement matches MCP query_sql
        for bad_sql in (
            "DELETE FROM bulk_items",
            "UPDATE bulk_items SET payload = 'hacked'",
            "INSERT INTO bulk_items (item_id) VALUES ('evil')",
            "PRAGMA query_only = OFF",
            "SELECT 1; DELETE FROM bulk_items",
        ):
            st, _, body = self._export(
                "enabled",
                self.enabled_token,
                {"sql": bad_sql},
            )
            self.assertEqual(st, 400, f"Expected 400 for {bad_sql!r}, got {st}: {body}")
            self.assertIn("error", body)

        # Validation errors
        st, _, body = self._export("enabled", self.enabled_token, {"sql": "SELECT 1", "max_rows": 0})
        self.assertEqual(st, 400)
        self.assertIn("max_rows", body["error"])
        st, _, body = self._export("enabled", self.enabled_token, {})
        self.assertEqual(st, 400)

        # Data remains untouched after rejected writes
        st, _, body = self._export(
            "enabled",
            self.enabled_token,
            {"sql": "SELECT COUNT(*) FROM bulk_items"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["rows"], [[250]])

    def test_enable_export_config_defaults_tenant_and_cli_precedence(self) -> None:
        def _write_cfg(data: dict[str, Any]) -> str:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                json.dump(data, tf)
                return tf.name

        base_tenant = {
            "app_id": "aid",
            "app_secret": "asec",
            "app_token": "atok",
            "bearer_token": "btok",
        }
        defaults_path = _write_cfg(
            {
                "defaults": {"enable_export": True},
                "tenants": {
                    "inherited": dict(base_tenant),
                    "disabled": {**base_tenant, "enable_export": False},
                    "enabled": {**base_tenant, "enable_export": True},
                },
            }
        )
        plain_path = _write_cfg({"tenants": {"plain": dict(base_tenant)}})
        bad_path = _write_cfg({"tenants": {"bad": {**base_tenant, "enable_export": "yes"}}})
        try:
            # defaults -> enabled; per-tenant false wins over defaults
            loaded = mcp_server.load_tenant_configs(defaults_path)
            self.assertTrue(loaded["inherited"].enable_export)
            self.assertFalse(loaded["disabled"].enable_export)
            self.assertTrue(loaded["enabled"].enable_export)

            # Built-in default is disabled
            plain_loaded = mcp_server.load_tenant_configs(plain_path)
            self.assertFalse(plain_loaded["plain"].enable_export)

            # CLI --enable-export enables tenants by default, but explicit per-tenant false wins
            args = mcp_server.parse_args(["--config", defaults_path, "--enable-export"])
            self.assertTrue(args.enable_export)
            cli_defaults = mcp_server._server_defaults_from_args(args)
            self.assertEqual(cli_defaults.get("enable_export"), True)
            cli_loaded = mcp_server.load_tenant_configs(defaults_path, server_defaults=cli_defaults)
            self.assertTrue(cli_loaded["inherited"].enable_export)
            self.assertFalse(cli_loaded["disabled"].enable_export)

            plain_cli = mcp_server.load_tenant_configs(plain_path, server_defaults=cli_defaults)
            self.assertTrue(plain_cli["plain"].enable_export)

            # Without the flag, no enable_export server default is injected
            no_flag_args = mcp_server.parse_args(["--config", plain_path])
            self.assertFalse(no_flag_args.enable_export)
            self.assertNotIn("enable_export", mcp_server._server_defaults_from_args(no_flag_args))

            # Non-boolean enable_export is rejected
            with self.assertRaises(ValueError):
                mcp_server.load_tenant_configs(bad_path)
        finally:
            for path in (defaults_path, plain_path, bad_path):
                os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)

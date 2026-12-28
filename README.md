# lark-bitable-mcp

A zero-dependency Python 3.11+ MCP server that syncs **Lark / Feishu Bitable** bases into read-only in-memory **SQLite** snapshots for fast SQL querying (`JOIN`, `GROUP BY`, `SUM`, filtering).

## Why use this instead of the official `@larksuiteoapi/lark-mcp`?

| Dimension | `lark-bitable-mcp` | Official `@larksuiteoapi/lark-mcp` |
| :--- | :--- | :--- |
| **Query execution** | Local in-memory SQLite snapshot (sub-millisecond) | Live `POST .../records/search` API call per query |
| **Large tables (>500 rows)** | Pre-synced concurrently in the background via `GET /records?page_size=500` | Capped at 500 rows/page; agent must paginate sequentially |
| **Joins & aggregations** | Native SQLite SQL in a single tool call | No server-side SQL; agent aggregates client-side |
| **Token overhead** | Compact, typed rows (capped at 200 rows / 24 KB) | Raw JSON record payloads per page |
| **Freshness** | Eventually consistent (SWR refresh every 300s, revision-checked) | Real-time |
| **Cold start** | Waits up to 25s for initial warmup (or returns `warming`) | Immediate |

Use `lark-bitable-mcp` when you want fast, analytical, multi-table queries over Bitable bases. Use the official MCP when you need real-time writes or strict up-to-the-second reads.

## Features

- **Zero dependencies**: Pure Python 3.11+ stdlib (`sqlite3`, `http.client`, `http.server`, `threading`, `zoneinfo`).
- **Streamable HTTP MCP**: JSON-RPC 2.0 on `POST /mcp/<tenant>` with per-tenant Bearer auth (`hmac.compare_digest`).
- **Strict read-only safety**: Uses only Lark `GET` endpoints, `PRAGMA query_only = ON`, a custom SQLite authorizer, and `SQLITE_LIMIT_LENGTH`.
- **Smart background sync**: Stale-while-revalidate (SWR) refresh loop with `app.revision` checks, jitter, exponential backoff, and keep-alive HTTP pooling.
- **Lark & Feishu support**: Set `base_url` to `https://open.larksuite.com` (default) or `https://open.feishu.cn`.
- **Configurable formatting & metadata**: Per-tenant or server-wide `display_tz`, `date_format`, `date_column_suffix`, and optional distinct-value tracking (`special_columns`).
- **4 MCP tools**: `list_tables`, `describe_table`, `query_sql`, `sync_base`.

## Quick start

1. Copy the example config and fill in your credentials:

```bash
cp tenants.example.json tenants.json
```

2. Run locally with Python 3.11+:

```bash
python3 server.py --config tenants.json --host 127.0.0.1 --port 8080
```

3. Or run with Docker:

```bash
docker build -t lark-bitable-mcp .
docker run --rm -p 8080:8080 -v "$PWD/tenants.json:/etc/lark-mcp/tenants.json:ro" lark-bitable-mcp
```

Health endpoints: `GET /healthz` (liveness) and `GET /readyz` (readiness).

## Configuration

`tenants.json` accepts either a flat map of tenants (`{"my_tenant": {...}}`) or a wrapper with optional shared `"defaults"` and `"tenants"`. Required credentials (`app_id`, `app_secret`, `app_token`, `bearer_token`) can also be loaded from environment variables via `<field>_env` (e.g., `"app_secret_env": "LARK_APP_SECRET"`).

### Date formatting & timezone

Lark date/timestamp fields (types `5`, `1001`, `1002`) are materialized as a pair of columns: `<col>_ms` (`INTEGER` UTC epoch milliseconds) and `<col><date_column_suffix>` (`TEXT` formatted date).

| Option | CLI / Env override | Default | Description |
| :--- | :--- | :--- | :--- |
| `display_tz` | `--display-tz` / `LARK_MCP_DISPLAY_TZ` | `"UTC"` | Timezone for formatted dates: `"UTC"`, fixed offset (`"UTC+7"`, `"+07:00"`, `"-05:00"`), or IANA name (`"Asia/Ho_Chi_Minh"`, `"America/New_York"`). |
| `date_format` | `--date-format` / `LARK_MCP_DATE_FORMAT` | `"%Y-%m-%d"` | Python `strftime` format string (e.g., `"%d/%m/%Y"`, `"%Y-%m-%d %H:%M"`). |
| `date_column_suffix` | `--date-column-suffix` / `LARK_MCP_DATE_COLUMN_SUFFIX` | `""` | Suffix for the formatted date column (`""` produces `<col>` alongside `<col>_ms`; `"_local"` produces `<col>_local`). Leading `_` is added automatically; `"_ms"` is reserved. |

### Optional distinct-value tracking (`special_columns`)

By default, no domain-specific column heuristics are enabled (`special_columns: {}`). To surface distinct values for specific field categories in `sync_meta.special_values`, `list_tables`, and `describe_table` hints (for example, to warn an LLM about mixed currencies, units, or statuses before summing), configure `special_columns` with case-insensitive glob patterns:

```json
{
  "defaults": {
    "display_tz": "UTC+7",
    "date_format": "%d/%m/%Y",
    "date_column_suffix": "_local",
    "special_columns": {
      "currency": ["currency", "* currency"],
      "uom": ["uom", "unit of measure", "* uom"]
    }
  },
  "tenants": {
    "example": {
      "app_id_env": "LARK_APP_ID",
      "app_secret_env": "LARK_APP_SECRET",
      "app_token_env": "LARK_APP_TOKEN",
      "bearer_token_env": "LARK_MCP_BEARER_TOKEN"
    }
  }
}
```

Precedence: per-tenant config > CLI flag / env var > `tenants.json` `"defaults"` > built-in defaults. A tenant can opt out of inherited `special_columns` by setting `"special_columns": {}`.

## Development

Run the unit and protocol test suite:

```bash
python3 -m unittest -v test_server.py
```

## License

MIT — see [LICENSE](LICENSE).

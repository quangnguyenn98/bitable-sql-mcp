# lark-bitable-mcp

A zero-dependency Python 3.12+ MCP server that syncs **Lark / Feishu Bitable** bases into read-only in-memory **SQLite** snapshots for fast SQL querying (`JOIN`, `GROUP BY`, `SUM`, filtering).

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

- **Zero dependencies**: Pure Python 3.12+ stdlib (`sqlite3`, `http.client`, `http.server`, `threading`).
- **Streamable HTTP MCP**: JSON-RPC 2.0 on `POST /mcp/<tenant>` with per-tenant Bearer auth (`hmac.compare_digest`).
- **Strict read-only safety**: Uses only Lark `GET` endpoints, `PRAGMA query_only = ON`, a custom SQLite authorizer, and `SQLITE_LIMIT_LENGTH`.
- **Smart background sync**: Stale-while-revalidate (SWR) refresh loop with `app.revision` checks, jitter, exponential backoff, and keep-alive HTTP pooling.
- **Lark & Feishu support**: Set `base_url` to `https://open.larksuite.com` (default) or `https://open.feishu.cn`.
- **4 MCP tools**: `list_tables`, `describe_table`, `query_sql`, `sync_base`.

## Quick start

1. Copy the example config and fill in your credentials:

```bash
cp tenants.example.json tenants.json
```

2. Run locally with Python 3.12+:

```bash
python3 server.py --config tenants.json --host 127.0.0.1 --port 8080
```

3. Or run with Docker:

```bash
docker build -t lark-bitable-mcp .
docker run --rm -p 8080:8080 -v "$PWD/tenants.json:/etc/lark-mcp/tenants.json:ro" lark-bitable-mcp
```

Health endpoints: `GET /healthz` (liveness) and `GET /readyz` (readiness).

## Development

Run the unit and protocol test suite:

```bash
python3 -m unittest -v test_server.py
```

## License

MIT — see [LICENSE](LICENSE).

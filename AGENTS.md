# AGENTS.md

## Repo shape
- Single-file server: `server.py` (stdlib-only, Python 3.11+) and single test suite: `test_server.py`.
- No `pyproject.toml`, requirements, lint/typecheck config, or build step. Keep `server.py` zero-dependency; do not add third-party imports.
- Entrypoint: `python3 server.py --config tenants.json --host 127.0.0.1 --port 8080`.
- Docker image copies only `server.py` and expects config at `/etc/lark-mcp/tenants.json`.

## Commands
- Full test suite (what CI runs, ~20s): `python3 -m unittest -v test_server.py`
- Focused test: `python3 -m unittest -v test_server.TestInternalExportEndpoint.test_successful_bulk_query_over_200_rows`
- This repo requires Python 3.11+ (`sqlite3.Connection.setlimit`); if local `python3` is older, invoke a 3.11+ interpreter explicitly.
- Tests use only local in-process mock Lark HTTP servers on ephemeral ports; no network or real credentials needed.

## Configuration rules
- `tenants.json` accepts a flat tenant map or `{"defaults": {...}, "tenants": {...}}`.
- Precedence is **per-tenant config > CLI flag/env > `defaults` > built-in defaults**. Note this means a tenant can override a CLI flag (e.g. explicit `"enable_export": false` beats `--enable-export`).
- Required credential fields support `<field>_env` indirection; secrets live in env, not committed config.
- `tenants.json` is gitignored; keep `tenants.example.json` in sync for new config keys.

## Security invariants
- Lark access is GET-only. SQLite snapshots are read-only via `PRAGMA query_only = ON` plus the strict authorizer allowlist (`SQLITE_SELECT`, `SQLITE_READ`, `SQLITE_FUNCTION`, `SQLITE_TRANSACTION`) and `DENIED_SQL_FUNCTIONS`.
- Do not broaden the SQL authorizer or allow writes/non-SELECT statements; tests explicitly assert writes, PRAGMA, `load_extension`, and recursive CTEs are rejected.
- Per-tenant HTTP auth must keep using `hmac.compare_digest` against the tenant's `bearer_token`.
- `POST /internal/export/<tenant>` is opt-in (`enable_export`, default false). When disabled or unknown tenant it must return HTTP 404, even with a valid bearer token. When enabled it uses the same auth and hard limits (`DEFAULT_EXPORT_MAX_ROWS=50000`, `DEFAULT_EXPORT_MAX_OUTPUT_BYTES=50 MiB`, `DEFAULT_EXPORT_QUERY_TIMEOUT_SECS=30.0`) independent of per-tenant MCP caps.

## Release / CI
- `.github/workflows/ci.yml` runs tests on Python 3.12.
- `.github/workflows/release.yml` triggers on `v*` tags (and manual dispatch), gates publishing on tests, and pushes multi-arch (`linux/amd64,linux/arm64`) images to `ghcr.io/quangnguyenn98/bitable-sql-mcp` with semver tags and digest reporting. Do not push tags or trigger releases without user confirmation.

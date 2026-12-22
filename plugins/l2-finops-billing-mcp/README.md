# L2 FinOps Billing MCP Connector (`l2-finops-billing-mcp`)

Reference Layer-2 (`l2_oci_mcp`) external MCP connector stub for Intermind v1.1.

## Files

- `plugin.manifest.json` — Target production manifest conforming to `contracts/mcp/plugin.schema.json` (`apiVersion: intermind.local/v1`, `tier: l2_oci_mcp`, SPIFFE ID under `spiffe://intermind.local/`, Biscuit operation scope `["read"]`).
- `server.py` — Stdlib-only Python HTTP/JSON-RPC 2.0 **development stub** exposing the simulated read-only `finops.cloud_cost_summary` tool and `/healthz` endpoint.

## Dev HTTP Stub vs. Production mTLS

- **Development (`server.py`)**: Binds to `127.0.0.1` over plain HTTP and requires `Authorization: Bearer <token>` matched against `INTERMIND_PLUGIN_AUTH_SECRET` (fail-closed unless `--dev-ephemeral-secret` is explicitly passed). Enforces a 64 KiB body limit, strict `Content-Length` parsing, socket timeouts, `Origin` rejection, strict `YYYY-MM` period validation, and `additionalProperties: false`. All cost data is **simulated**.
- **Production**: Do **not** expose `server.py` directly. Deploy behind a reverse proxy or service mesh sidecar terminating TLS + SPIFFE mTLS (`spiffe://intermind.local/plugins/l2-finops-billing-mcp`) and enforcing Biscuit `read`-only authorization.

## Local Run

```bash
export INTERMIND_PLUGIN_AUTH_SECRET="replace-with-random-secret"
python server.py --host 127.0.0.1 --port 8091
```

Or for throwaway local dev:

```bash
python server.py --host 127.0.0.1 --port 8091 --dev-ephemeral-secret
```

## Example Requests

Health check:

```bash
curl http://127.0.0.1:8091/healthz
```

List tools:

```bash
curl -X POST http://127.0.0.1:8091/mcp \
  -H "Authorization: Bearer $INTERMIND_PLUGIN_AUTH_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Call `finops.cloud_cost_summary`:

```bash
curl -X POST http://127.0.0.1:8091/mcp \
  -H "Authorization: Bearer $INTERMIND_PLUGIN_AUTH_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"finops.cloud_cost_summary","arguments":{"period":"2026-12","workspace_id":"ws_prod_01","currency":"USD"}}}'
```

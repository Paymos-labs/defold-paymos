# Paymos for Defold (`defold-paymos`)

Zero-dependency **Lua 5.1 / LuaJIT 2.1** library for integrating [Paymos](https://paymos.io) custodial crypto payments into [Defold](https://defold.com) games, HTML5 builds, and headless dedicated game servers.

Works across **all 6 Defold platforms** (**iOS, Android, macOS, Windows, Linux, and HTML5**) with zero native C/C++ extensions and zero third-party Lua dependencies.

- Documentation: [Paymos Overview](https://paymos.io/docs/overview) · [Server SDKs](https://paymos.io/docs/server-sdks) · [Webhooks](https://paymos.io/docs/webhooks) · [Webhook Verification](https://paymos.io/docs/webhooks/verify) · [Supported Currencies](https://paymos.io/docs/supported-currencies) · [Testing & Sandbox](https://paymos.io/docs/testing) · [Error Codes](https://paymos.io/docs/errors/codes)
- Pricing: [paymos.io/pricing](https://paymos.io/pricing) — **1.0%** standard incoming processing fee (down to **0.3%** on request for high-volume merchants), **0% Paymos withdrawal commission** (disclosed subsidised network fee only), self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- Single canonical API host for both Production (`pk_live_*` / `rk_live_*` paired with `sk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*` paired with `sk_test_*`): `https://api.paymos.io`

---

## Installation in Defold

Add the library release ZIP URL to `game.project` under `[project] -> dependencies`:

```ini
[project]
dependencies#0 = https://github.com/Paymos-labs/defold-paymos/archive/refs/tags/v1.0.0.zip
```

Then choose **Project -> Fetch Libraries** in the Defold Editor. Defold mounts the `paymos/` folder directly from `[library] include_dirs = paymos`.

In Defold scripts, load the facade module with:

```lua
local paymos = require("paymos.init")
```

(In standalone Lua 5.1 / LuaJIT backends, `require("paymos")` also resolves `paymos/init.lua`.)

---

## Security Architecture: Game Client vs. Headless Server

**Never embed Paymos API keys or signing secrets (`pk_*`, `rk_*`, `sk_*`, `whsec_*`) inside shipped Defold client bundles.**

`defold-paymos` enforces a strict architectural split:

1. **Client-Safe Game Integration (`paymos.new_public_client()`)** — holds zero secrets and is safe for iOS, Android, macOS, Windows, Linux, and HTML5 game clients:
   - Calls `GET https://api.paymos.io/v1/time` **unsigned** (no `Authorization` or `X-Request-Timestamp` headers) and strictly validates `{"server_time": <int64>}` bounds.
   - **HTML5 CORS note:** `https://api.paymos.io` is a server-to-server API and intentionally sends no browser CORS headers. Native Defold targets (iOS, Android, macOS, Windows, Linux) can call `get_server_time()` directly; HTML5 browser builds should proxy server time and checkout creation through your game backend and use `open_checkout_url()` / `validate_checkout_url()` directly on the client.
   - Validates Hosted Checkout URLs strictly against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
   - Opens validated checkout URLs via Defold's `sys.open_url(url, { target = "_blank" })`.
2. **Trusted Headless Server / Editor Sandbox (`paymos.new_server_client()`)** — intended strictly for trusted headless Defold servers, backend Lua services, or Editor sandbox testing (`pk_test_*` / `rk_test_*` paired with `sk_test_*`):
   - Unconditionally blocks live credentials (`pk_live_*`, `rk_live_*`, `sk_live_*`) on **HTML5**, **Android**, and **iPhone OS** builds even if `headless_server = true`, and requires `headless_server = true` on non-debug desktop/server release bundles.
   - Requires exact lowercase canonical prefixes (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*` paired with `sk_live_*` or `sk_test_*` in the matching environment).
   - Enforces payment key (`pk_*`) vs. payout key (`rk_*`) role separation and blocks live keys on `/v1/sandbox/...` routes.
   - Implements all 25 Merchant API v1 routes over Defold's async `http.request` (with `ignore_cache = true`, or an injected `transport` function for offline unit tests).

---

## Quick Start

### 1. Game Client (Client-Safe Hosted Checkout Launch)

Your game server creates a Paymos invoice and sends the resulting `payment_url` to the Defold client. The client validates the URL and opens it in the player's browser:

```lua
local paymos = require("paymos.init")

function init(self)
    self.paymos = assert(paymos.new_public_client())

    -- Optional unsigned clock-skew check on native targets (iOS/Android/Desktop).
    -- On HTML5 builds, proxy server time through your backend (api.paymos.io sends no CORS headers).
    if sys.get_sys_info().system_name ~= "HTML5" then
        self.paymos:get_server_time(function(res, err)
            if err then
                print(paymos.format_problem_details(err))
                return
            end
            print("Paymos server_time:", res.server_time, "skew:", res.skew_seconds)
        end)
    end
end

function open_checkout_from_backend(self, payment_url)
    local ok, result_or_err = self.paymos:open_checkout_url(payment_url, { target = "_blank" })
    if not ok then
        print("Rejected checkout URL:", result_or_err.detail)
    end
end
```

### 2. Headless Dedicated Server / Backend (Signed Merchant API v1)

Both payment keys (`pk_live_*` / `pk_test_*`) and payout keys (`rk_live_*` / `rk_test_*`) pair with `sk_live_*` / `sk_test_*` secrets of the same environment:

```lua
local paymos = require("paymos.init")

local server = assert(paymos.new_server_client({
    api_key = os.getenv("PAYMOS_API_KEY"),       -- pk_test_* / pk_live_* (or rk_* for payouts/balances)
    api_secret = os.getenv("PAYMOS_API_SECRET"), -- sk_test_* / sk_live_*
    headless_server = true,
}))

server:create_invoice({
    project_id = "prj_1",
    amount = "9.99",
    currency = "USD",
    external_order_id = "match-pass-42",
    products = {
        { title = "Season Pass", quantity = 1, unit_amount = "9.99" },
    },
}, function(invoice, err)
    if err then
        print(paymos.format_problem_details(err))
        return
    end
    -- Send ONLY invoice.payment_url to the Defold game client
    print("Created invoice:", invoice.invoice_id, invoice.payment_url)
end)
```

For continuous feeds such as `read_payment_channel_deposits`, pass `stop_on_empty = true` to `paymos.collect_pages` and store the returned 3rd callback argument (`last_cursor`) for your next poll:

```lua
paymos.collect_pages(function(cursor, cb)
    server:read_payment_channel_deposits({ cursor = cursor, limit = 50 }, cb)
end, { initial_cursor = saved_cursor, stop_on_empty = true }, function(deposits, err, next_cursor)
    if err then
        print(paymos.format_problem_details(err))
        return
    end
    saved_cursor = next_cursor
end)
```

### 3. Constant-Time Webhook Verification (Backend)

```lua
local paymos = require("paymos.init")

local event, info = paymos.verify_and_parse_webhook({
    raw_body = raw_http_body,
    signature_header = headers["x-webhook-signature"],
    secret = os.getenv("PAYMOS_WEBHOOK_SECRET"), -- or { old_secret, new_secret } during rotation
    tolerance_seconds = 300,
    -- strict_event_types = true, -- opt in to reject future/unknown event_type strings
})

if not event then
    print("Webhook rejected:", info.reason, info.detail)
    return
end

if event.event_type == "invoice.paid" or event.event_type == "invoice.paid_over" then
    -- Grant entitlement idempotently using event.event_id / event.data.invoice_id
end
```

---

## Platform Catalog Highlights (`paymos/catalog.lua`)

- **4 stablecoins** (2 invoice decimal places): `USDT`, `USDC`, `USD1`, `DAI`
- **1 gold-backed asset** (6 invoice decimal places, kept strictly separate from stablecoins): `XAUT`
- **13 mainnet invoice deposit networks**: `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
- **11 mainnet Payment Channel & withdrawal networks**: all invoice deposit networks except invoice-deposit-only `NEAR` and `SUI`
- **45 ISO 4217 fiat currencies** with exact minor-unit precision (`0` decimals: `JPY`, `KRW`, `VND`, `CLP`; `3` decimals: `BHD`, `KWD`; `2` decimals: remaining 39 currencies)
- **9 `InvoiceStatus` values**, **18 canonical webhook events**, and **25 Merchant API v1 routes**
- **Custodial ledger model**: unified double-entry merchant balances per asset with no cards, no fiat/bank off-ramps, and no forced conversion

---

## Module Layout

| File | Responsibility |
| --- | --- |
| `game.project` | Defold library declaration (`[library] include_dirs = paymos`) |
| `paymos/init.lua` | Main facade re-exporting all modules and convenience helpers |
| `paymos/catalog.lua` | Assets, 13 invoice deposit / 11 Payment Channel & withdrawal networks, 45 fiats, statuses, 18 events, 25 routes, Hosted Checkout URL allowlist |
| `paymos/crypto.lua` | Pure Lua 5.1 / LuaJIT SHA-256, HMAC-SHA256, Base64, constant-time equality, UTF-8 validator |
| `paymos/json.lua` | Zero-dependency strict RFC 8259 JSON encoder and depth-guarded decoder |
| `paymos/signer.lua` | Canonical Merchant API v1 HMAC-SHA256 request signer & RFC 3986 sorted query builder |
| `paymos/webhook.lua` | Strict `X-Webhook-Signature` parser & constant-time verifier with rotation and replay window |
| `paymos/problem.lua` | Strict RFC 9457 `ProblemDetails` parser/formatter + linear-time secret redaction before truncation |
| `paymos/client.lua` | Defold `http.request` async client adapter (`new_public` vs. `new_server`) & keyset pagination |

---

## Running Tests

The standalone test suite exercises all **20/20 cross-SDK conformance vectors** (`tests/fixtures/contract.json`), unit tests, and mock `http.request` / `sys.open_url` scenarios on both Defold Lua runtimes:

```bash
# Desktop / mobile runtime (LuaJIT 2.1, uses `bit` acceleration)
luajit tests/run_tests.lua

# HTML5 runtime (Lua 5.1, pure-arithmetic 32-bit SHA-256)
lua5.1 tests/run_tests.lua
```

---

## License

MIT — see [LICENSE](LICENSE). Maintained by Paymos Labs (`support@paymos.io`).

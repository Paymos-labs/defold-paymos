# Changelog

All notable changes to `defold-paymos` are documented in this file.

## [1.0.0] - 2026-12-19

### Added
- Zero-dependency Defold library (`include_dirs = paymos`) compatible with both **LuaJIT 2.1** (iOS, Android, macOS, Windows, Linux) and **Lua 5.1** (HTML5).
- `paymos/crypto.lua`: Pure-Lua FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, constant-time string comparison, and strict RFC 3629 UTF-8 validation with LuaJIT `bit` acceleration and pure-arithmetic 32-bit fallback.
- `paymos/json.lua`: Strict zero-dependency RFC 8259 JSON encoder (locale-safe decimal formatting) and depth-guarded decoder.
- `paymos/signer.lua`: Canonical Paymos Merchant API v1 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`), strict lowercase prefix validation (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*` paired with `sk_live_*` / `sk_test_*`), RFC 3986 sorted query encoding, and empty-body `""` hashing.
- `paymos/webhook.lua`: Strict `X-Webhook-Signature` parser (`t > 0`) and constant-time verifier with multi-`v1=` header rotation, multi-secret rotation, replay window enforcement, mandatory payload size cap, and forward-compatible envelope validation (`strict_event_types = true` opt-in).
- `paymos/catalog.lua`: Canonical platform catalog covering 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) and gold-backed `XAUT` (6dp), 13 invoice deposit networks / 11 Payment Channel and withdrawal networks (`NEAR` and `SUI` invoice deposit-only), 45 ISO 4217 fiat currencies with exact minor units, 9 `InvoiceStatus` values, 18 webhook events, 25 Merchant API v1 routes, and strict Hosted Checkout URL allowlist validation.
- `paymos/problem.lua`: Strict RFC 9457 `ProblemDetails` parser and formatter (validating `400..599` status bounds) with percent-encoding-aware linear-time secret redaction applied before truncation without splitting `[REDACTED]`.
- `paymos/client.lua`: Defold-native `http.request` async client (`ignore_cache = true`) with strict separation between client-safe `new_public` (unsigned `GET /v1/time`, Hosted Checkout URL validation, `sys.open_url`) and trusted headless server `new_server` (all 25 Merchant API v1 routes, unconditional mobile/HTML5 live-key blocks, key-role guardrails, contract retry policy, and keyset pagination with `stop_on_empty` support for continuous feeds).
- Defold Asset Portal metadata (`asset-portal-entry.json`) and 900×600 WebP assets (`assets/paymos-thumb.webp`, `assets/paymos-hero.webp`).
- Complete standalone test suite (`tests/run_tests.lua`) verifying all 20/20 cross-SDK conformance vectors under both LuaJIT 2.1 and Lua 5.1.

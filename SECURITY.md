# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `defold-paymos`, please report it privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- Library version and Defold target platform (iOS, Android, macOS, Windows, Linux, or HTML5)
- Minimal reproduction steps
- Potential security impact

We acknowledge security reports within 2 business days and coordinate disclosure with the reporter.

## Game Client Security Guardrails

- **Never embed Paymos API keys or secrets (`pk_*`, `rk_*`, `sk_*`, `whsec_*`) in shipped Defold game clients** (mobile, desktop, or HTML5 bundles).
- In player-facing Defold scripts, use **`paymos.new_public_client()`** only:
  - Call `GET /v1/time` unsigned on native targets for clock-skew diagnostics (HTML5 builds should proxy server time through your backend since `api.paymos.io` intentionally omits browser CORS headers).
  - Have your trusted game backend create invoices via Paymos Merchant API v1 and return only the `payment_url`.
  - Validate the returned `payment_url` against `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}` before launching it with `sys.open_url`.
- Use **`paymos.new_server_client()`** and **`paymos.verify_and_parse_webhook()`** strictly on trusted headless game servers, backend services, or local Editor sandbox sessions (`pk_test_*` / `rk_test_*` paired with `sk_test_*`). Live credentials (`pk_live_*`, `rk_live_*`, `sk_live_*`) are unconditionally blocked on HTML5, Android, and iPhone OS targets.
- Never verify Paymos webhooks inside untrusted game clients; fulfill in-game entitlements only after your backend verifies `X-Webhook-Signature` over the raw HTTP request body bytes.

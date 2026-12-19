-- Paymos Defold Game Engine Library Facade.
-- Zero-dependency Lua 5.1 / LuaJIT 2.1 SDK for Defold (iOS, Android, macOS, Windows, Linux, HTML5).
--
-- In Defold Engine scripts:
--   local paymos = require("paymos.init")
-- In standard Lua 5.1 / LuaJIT:
--   local paymos = require("paymos")

local catalog = require("paymos.catalog")
local crypto = require("paymos.crypto")
local json = require("paymos.json")
local signer = require("paymos.signer")
local webhook = require("paymos.webhook")
local problem = require("paymos.problem")
local client = require("paymos.client")

local M = {
    _VERSION = catalog._VERSION,
    catalog = catalog,
    crypto = crypto,
    json = json,
    signer = signer,
    webhook = webhook,
    problem = problem,
    client = client,
}

-- Client constructors
M.new_public_client = client.new_public
M.new_server_client = client.new_server
M.collect_pages = client.collect_pages

-- Request signing
M.sign_request = signer.sign_request
M.build_canonical_query = signer.build_canonical_query
M.build_string_to_sign = signer.build_string_to_sign
M.rfc3986_encode = signer.rfc3986_encode
M.encode_path_segment = signer.encode_path_segment

-- Webhook verification
M.verify_webhook = webhook.verify
M.verify_and_parse_webhook = webhook.verify_and_parse
M.parse_webhook_signature_header = webhook.parse_header
M.build_webhook_signature_header = webhook.build_signature_header

-- Hosted Checkout URL helpers (client-safe)
M.validate_checkout_url = catalog.validate_checkout_url
M.build_checkout_url = catalog.build_checkout_url

function M.open_checkout_url(url, attrs, opts)
    local pub, err = client.new_public(opts)
    if not pub then
        return false, problem.build_client_error("invalid_options", 400, "Invalid Options", err)
    end
    return pub:open_checkout_url(url, attrs)
end

-- RFC 9457 ProblemDetails & redaction
M.parse_problem_details = problem.parse
M.format_problem_details = problem.format
M.redact_secrets = problem.redact_secrets
M.redact_and_truncate = problem.redact_and_truncate

return M

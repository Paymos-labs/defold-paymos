-- Canonical Paymos platform catalog and Hosted Checkout URL validator for Defold.
-- Zero-dependency Lua 5.1 / LuaJIT 2.1 module covering all Defold platforms
-- (iOS, Android, macOS, Windows, Linux, HTML5).

local type = type
local ipairs = ipairs
local pairs = pairs
local tonumber = tonumber
local byte = string.byte
local char = string.char
local sub = string.sub
local find = string.find
local match = string.match
local gmatch = string.gmatch
local gsub = string.gsub

local MAX_DECODE_PASSES = 5

-- Locale-independent pure ASCII lowercase conversion (immune to C locale quirks).
local function ascii_lower(str)
    if type(str) ~= "string" or #str == 0 then
        return str
    end
    return (gsub(str, "[A-Z]", function(c)
        return char(byte(c) + 32)
    end))
end

local _M = {
    _VERSION = "1.0.0",

    -- Single canonical Paymos API host for both Production (pk_live_ / rk_live_)
    -- and Sandbox (pk_test_ / rk_test_) credentials.
    BASE_URL = "https://api.paymos.io",
    DASHBOARD_URL = "https://app.paymos.io",
    CHECKOUT_HOST = "checkout.paymos.io",
    SHORT_CHECKOUT_HOST = "pay.paymos.io",
    USER_AGENT = "paymos-defold/1.0.0",

    -- Canonical wire headers & RFC 9457 error type base.
    AUTH_SCHEME = "HMAC-SHA256",
    TIMESTAMP_HEADER = "X-Request-Timestamp",
    WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature",
    PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#",

    -- Retry & pagination contract defaults.
    DEFAULT_MAX_RETRIES = 2,
    DEFAULT_BASE_DELAY_MS = 150,
    DEFAULT_MAX_PAGES = 100,

    -- Product summary metadata.
    PRICING = {
        standard_processing_fee_percent = "1.0%",
        high_volume_processing_fee_floor = "0.3% on request",
        withdrawal_commission = "0% Paymos withdrawal commission (disclosed subsidised network fee only)",
        custody_model = "Custodial crypto payment processor with unified double-entry merchant balances per asset",
        onboarding = "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up",
    },
}

-- Canonical HTTP status to SDK error category mapping.
_M.ERROR_CATEGORIES = {
    [400] = "validation",
    [401] = "authentication",
    [403] = "permission",
    [404] = "not_found",
    [409] = "conflict",
    [410] = "gone",
    [429] = "rate_limit",
    [500] = "server",
    [503] = "unavailable",
}

-- 4 supported stablecoins (2 invoice decimal places).
-- Gold-backed XAUT is intentionally tracked separately.
_M.STABLECOINS = {
    "USDT",
    "USDC",
    "USD1",
    "DAI",
}

-- 1 supported gold-backed asset (6 invoice decimal places).
_M.GOLD_BACKED_ASSETS = {
    "XAUT",
}

-- All 5 supported crypto assets with strict separation of kind and decimals.
_M.CRYPTO_ASSETS = {
    { code = "USDT", name = "Tether USD", kind = "stablecoin", decimals = 2 },
    { code = "USDC", name = "USD Coin", kind = "stablecoin", decimals = 2 },
    { code = "USD1", name = "World Liberty Financial USD", kind = "stablecoin", decimals = 2 },
    { code = "DAI", name = "Dai", kind = "stablecoin", decimals = 2 },
    { code = "XAUT", name = "Tether Gold", kind = "gold_backed", decimals = 6 },
}

-- All 13 mainnet networks supported for invoice deposits.
-- NEAR and SUI are invoice deposit-only (11 networks support Payment Channels and withdrawals).
_M.DEPOSIT_NETWORKS = {
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
}

-- All 11 mainnet networks supported for Payment Channels (NEAR and SUI are excluded).
_M.PAYMENT_CHANNEL_NETWORKS = {
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
}

-- All 11 mainnet networks supported for withdrawals (NEAR and SUI are invoice deposit-only).
_M.WITHDRAWAL_NETWORKS = {
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
}

-- Networks supported for invoice deposits only (not supported for Payment Channels or withdrawals).
_M.DEPOSIT_ONLY_NETWORKS = {
    "NEAR",
    "SUI",
}

_M.NETWORK_DETAILS = {
    { code = "TRC20", name = "Tron", deposit = true, payment_channel = true, withdrawal = true, address_group = "tron" },
    { code = "ERC20", name = "Ethereum", deposit = true, payment_channel = true, withdrawal = true, address_group = "evm" },
    { code = "BEP20", name = "BNB Smart Chain", deposit = true, payment_channel = true, withdrawal = true, address_group = "evm" },
    { code = "POLYGON", name = "Polygon", deposit = true, payment_channel = true, withdrawal = true, address_group = "evm" },
    { code = "ARBITRUM", name = "Arbitrum", deposit = true, payment_channel = true, withdrawal = true, address_group = "evm" },
    { code = "OPTIMISM", name = "Optimism", deposit = true, payment_channel = true, withdrawal = true, address_group = "evm" },
    { code = "BASE", name = "Base", deposit = true, payment_channel = true, withdrawal = true, address_group = "evm" },
    { code = "TON", name = "TON", deposit = true, payment_channel = true, withdrawal = true, address_group = "ton" },
    { code = "AVAX", name = "Avalanche", deposit = true, payment_channel = true, withdrawal = true, address_group = "evm" },
    { code = "SOL", name = "Solana", deposit = true, payment_channel = true, withdrawal = true, address_group = "solana" },
    { code = "NEAR", name = "NEAR", deposit = true, payment_channel = false, withdrawal = false, address_group = "near" },
    { code = "SUI", name = "Sui", deposit = true, payment_channel = false, withdrawal = false, address_group = "sui" },
    { code = "PLASMA", name = "Plasma", deposit = true, payment_channel = true, withdrawal = true, address_group = "evm" },
}

-- Exact 45 ISO 4217 fiat currency codes supported for Paymos invoice pricing.
_M.FIAT_CURRENCIES = {
    "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD", "JPY", "PLN",
    "CZK", "DKK", "SEK", "NOK", "HUF", "RUB", "UAH", "GEL", "CNY",
    "HKD", "KRW", "INR", "IDR", "MYR", "PHP", "THB", "VND", "PKR",
    "SGD", "BRL", "MXN", "ARS", "CLP", "TRY", "AED", "ILS", "NGN",
    "ZAR", "BDT", "BHD", "BMD", "KWD", "LKR", "MMK", "SAR", "TWD",
}

-- Exact ISO 4217 minor units for all 45 supported fiat currencies.
-- 0dp: JPY, KRW, VND, CLP (4)
-- 3dp: BHD, KWD (2)
-- 2dp: remaining 39 currencies
_M.FIAT_MINOR_UNITS = {
    JPY = 0, KRW = 0, VND = 0, CLP = 0,
    BHD = 3, KWD = 3,
    USD = 2, EUR = 2, GBP = 2, CHF = 2, CAD = 2, AUD = 2, NZD = 2,
    PLN = 2, CZK = 2, DKK = 2, SEK = 2, NOK = 2, HUF = 2,
    RUB = 2, UAH = 2, GEL = 2,
    CNY = 2, HKD = 2, INR = 2, IDR = 2, MYR = 2, PHP = 2, THB = 2, PKR = 2, SGD = 2,
    BRL = 2, MXN = 2, ARS = 2,
    TRY = 2, AED = 2, ILS = 2, NGN = 2, ZAR = 2,
    BDT = 2, BMD = 2, LKR = 2, MMK = 2, SAR = 2, TWD = 2,
}

-- All 9 canonical InvoiceStatus values.
_M.INVOICE_STATUSES = {
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
}

_M.INVOICE_STATUS_DETAILS = {
    { status = "awaiting_client", final = false, description = "Invoice created; buyer has not yet locked asset and network" },
    { status = "awaiting_payment", final = false, description = "Asset and network selected; awaiting incoming on-chain transfer" },
    { status = "confirming", final = false, description = "Incoming transfer detected on-chain; awaiting confirmations" },
    { status = "underpaid_waiting", final = false, description = "Partial transfer received; waiting for remainder before expiry" },
    { status = "paid", final = true, description = "Expected amount settled within configured tolerance" },
    { status = "paid_over", final = true, description = "Settled above expected amount; full net amount credited" },
    { status = "underpaid", final = true, description = "Expired with confirmed amount below tolerance" },
    { status = "expired", final = true, description = "Invoice deadline elapsed without full settlement" },
    { status = "cancelled", final = true, description = "Cancelled by merchant before payment confirmation" },
}

-- Withdrawal and refund statuses (7).
_M.WITHDRAWAL_STATUSES = {
    "created",
    "pending_review",
    "signed",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
}

-- Payment Channel and deposit statuses.
_M.PAYMENT_CHANNEL_STATUSES = {
    "active",
    "blocked",
    "provisioning",
}

_M.PAYMENT_CHANNEL_DEPOSIT_STATUSES = {
    "confirming",
    "reorged",
    "confirmed",
}

-- All 18 canonical Paymos webhook event types (9 invoice + 6 withdrawal + 3 payment_channel).
_M.INVOICE_WEBHOOK_EVENTS = {
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
}

_M.WITHDRAWAL_WEBHOOK_EVENTS = {
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
}

_M.PAYMENT_CHANNEL_WEBHOOK_EVENTS = {
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.reorged",
    "payment_channel.deposit.confirmed",
}

_M.WEBHOOK_EVENTS = {}
for _, ev in ipairs(_M.INVOICE_WEBHOOK_EVENTS) do
    _M.WEBHOOK_EVENTS[#_M.WEBHOOK_EVENTS + 1] = ev
end
for _, ev in ipairs(_M.WITHDRAWAL_WEBHOOK_EVENTS) do
    _M.WEBHOOK_EVENTS[#_M.WEBHOOK_EVENTS + 1] = ev
end
for _, ev in ipairs(_M.PAYMENT_CHANNEL_WEBHOOK_EVENTS) do
    _M.WEBHOOK_EVENTS[#_M.WEBHOOK_EVENTS + 1] = ev
end

-- Canonical Merchant API v1 routes on https://api.paymos.io (25 routes matching SDK contract).
_M.API_ROUTES = {
    { method = "GET", path = "/v1/time", auth = "none" },
    { method = "POST", path = "/v1/invoices", auth = "payment" },
    { method = "GET", path = "/v1/invoices/{id}", auth = "payment" },
    { method = "GET", path = "/v1/invoices", auth = "payment" },
    { method = "POST", path = "/v1/invoices/{id}/cancel", auth = "payment" },
    { method = "POST", path = "/v1/invoices/{id}/confirm-payment", auth = "payment" },
    { method = "POST", path = "/v1/sandbox/invoices/{id}/simulate-payment", auth = "payment" },
    { method = "POST", path = "/v1/withdrawals", auth = "payout" },
    { method = "GET", path = "/v1/withdrawals/{id}", auth = "payout" },
    { method = "GET", path = "/v1/withdrawals", auth = "payout" },
    { method = "POST", path = "/v1/withdrawals/{id}/cancel", auth = "payout" },
    { method = "POST", path = "/v1/sandbox/withdrawals/{id}/simulate-completion", auth = "payout" },
    { method = "POST", path = "/v1/refunds", auth = "payment" },
    { method = "GET", path = "/v1/refunds", auth = "payment" },
    { method = "GET", path = "/v1/refunds/{id}", auth = "payment" },
    { method = "POST", path = "/v1/sandbox/refunds/{id}/simulate", auth = "payment" },
    { method = "GET", path = "/v1/balances", auth = "payout" },
    { method = "POST", path = "/v1/payment-channels", auth = "payment" },
    { method = "GET", path = "/v1/payment-channels/{id}", auth = "payment" },
    { method = "GET", path = "/v1/payment-channels", auth = "payment" },
    { method = "POST", path = "/v1/payment-channels/{id}/block", auth = "payment" },
    { method = "POST", path = "/v1/payment-channels/{id}/unblock", auth = "payment" },
    { method = "POST", path = "/v1/sandbox/payment-channels/{id}/simulate-deposit", auth = "payment" },
    { method = "GET", path = "/v1/payment-channel-deposits", auth = "payment" },
    { method = "GET", path = "/v1/payment-channel-deposits/{id}", auth = "payment" },
}

-- Private lookup tables (tamper-isolated from external mutations).
local function make_set(list)
    local set = {}
    for i = 1, #list do
        set[list[i]] = true
    end
    return set
end

local ERROR_CATEGORY_MAP = {}
for code, category in pairs(_M.ERROR_CATEGORIES) do
    ERROR_CATEGORY_MAP[code] = category
end

local STABLECOIN_SET = make_set(_M.STABLECOINS)
local GOLD_BACKED_SET = make_set(_M.GOLD_BACKED_ASSETS)
local ASSET_DECIMALS = {
    USDT = 2,
    USDC = 2,
    USD1 = 2,
    DAI = 2,
    XAUT = 6,
}
local DEPOSIT_NETWORK_SET = make_set(_M.DEPOSIT_NETWORKS)
local PAYMENT_CHANNEL_NETWORK_SET = make_set(_M.PAYMENT_CHANNEL_NETWORKS)
local WITHDRAWAL_NETWORK_SET = make_set(_M.WITHDRAWAL_NETWORKS)
local DEPOSIT_ONLY_NETWORK_SET = make_set(_M.DEPOSIT_ONLY_NETWORKS)
local FIAT_DECIMALS = {}
for code, dp in pairs(_M.FIAT_MINOR_UNITS) do
    FIAT_DECIMALS[code] = dp
end
local INVOICE_STATUS_SET = make_set(_M.INVOICE_STATUSES)
local FINAL_INVOICE_STATUS_SET = {}
for _, item in ipairs(_M.INVOICE_STATUS_DETAILS) do
    if item.final then
        FINAL_INVOICE_STATUS_SET[item.status] = true
    end
end
local WEBHOOK_EVENT_SET = make_set(_M.WEBHOOK_EVENTS)

function _M.is_stablecoin(code)
    return type(code) == "string" and STABLECOIN_SET[code] == true
end

function _M.is_gold_backed_asset(code)
    return type(code) == "string" and GOLD_BACKED_SET[code] == true
end

function _M.is_crypto_asset(code)
    return type(code) == "string" and ASSET_DECIMALS[code] ~= nil
end

function _M.get_asset_decimals(code)
    if type(code) ~= "string" then
        return nil
    end
    return ASSET_DECIMALS[code]
end

function _M.is_fiat_currency(code)
    return type(code) == "string" and FIAT_DECIMALS[code] ~= nil
end

function _M.get_fiat_decimals(code)
    if type(code) ~= "string" then
        return nil
    end
    return FIAT_DECIMALS[code]
end

function _M.is_supported_invoice_currency(code)
    return _M.is_crypto_asset(code) or _M.is_fiat_currency(code)
end

function _M.is_deposit_network(code)
    return type(code) == "string" and DEPOSIT_NETWORK_SET[code] == true
end

function _M.is_payment_channel_network(code)
    return type(code) == "string" and PAYMENT_CHANNEL_NETWORK_SET[code] == true
end

function _M.is_withdrawal_network(code)
    return type(code) == "string" and WITHDRAWAL_NETWORK_SET[code] == true
end

function _M.is_deposit_only_network(code)
    return type(code) == "string" and DEPOSIT_ONLY_NETWORK_SET[code] == true
end

function _M.is_invoice_status(status)
    return type(status) == "string" and INVOICE_STATUS_SET[status] == true
end

function _M.is_final_invoice_status(status)
    return type(status) == "string" and FINAL_INVOICE_STATUS_SET[status] == true
end

function _M.is_webhook_event(event_type)
    return type(event_type) == "string" and WEBHOOK_EVENT_SET[event_type] == true
end

function _M.error_category_for_status(status)
    if type(status) ~= "number" then
        return "unknown"
    end
    if ERROR_CATEGORY_MAP[status] then
        return ERROR_CATEGORY_MAP[status]
    end
    if status >= 500 then
        return "server"
    end
    if status >= 400 then
        return "client"
    end
    return "unknown"
end

-- ---------------------------------------------------------------------------
-- Strict HTTPS URL & Hosted Checkout URL allowlist validation
-- ---------------------------------------------------------------------------

local SECRET_URL_PATTERNS = {
    "sk_live_",
    "sk_test_",
    "whsec_",
    "rk_live_",
    "rk_test_",
    "rs_live_",
    "rs_test_",
}

local function has_control_chars(str)
    for i = 1, #str do
        local b = byte(str, i)
        if b < 0x20 or b == 0x7F then
            return true
        end
    end
    return false
end

local function has_percent_encoded_control(str)
    for hex in gmatch(str, "%%([0-9A-Fa-f][0-9A-Fa-f])") do
        local code = tonumber(hex, 16)
        if code ~= nil and (code <= 0x1F or code == 0x7F) then
            return true
        end
    end
    return false
end

local function percent_decode_once(str)
    return (gsub(str, "%%([0-9A-Fa-f][0-9A-Fa-f])", function(hex)
        return char(tonumber(hex, 16))
    end))
end

local function contains_secret_in_url(lower_str)
    for i = 1, #SECRET_URL_PATTERNS do
        if find(lower_str, SECRET_URL_PATTERNS[i], 1, true) then
            return true
        end
    end
    return false
end

function _M.contains_secret_prefix(str)
    if type(str) ~= "string" or #str == 0 then
        return false
    end
    return contains_secret_in_url(ascii_lower(str))
end

local function parse_strict_https_url(url)
    if type(url) ~= "string" or #url == 0 then
        return nil, "URL must be a non-empty string."
    end
    if #url > 2048 then
        return nil, "URL exceeds 2048 characters."
    end

    for i = 1, #url do
        local b = byte(url, i)
        if b <= 0x20 or b >= 0x7F or b == 0x5C or b == 0x3C or b == 0x3E
            or b == 0x22 or b == 0x27 or b == 0x60
        then
            return nil, "URL contains disallowed characters, whitespace, or non-ASCII bytes."
        end
    end

    if sub(url, 1, 8) ~= "https://" then
        return nil, "URL must use the https:// scheme."
    end

    local rest = sub(url, 9)
    local sep_pos = find(rest, "[/?#]")
    local authority, remainder
    if sep_pos then
        authority = sub(rest, 1, sep_pos - 1)
        remainder = sub(rest, sep_pos)
    else
        authority = rest
        remainder = ""
    end

    if #authority == 0 then
        return nil, "URL host is empty."
    end
    if find(authority, "@", 1, true) then
        return nil, "Embedded credentials (@) are not allowed in URLs."
    end
    if find(authority, ":", 1, true) or find(authority, "[", 1, true) or find(authority, "]", 1, true) then
        return nil, "Custom ports and IPv6 literals are not allowed."
    end

    local host = ascii_lower(authority)
    if #host > 253 or sub(host, 1, 1) == "." or sub(host, -1) == "." or find(host, "..", 1, true) then
        return nil, "Malformed hostname."
    end

    local all_numeric = true
    for label in gmatch(host .. ".", "([^.]+)%.") do
        if #label < 1 or #label > 63 then
            return nil, "Malformed hostname label."
        end
        if not (match(label, "^[a-z0-9]$") or match(label, "^[a-z0-9][a-z0-9-]*[a-z0-9]$")) then
            return nil, "Hostname contains invalid characters."
        end
        if not match(label, "^[0-9]+$") then
            all_numeric = false
        end
    end
    if all_numeric then
        return nil, "IP literal hosts are not allowed."
    end

    -- Bounded fixpoint percent-decoding to block control-char or secret smuggling.
    local cur = url
    for _ = 1, MAX_DECODE_PASSES do
        if has_percent_encoded_control(cur) or has_control_chars(cur) then
            return nil, "Percent-encoded control characters are not allowed in URLs."
        end
        if contains_secret_in_url(ascii_lower(cur)) then
            return nil, "URL must not contain Paymos secret, payout, or webhook keys."
        end
        local next_val = percent_decode_once(cur)
        if next_val == cur then
            break
        end
        cur = next_val
    end

    if has_percent_encoded_control(cur) or has_control_chars(cur) then
        return nil, "Percent-encoded control characters are not allowed in URLs."
    end
    if contains_secret_in_url(ascii_lower(cur)) then
        return nil, "URL must not contain Paymos secret, payout, or webhook keys."
    end
    if percent_decode_once(cur) ~= cur then
        return nil, "Excessive nested percent-encoding is not allowed in URLs."
    end

    local path_part = remainder
    local query_part = ""
    if find(path_part, "#", 1, true) then
        return nil, "URL fragments (#) are not allowed."
    end
    local q_pos = find(path_part, "?", 1, true)
    if q_pos then
        query_part = sub(path_part, q_pos)
        path_part = sub(path_part, 1, q_pos - 1)
    end

    return {
        url = "https://" .. host .. path_part .. query_part,
        host = host,
        path = path_part,
        query = query_part,
    }
end

-- Validates the canonical Paymos Merchant API base URL (strictly https://api.paymos.io).
function _M.validate_api_base_url(url)
    local parsed, err = parse_strict_https_url(url)
    if not parsed then
        return false, err
    end
    if parsed.host ~= "api.paymos.io" then
        return false, "Paymos Merchant API host must be https://api.paymos.io (both Production and Sandbox share this host)."
    end
    if parsed.path ~= "" and parsed.path ~= "/" then
        return false, "API base URL must not include a path suffix."
    end
    if parsed.query ~= "" then
        return false, "API base URL must not include a query string."
    end
    return true, _M.BASE_URL
end

-- Validates a Paymos Hosted Checkout URL strictly against the canonical allowlist:
--   https://checkout.paymos.io/invoice/{invoice_id}
--   https://pay.paymos.io/i/{invoice_id}
-- Rejects query strings, fragments, non-HTTPS schemes, credentials, ports, and arbitrary hosts.
function _M.validate_checkout_url(url)
    local parsed, err = parse_strict_https_url(url)
    if not parsed then
        return false, err
    end

    if parsed.query ~= "" then
        return false, "Hosted Checkout URL must not include a query string."
    end

    local invoice_id
    if parsed.host == _M.CHECKOUT_HOST then
        invoice_id = match(parsed.path, "^/invoice/([A-Za-z0-9_-]+)$")
    elseif parsed.host == _M.SHORT_CHECKOUT_HOST then
        invoice_id = match(parsed.path, "^/i/([A-Za-z0-9_-]+)$")
    else
        return false, "Hosted Checkout host must be checkout.paymos.io or pay.paymos.io."
    end

    if not invoice_id or #invoice_id < 4 or #invoice_id > 128 then
        return false, "Hosted Checkout path must match /invoice/{invoice_id} on checkout.paymos.io or /i/{invoice_id} on pay.paymos.io."
    end

    return true, {
        url = parsed.url,
        host = parsed.host,
        path = parsed.path,
        invoice_id = invoice_id,
    }
end

-- Builds a validated Paymos Hosted Checkout URL for an invoice identifier.
function _M.build_checkout_url(invoice_id, short)
    if type(invoice_id) ~= "string" or not match(invoice_id, "^[A-Za-z0-9_-]+$") or #invoice_id < 4 or #invoice_id > 128 then
        return nil, "invoice_id must be 4-128 ASCII letters, digits, underscores, or hyphens."
    end
    if contains_secret_in_url(ascii_lower(invoice_id)) then
        return nil, "invoice_id must not contain Paymos secret key prefixes."
    end
    if short then
        return "https://" .. _M.SHORT_CHECKOUT_HOST .. "/i/" .. invoice_id
    end
    return "https://" .. _M.CHECKOUT_HOST .. "/invoice/" .. invoice_id
end

return _M

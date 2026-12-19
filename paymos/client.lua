-- Defold-native asynchronous Paymos Merchant API v1 client and client-safe game helper.
--
-- SECURITY ARCHITECTURE (Client-Safe Guardrail):
--   1. `client.new_public(opts)` is safe for shipped Defold game clients (iOS, Android,
--      HTML5, Windows, macOS, Linux). It accepts ZERO API keys/secrets and exposes only:
--      - unsigned `GET /v1/time` clock check (`get_server_time`)
--      - strict Hosted Checkout URL validation (`validate_checkout_url`, `build_checkout_url`)
--      - allowlisted browser launch via Defold `sys.open_url` (`open_checkout_url`, `open_invoice_checkout`)
--   2. `client.new_server(opts)` is strictly for trusted headless Defold dedicated servers,
--      backend Lua runtimes, and Editor sandbox testing (`pk_test_*` / `rk_test_*`).
--      NEVER embed live Paymos keys or secrets in client game bundles.

local catalog = require("paymos.catalog")
local crypto = require("paymos.crypto")
local json = require("paymos.json")
local problem = require("paymos.problem")
local signer = require("paymos.signer")

local type = type
local pairs = pairs
local ipairs = ipairs
local pcall = pcall
local rawget = rawget
local setmetatable = setmetatable
local tonumber = tonumber
local tostring = tostring
local floor = math.floor
local find = string.find
local match = string.match
local sub = string.sub
local os_time = os.time

local DEFAULT_TIMEOUT_SECONDS = 15
local MIN_TIMEOUT_SECONDS = 1
local MAX_TIMEOUT_SECONDS = 120
local MAX_RETRY_DELAY_MS = 3600000
local MIN_SERVER_TIME_SECONDS = 1
local MAX_SERVER_TIME_SECONDS = 4102444800 -- 2100-01-01T00:00:00Z

local SAFE_METHODS = {
    GET = true,
    HEAD = true,
    OPTIONS = true,
}

local VALID_INVOICE_SIMULATE_STAGES = {
    paid = true,
    overpaid = true,
    underpay = true,
    cancel = true,
    paid_late = true,
}

local VALID_DEPOSIT_SIMULATE_STAGES = {
    confirming = true,
    reorged = true,
    confirmed = true,
}

local VALID_REFUND_MODES = {
    full = true,
    overpayment = true,
}

local VALID_REFUND_SIMULATE_STATUSES = {
    completed = true,
    failed = true,
    cancelled = true,
}

local FORBIDDEN_REFUND_FIELDS = {
    "amount",
    "currency",
    "network",
    "destination_address",
    "address",
    "parts",
}

local ALLOWED_OPEN_URL_TARGETS = {
    _self = true,
    _blank = true,
    _parent = true,
    _top = true,
}

-- Platforms where live Paymos credentials must NEVER run (even with headless_server = true).
local BLOCKED_LIVE_CLIENT_PLATFORMS = {
    ["HTML5"] = true,
    ["Android"] = true,
    ["iPhone OS"] = true,
}

local _M = {
    _VERSION = catalog._VERSION,
    DEFAULT_TIMEOUT_SECONDS = DEFAULT_TIMEOUT_SECONDS,
    MIN_SERVER_TIME_SECONDS = MIN_SERVER_TIME_SECONDS,
    MAX_SERVER_TIME_SECONDS = MAX_SERVER_TIME_SECONDS,
}

-- ---------------------------------------------------------------------------
-- Defold runtime adapters (http.request, timer.delay, sys.open_url)
-- ---------------------------------------------------------------------------

local function default_defold_transport(req, respond)
    local http_g = rawget(_G, "http")
    if type(http_g) ~= "table" or type(http_g.request) ~= "function" then
        respond({
            status = 0,
            response = "",
            headers = {},
            error = "Defold http.request is not available in this runtime; pass opts.transport.",
        })
        return
    end
    local options = {
        timeout = req.timeout,
        ignore_cache = true,
    }
    -- Pass "" for empty-body POST (ensures Content-Length: 0 in dmHttpClient) and nil for GET/HEAD/OPTIONS.
    local post_data
    if SAFE_METHODS[req.method] then
        post_data = nil
    else
        post_data = type(req.body) == "string" and req.body or ""
    end
    http_g.request(req.url, req.method, function(_self, _id, response)
        if type(response) ~= "table" then
            respond({
                status = 0,
                response = "",
                headers = {},
                error = "Defold http.request returned an empty response.",
            })
            return
        end
        respond(response)
    end, req.headers, post_data, options)
end

local function default_delay(delay_ms, fn)
    local timer_g = rawget(_G, "timer")
    if type(timer_g) == "table" and type(timer_g.delay) == "function" then
        timer_g.delay((delay_ms or 0) / 1000, false, function()
            fn()
        end)
        return
    end
    fn()
end

local function default_open_url(url, attrs, sys_override)
    local sys_g = sys_override or rawget(_G, "sys")
    if type(sys_g) ~= "table" or type(sys_g.open_url) ~= "function" then
        return false, "Defold sys.open_url is not available in this runtime."
    end
    local ok, opened
    if attrs ~= nil then
        ok, opened = pcall(sys_g.open_url, url, attrs)
    else
        ok, opened = pcall(sys_g.open_url, url)
    end
    if not ok then
        return false, "Failed to invoke sys.open_url."
    end
    if not opened then
        return false, "Platform declined to open Hosted Checkout URL."
    end
    return true, nil
end

local function trim_non_empty(val)
    if type(val) ~= "string" then
        return nil
    end
    local trimmed = match(val, "^%s*(.-)%s*$")
    if not trimmed or #trimmed == 0 then
        return nil
    end
    return trimmed
end

-- Matches canonical non-negative decimal: \A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z
local function is_non_negative_decimal_string(val)
    if type(val) ~= "string" or #val == 0 or #val > 40 then
        return false
    end
    local int_part, frac_part = match(val, "^([0-9]+)%.([0-9]+)$")
    if int_part then
        if #frac_part < 1 or #frac_part > 18 then
            return false
        end
    else
        if not match(val, "^[0-9]+$") then
            return false
        end
        int_part = val
    end
    if int_part == "0" then
        return true
    end
    if #int_part > 20 or sub(int_part, 1, 1) == "0" then
        return false
    end
    return true
end

local function is_valid_decimal_string(val)
    return is_non_negative_decimal_string(val) and find(val, "[1-9]") ~= nil
end

local function get_header_case_insensitive(headers, target_lower)
    if type(headers) ~= "table" then
        return nil
    end
    for k, v in pairs(headers) do
        if type(k) == "string" and crypto.to_ascii_lower(k) == target_lower then
            return v
        end
    end
    return nil
end

local function parse_retry_after_ms(headers)
    local raw = get_header_case_insensitive(headers, "retry-after")
    if type(raw) ~= "string" then
        return nil
    end
    local trimmed = trim_non_empty(raw)
    if not trimmed or not match(trimmed, "^[0-9]+$") then
        return nil
    end
    local sec = tonumber(trimmed)
    if not sec then
        return nil
    end
    if sec <= 0 then
        return 0
    end
    local ms = sec * 1000
    if ms > MAX_RETRY_DELAY_MS then
        return MAX_RETRY_DELAY_MS
    end
    return ms
end

local function compute_backoff_ms(base_delay_ms, attempt)
    if base_delay_ms <= 0 then
        return 0
    end
    local capped = attempt < 0 and 0 or (attempt > 20 and 20 or attempt)
    local ms = base_delay_ms * (2 ^ capped)
    if ms > MAX_RETRY_DELAY_MS then
        return MAX_RETRY_DELAY_MS
    end
    return floor(ms)
end

local function should_retry_status(upper_method, status)
    if status == 429 then
        return SAFE_METHODS[upper_method] == true or upper_method == "POST"
    end
    if status >= 500 and status <= 599 then
        return SAFE_METHODS[upper_method] == true
    end
    return false
end

local function validate_common_options(opts)
    if opts ~= nil and type(opts) ~= "table" then
        return nil, "Client options must be a table."
    end
    opts = opts or {}

    local base_url = catalog.BASE_URL
    if opts.base_url ~= nil then
        local ok_url, norm_or_err = catalog.validate_api_base_url(opts.base_url)
        if not ok_url then
            return nil, norm_or_err
        end
        base_url = norm_or_err
    end

    local timeout = opts.timeout or DEFAULT_TIMEOUT_SECONDS
    if type(timeout) ~= "number" or timeout ~= timeout or timeout < MIN_TIMEOUT_SECONDS or timeout > MAX_TIMEOUT_SECONDS then
        return nil, "timeout must be a number between 1 and 120 seconds."
    end

    local max_retries = opts.max_retries
    if max_retries == nil then
        max_retries = catalog.DEFAULT_MAX_RETRIES
    end
    if type(max_retries) ~= "number" or floor(max_retries) ~= max_retries or max_retries < 0 or max_retries > 10 then
        return nil, "max_retries must be an integer between 0 and 10."
    end

    local base_delay_ms = opts.base_delay_ms
    if base_delay_ms == nil then
        base_delay_ms = catalog.DEFAULT_BASE_DELAY_MS
    end
    if type(base_delay_ms) ~= "number" or floor(base_delay_ms) ~= base_delay_ms or base_delay_ms < 0 or base_delay_ms > 60000 then
        return nil, "base_delay_ms must be an integer between 0 and 60000."
    end

    local user_agent = catalog.USER_AGENT
    if opts.user_agent ~= nil then
        local trimmed_ua = trim_non_empty(opts.user_agent)
        if not trimmed_ua or crypto.has_control_chars(trimmed_ua) or #trimmed_ua > 256 then
            return nil, "user_agent must be a printable string up to 256 characters."
        end
        user_agent = trimmed_ua
    end

    if opts.transport ~= nil and type(opts.transport) ~= "function" then
        return nil, "transport must be a function."
    end
    if opts.clock ~= nil and type(opts.clock) ~= "function" then
        return nil, "clock must be a function."
    end
    if opts.delay_fn ~= nil and type(opts.delay_fn) ~= "function" then
        return nil, "delay_fn must be a function."
    end
    if opts.open_url ~= nil and type(opts.open_url) ~= "function" then
        return nil, "open_url must be a function."
    end

    return {
        base_url = base_url,
        timeout = timeout,
        max_retries = max_retries,
        base_delay_ms = base_delay_ms,
        user_agent = user_agent,
        transport = opts.transport or default_defold_transport,
        clock = opts.clock or os_time,
        delay_fn = opts.delay_fn or default_delay,
        open_url = opts.open_url,
        sys_module = opts.sys_module,
    }
end

-- ---------------------------------------------------------------------------
-- Core async HTTP request engine (handles unsigned /v1/time & signed v1 routes)
-- ---------------------------------------------------------------------------

local function send_raw_request(cfg, opts, callback)
    local upper_method = crypto.to_ascii_upper(opts.method)
    local path = opts.path
    local query = opts.query or ""
    local body = opts.body or ""
    local unsigned = opts.unsigned == true
    local extra_secrets = cfg._extra_secrets

    local full_url = cfg.base_url .. path .. query

    local function dispatch_attempt(attempt)
        local headers = {
            ["Accept"] = "application/json",
            ["User-Agent"] = cfg.user_agent,
        }
        if #body > 0 then
            headers["Content-Type"] = "application/json"
        end

        if not unsigned then
            local ts = cfg.clock()
            local signed, serr = signer.sign_request({
                api_key = cfg._api_key,
                api_secret = cfg._api_secret,
                timestamp = ts,
                method = upper_method,
                path = path,
                query = query,
                body = body,
            })
            if not signed then
                callback(nil, problem.build_client_error(
                    "signing_failed",
                    0,
                    "Signing Error",
                    serr or "Failed to sign Paymos API request.",
                    nil,
                    nil,
                    extra_secrets
                ))
                return
            end
            headers["Authorization"] = signed.headers["Authorization"]
            headers["X-Request-Timestamp"] = signed.headers["X-Request-Timestamp"]
        end

        cfg.transport({
            url = full_url,
            method = upper_method,
            headers = headers,
            body = body,
            timeout = cfg.timeout,
        }, function(response)
            local status = type(response) == "table" and tonumber(response.status) or 0
            local resp_body = type(response) == "table" and type(response.response) == "string" and response.response or ""
            local resp_headers = type(response) == "table" and type(response.headers) == "table" and response.headers or {}
            local transport_err = type(response) == "table" and type(response.error) == "string" and #response.error > 0 and response.error or nil

            -- Reject 3xx redirects immediately without retrying (prevents leaking signed headers).
            if status >= 300 and status <= 399 then
                callback(nil, problem.build_client_error(
                    "redirect_rejected",
                    status,
                    "Redirect Rejected",
                    "Paymos API client rejected HTTP 3xx redirect response.",
                    nil,
                    nil,
                    extra_secrets
                ))
                return
            end

            -- Transport failure: status <= 0, or unexpected transport error on a 2xx response.
            -- HTTP 4xx/5xx responses with a non-empty response.error still fall through to ProblemDetails parsing.
            if status <= 0 or (status >= 200 and status < 300 and transport_err ~= nil) then
                if attempt < cfg.max_retries and SAFE_METHODS[upper_method] == true then
                    cfg.delay_fn(compute_backoff_ms(cfg.base_delay_ms, attempt), function()
                        dispatch_attempt(attempt + 1)
                    end)
                    return
                end
                local msg = transport_err or "HTTP transport failure."
                callback(nil, problem.build_client_error(
                    "transport_error",
                    0,
                    "Transport Error",
                    msg,
                    nil,
                    nil,
                    extra_secrets
                ))
                return
            end

            -- Retryable HTTP status (429 for safe + POST; 5xx for safe methods only).
            if attempt < cfg.max_retries and should_retry_status(upper_method, status) then
                local retry_after_ms = parse_retry_after_ms(resp_headers)
                local delay_ms = retry_after_ms ~= nil and retry_after_ms or compute_backoff_ms(cfg.base_delay_ms, attempt)
                cfg.delay_fn(delay_ms, function()
                    dispatch_attempt(attempt + 1)
                end)
                return
            end

            if status < 200 or status >= 300 then
                local parsed_problem = problem.parse(resp_body, status, extra_secrets)
                parsed_problem.retry_after_ms = parse_retry_after_ms(resp_headers)
                callback(nil, parsed_problem)
                return
            end

            if #resp_body == 0 then
                callback(nil, problem.build_client_error(
                    "empty_response",
                    status,
                    "Empty Response",
                    "Paymos API returned an empty response body.",
                    nil,
                    nil,
                    extra_secrets
                ))
                return
            end

            callback({
                status = status,
                body = resp_body,
                headers = resp_headers,
            }, nil)
        end)
    end

    dispatch_attempt(0)
end

local function send_json_object(cfg, opts, callback)
    send_raw_request(cfg, opts, function(res, err)
        if err then
            callback(nil, err)
            return
        end
        local decoded, jerr = json.decode(res.body)
        if not decoded or not json.is_object(decoded) then
            callback(nil, problem.build_client_error(
                "invalid_response",
                res.status,
                "Invalid JSON Response",
                "Paymos API returned invalid JSON object: " .. tostring(jerr or "root must be an object"),
                nil,
                nil,
                cfg._extra_secrets
            ))
            return
        end
        callback(decoded, nil)
    end)
end

local function execute_get_server_time(cfg, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    -- GET /v1/time is .AllowAnonymous() — ALWAYS called unsigned (zero Authorization / X-Request-Timestamp).
    send_json_object(cfg, {
        method = "GET",
        path = "/v1/time",
        query = "",
        body = "",
        unsigned = true,
    }, function(decoded, err)
        if err then
            callback(nil, err)
            return
        end
        local server_time = decoded.server_time
        if not crypto.is_non_neg_safe_int(server_time)
            or server_time < MIN_SERVER_TIME_SECONDS
            or server_time > MAX_SERVER_TIME_SECONDS
        then
            callback(nil, problem.build_client_error(
                "invalid_server_time",
                200,
                "Invalid Server Time",
                "GET /v1/time response must contain integer 'server_time' within valid Unix timestamp bounds.",
                "server_time",
                nil,
                cfg._extra_secrets
            ))
            return
        end
        local local_time = cfg.clock()
        local skew_seconds = type(local_time) == "number" and (local_time - server_time) or 0
        callback({
            server_time = server_time,
            local_time = local_time,
            skew_seconds = skew_seconds,
        }, nil)
    end)
    return true
end

local function execute_open_checkout_url(cfg, url, attrs)
    local ok_url, parsed_or_err = catalog.validate_checkout_url(url)
    if not ok_url then
        return false, problem.build_client_error(
            "invalid_checkout_url",
            400,
            "Invalid Checkout URL",
            tostring(parsed_or_err),
            "url",
            nil,
            cfg._extra_secrets
        )
    end

    local safe_attrs = nil
    if attrs ~= nil then
        if type(attrs) ~= "table" then
            return false, problem.build_client_error(
                "invalid_open_url_attributes",
                400,
                "Invalid Attributes",
                "open_url attributes must be a table or nil.",
                "attributes",
                nil,
                cfg._extra_secrets
            )
        end
        if attrs.target ~= nil then
            if type(attrs.target) ~= "string" or not ALLOWED_OPEN_URL_TARGETS[attrs.target] then
                return false, problem.build_client_error(
                    "invalid_open_url_target",
                    400,
                    "Invalid Target",
                    "open_url target must be one of _self, _blank, _parent, or _top.",
                    "target",
                    nil,
                    cfg._extra_secrets
                )
            end
            safe_attrs = { target = attrs.target }
        end
    end

    local opened, open_err
    if cfg.open_url then
        local ok_call, res, err_msg = pcall(cfg.open_url, parsed_or_err.url, safe_attrs)
        if not ok_call then
            opened, open_err = false, "open_url callback failed."
        elseif res == false then
            opened, open_err = false, err_msg or "open_url declined to launch Hosted Checkout URL."
        else
            opened, open_err = true, nil
        end
    else
        opened, open_err = default_open_url(parsed_or_err.url, safe_attrs, cfg.sys_module)
    end

    if not opened then
        return false, problem.build_client_error(
            "open_url_failed",
            0,
            "Browser Launch Failed",
            open_err or "Failed to open Hosted Checkout URL.",
            nil,
            nil,
            cfg._extra_secrets
        )
    end

    return true, parsed_or_err
end

-- ---------------------------------------------------------------------------
-- 1. Public / Client-Safe Defold Client (ZERO secrets; safe in game clients)
-- ---------------------------------------------------------------------------

local PublicClient = {}
PublicClient.__index = PublicClient

function PublicClient:get_server_time(callback)
    return execute_get_server_time(self._cfg, callback)
end

function PublicClient:validate_checkout_url(url)
    return catalog.validate_checkout_url(url)
end

function PublicClient:build_checkout_url(invoice_id, short)
    return catalog.build_checkout_url(invoice_id, short)
end

function PublicClient:open_checkout_url(url, attrs)
    return execute_open_checkout_url(self._cfg, url, attrs)
end

function PublicClient:open_invoice_checkout(invoice_id, attrs, short)
    local url, err = catalog.build_checkout_url(invoice_id, short)
    if not url then
        return false, problem.build_client_error("invalid_invoice_id", 400, "Invalid Invoice ID", err, "invoice_id")
    end
    return execute_open_checkout_url(self._cfg, url, attrs)
end

function _M.new_public(opts)
    if type(opts) == "table" and (opts.api_key ~= nil or opts.api_secret ~= nil) then
        return nil, "Public game client must never receive api_key or api_secret; use paymos.client.new_server only on trusted headless servers."
    end
    local cfg, err = validate_common_options(opts)
    if not cfg then
        return nil, err
    end
    cfg._extra_secrets = {}
    return setmetatable({ _cfg = cfg, mode = "public" }, PublicClient), nil
end

-- ---------------------------------------------------------------------------
-- 2. Trusted Server / Headless Signed Client (NEVER embed secrets in clients)
-- ---------------------------------------------------------------------------

local ServerClient = {}
ServerClient.__index = ServerClient

local function check_key_role(self, required_role, is_sandbox, callback)
    if required_role == "payment" and self._key_info.role == "payout" then
        callback(nil, problem.build_client_error(
            "wrong_key_role",
            400,
            "Invalid Key Role",
            "This endpoint requires a payment API key (pk_live_* or pk_test_*), not a payout key (rk_*).",
            "api_key",
            nil,
            self._cfg._extra_secrets
        ))
        return false
    end
    if required_role == "payout" and self._key_info.role == "payment" then
        callback(nil, problem.build_client_error(
            "wrong_key_role",
            400,
            "Invalid Key Role",
            "This endpoint requires a payout API key (rk_live_* or rk_test_*), not a payment key (pk_*).",
            "api_key",
            nil,
            self._cfg._extra_secrets
        ))
        return false
    end
    if is_sandbox and self._key_info.is_live then
        callback(nil, problem.build_client_error(
            "sandbox_requires_test_key",
            400,
            "Sandbox Key Required",
            "Sandbox simulation endpoints require test credentials (pk_test_* or rk_test_*).",
            "api_key",
            nil,
            self._cfg._extra_secrets
        ))
        return false
    end
    return true
end

local function fail_validation(self, callback, code, detail, field)
    callback(nil, problem.build_client_error(code, 400, "Validation Error", detail, field, nil, self._cfg._extra_secrets))
    return true
end

local function validate_reason(reason)
    if type(reason) ~= "string" then
        return nil, "Cancellation reason must be a string containing 1 to 500 Unicode characters."
    end
    if not crypto.is_valid_utf8(reason) then
        return nil, "Cancellation reason must be valid UTF-8."
    end
    local trimmed = trim_non_empty(reason)
    local cp_len = crypto.utf8_len(reason)
    if not trimmed or cp_len < 1 or cp_len > 500 then
        return nil, "Cancellation reason must contain 1 to 500 non-whitespace Unicode characters."
    end
    return reason
end

function ServerClient:get_server_time(callback)
    return execute_get_server_time(self._cfg, callback)
end

function ServerClient:validate_checkout_url(url)
    return catalog.validate_checkout_url(url)
end

function ServerClient:build_checkout_url(invoice_id, short)
    return catalog.build_checkout_url(invoice_id, short)
end

function ServerClient:open_checkout_url(url, attrs)
    return execute_open_checkout_url(self._cfg, url, attrs)
end

function ServerClient:open_invoice_checkout(invoice_id, attrs, short)
    local url, err = catalog.build_checkout_url(invoice_id, short)
    if not url then
        return false, problem.build_client_error("invalid_invoice_id", 400, "Invalid Invoice ID", err, "invoice_id", nil, self._cfg._extra_secrets)
    end
    return execute_open_checkout_url(self._cfg, url, attrs)
end

-- Invoices ------------------------------------------------------------------

function ServerClient:create_invoice(params, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    if type(params) ~= "table" then
        return fail_validation(self, callback, "invalid_request", "create_invoice params must be a table.")
    end

    local project_id = trim_non_empty(params.project_id)
    if not project_id then
        return fail_validation(self, callback, "field_required", "project_id is required.", "project_id")
    end
    if not is_valid_decimal_string(params.amount) then
        return fail_validation(self, callback, "invalid_amount", "amount must be a positive decimal string.", "amount")
    end
    local currency = trim_non_empty(params.currency)
    if not currency then
        return fail_validation(self, callback, "field_required", "currency is required.", "currency")
    end
    local external_order_id = trim_non_empty(params.external_order_id)
    if not external_order_id then
        return fail_validation(self, callback, "field_required", "external_order_id is required.", "external_order_id")
    end

    -- Reject fiat + network combination cleanly (case-insensitive currency check).
    local upper_currency = crypto.to_ascii_upper(currency)
    local network = params.network
    if network ~= nil and network ~= json.NULL then
        network = trim_non_empty(network)
        if not network then
            return fail_validation(self, callback, "invalid_network", "network must be a non-empty string when provided.", "network")
        end
        if catalog.is_fiat_currency(upper_currency) then
            return fail_validation(self, callback, "fiat_network_forbidden", "network cannot be specified when currency is a fiat currency.", "network")
        end
        if not catalog.is_deposit_network(network) then
            return fail_validation(self, callback, "unsupported_network", "network must be one of the 13 supported Paymos deposit networks.", "network")
        end
    else
        network = nil
    end

    local payload = {
        project_id = project_id,
        amount = params.amount,
        currency = upper_currency,
        external_order_id = external_order_id,
    }

    if network ~= nil then
        payload.network = network
    end

    if params.customer_fee_percent ~= nil and params.customer_fee_percent ~= json.NULL then
        local cfp = params.customer_fee_percent
        if type(cfp) ~= "number" or floor(cfp) ~= cfp or cfp < 0 or cfp > 100 then
            return fail_validation(self, callback, "invalid_customer_fee_percent", "customer_fee_percent must be an integer between 0 and 100.", "customer_fee_percent")
        end
        payload.customer_fee_percent = cfp
    end

    if params.client_id ~= nil and params.client_id ~= json.NULL then
        local cid = trim_non_empty(params.client_id)
        if not cid then
            return fail_validation(self, callback, "invalid_client_id", "client_id must be a non-empty string when provided.", "client_id")
        end
        payload.client_id = cid
    end

    if params.products == json.NULL then
        payload.products = json.NULL
    elseif params.products ~= nil then
        if type(params.products) ~= "table" then
            return fail_validation(self, callback, "invalid_products", "products must be an array of 1 to 50 items or json.NULL.", "products")
        end
        -- Strictly verify contiguous 1..N integer keys (reject sparse arrays and non-integer keys).
        local count = 0
        local max_idx = 0
        for k in pairs(params.products) do
            if type(k) ~= "number" or k ~= k or k < 1 or k > crypto.MAX_SAFE_INTEGER or floor(k) ~= k then
                return fail_validation(self, callback, "invalid_products", "products must be a contiguous 1..N array.", "products")
            end
            count = count + 1
            if k > max_idx then
                max_idx = k
            end
        end
        if count < 1 or count > 50 or max_idx ~= count then
            return fail_validation(self, callback, "invalid_products", "products must be a contiguous array containing between 1 and 50 items.", "products")
        end
        local clean_products = json.array({})
        for i = 1, count do
            local item = params.products[i]
            if type(item) ~= "table" then
                return fail_validation(self, callback, "invalid_product_item", "Each product entry must be a table.", "products")
            end
            local title = trim_non_empty(item.title)
            if not title then
                return fail_validation(self, callback, "field_required", "Product title is required.", "products.title")
            end
            if type(item.quantity) ~= "number" or floor(item.quantity) ~= item.quantity or item.quantity < 1 then
                return fail_validation(self, callback, "invalid_quantity", "Product quantity must be an integer >= 1.", "products.quantity")
            end
            if not is_non_negative_decimal_string(item.unit_amount) then
                return fail_validation(self, callback, "invalid_unit_amount", "Product unit_amount must be a canonical non-negative decimal string.", "products.unit_amount")
            end
            local clean_item = {
                title = title,
                quantity = item.quantity,
                unit_amount = item.unit_amount,
            }
            if item.description ~= nil and item.description ~= json.NULL then
                if type(item.description) ~= "string" then
                    return fail_validation(self, callback, "invalid_description", "Product description must be a string.", "products.description")
                end
                clean_item.description = item.description
            end
            clean_products[i] = clean_item
        end
        payload.products = clean_products
    end

    local body, jerr = json.encode(payload)
    if not body then
        return fail_validation(self, callback, "json_encode_failed", jerr or "Failed to encode invoice payload.")
    end

    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/invoices",
        query = "",
        body = body,
    }, callback)
    return true
end

function ServerClient:get_invoice(invoice_id, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(invoice_id, "invoice_id")
    if not seg then
        return fail_validation(self, callback, "invalid_invoice_id", serr, "invoice_id")
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/invoices/" .. seg,
        query = "",
        body = "",
    }, callback)
    return true
end

function ServerClient:list_invoices(params, callback)
    if type(params) == "function" then
        callback = params
        params = nil
    end
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local query, qerr = signer.build_canonical_query(params)
    if not query then
        return fail_validation(self, callback, "invalid_query", qerr)
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/invoices",
        query = query,
        body = "",
    }, callback)
    return true
end

function ServerClient:cancel_invoice(invoice_id, reason, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(invoice_id, "invoice_id")
    if not seg then
        return fail_validation(self, callback, "invalid_invoice_id", serr, "invoice_id")
    end
    local valid_reason, rerr = validate_reason(reason)
    if not valid_reason then
        return fail_validation(self, callback, "invalid_reason", rerr, "reason")
    end
    local body, jerr = json.encode({ reason = valid_reason })
    if not body then
        return fail_validation(self, callback, "json_encode_failed", jerr)
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/invoices/" .. seg .. "/cancel",
        query = "",
        body = body,
    }, callback)
    return true
end

function ServerClient:confirm_invoice_payment(invoice_id, currency, network, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(invoice_id, "invoice_id")
    if not seg then
        return fail_validation(self, callback, "invalid_invoice_id", serr, "invoice_id")
    end
    local clean_currency = trim_non_empty(currency)
    if not clean_currency or not catalog.is_crypto_asset(clean_currency) then
        return fail_validation(self, callback, "invalid_currency", "currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).", "currency")
    end
    local clean_network = trim_non_empty(network)
    if not clean_network or not catalog.is_deposit_network(clean_network) then
        return fail_validation(self, callback, "invalid_network", "network must be one of the 13 supported Paymos deposit networks.", "network")
    end
    local body, jerr = json.encode({ currency = clean_currency, network = clean_network })
    if not body then
        return fail_validation(self, callback, "json_encode_failed", jerr)
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/invoices/" .. seg .. "/confirm-payment",
        query = "",
        body = body,
    }, callback)
    return true
end

function ServerClient:simulate_invoice_payment(invoice_id, stage, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", true, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(invoice_id, "invoice_id")
    if not seg then
        return fail_validation(self, callback, "invalid_invoice_id", serr, "invoice_id")
    end
    if type(stage) ~= "string" or not VALID_INVOICE_SIMULATE_STAGES[stage] then
        return fail_validation(self, callback, "invalid_stage", "stage must be paid, overpaid, underpay, cancel, or paid_late.", "stage")
    end
    local body = json.encode({ stage = stage })
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/sandbox/invoices/" .. seg .. "/simulate-payment",
        query = "",
        body = body,
    }, callback)
    return true
end

-- Payment Channels & Deposits -----------------------------------------------

function ServerClient:create_payment_channel(params, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    if type(params) ~= "table" then
        return fail_validation(self, callback, "invalid_request", "create_payment_channel params must be a table.")
    end
    for k in pairs(params) do
        if k ~= "project_id" and k ~= "external_id" then
            return fail_validation(self, callback, "unexpected_field", "POST /v1/payment-channels accepts ONLY project_id and external_id.", tostring(k))
        end
    end
    local project_id = trim_non_empty(params.project_id)
    if not project_id then
        return fail_validation(self, callback, "field_required", "project_id is required.", "project_id")
    end
    local external_id = trim_non_empty(params.external_id)
    if not external_id then
        return fail_validation(self, callback, "field_required", "external_id is required.", "external_id")
    end
    local body, jerr = json.encode({
        project_id = project_id,
        external_id = external_id,
    })
    if not body then
        return fail_validation(self, callback, "json_encode_failed", jerr)
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/payment-channels",
        query = "",
        body = body,
    }, callback)
    return true
end

function ServerClient:get_payment_channel(channel_id, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(channel_id, "channel_id")
    if not seg then
        return fail_validation(self, callback, "invalid_channel_id", serr, "channel_id")
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/payment-channels/" .. seg,
        query = "",
        body = "",
    }, callback)
    return true
end

function ServerClient:list_payment_channels(params, callback)
    if type(params) == "function" then
        callback = params
        params = nil
    end
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local query, qerr = signer.build_canonical_query(params)
    if not query then
        return fail_validation(self, callback, "invalid_query", qerr)
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/payment-channels",
        query = query,
        body = "",
    }, callback)
    return true
end

function ServerClient:block_payment_channel(channel_id, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(channel_id, "channel_id")
    if not seg then
        return fail_validation(self, callback, "invalid_channel_id", serr, "channel_id")
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/payment-channels/" .. seg .. "/block",
        query = "",
        body = "",
    }, callback)
    return true
end

function ServerClient:unblock_payment_channel(channel_id, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(channel_id, "channel_id")
    if not seg then
        return fail_validation(self, callback, "invalid_channel_id", serr, "channel_id")
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/payment-channels/" .. seg .. "/unblock",
        query = "",
        body = "",
    }, callback)
    return true
end

function ServerClient:simulate_payment_channel_deposit(channel_id, params, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", true, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(channel_id, "channel_id")
    if not seg then
        return fail_validation(self, callback, "invalid_channel_id", serr, "channel_id")
    end
    if type(params) ~= "table" then
        return fail_validation(self, callback, "invalid_request", "simulate_payment_channel_deposit params must be a table.")
    end
    if not is_valid_decimal_string(params.amount) then
        return fail_validation(self, callback, "invalid_amount", "amount must be a positive decimal string.", "amount")
    end
    local currency = trim_non_empty(params.currency)
    if not currency or not catalog.is_crypto_asset(currency) then
        return fail_validation(self, callback, "invalid_currency", "currency must be a supported Paymos crypto asset.", "currency")
    end
    local network = trim_non_empty(params.network)
    if not network or not catalog.is_payment_channel_network(network) then
        return fail_validation(self, callback, "unsupported_payment_channel_network", "network must be one of the 11 supported Paymos Payment Channel networks (NEAR and SUI are invoice deposit-only).", "network")
    end
    local payload = {
        amount = params.amount,
        currency = currency,
        network = network,
    }
    if params.stage ~= nil then
        if type(params.stage) ~= "string" or not VALID_DEPOSIT_SIMULATE_STAGES[params.stage] then
            return fail_validation(self, callback, "invalid_stage", "stage must be confirming, reorged, or confirmed.", "stage")
        end
        payload.stage = params.stage
    end
    local body, jerr = json.encode(payload)
    if not body then
        return fail_validation(self, callback, "json_encode_failed", jerr)
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/sandbox/payment-channels/" .. seg .. "/simulate-deposit",
        query = "",
        body = body,
    }, callback)
    return true
end

function ServerClient:read_payment_channel_deposits(params, callback)
    if type(params) == "function" then
        callback = params
        params = nil
    end
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local query, qerr = signer.build_canonical_query(params)
    if not query then
        return fail_validation(self, callback, "invalid_query", qerr)
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/payment-channel-deposits",
        query = query,
        body = "",
    }, callback)
    return true
end

function ServerClient:get_payment_channel_deposit(deposit_id, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(deposit_id, "deposit_id")
    if not seg then
        return fail_validation(self, callback, "invalid_deposit_id", serr, "deposit_id")
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/payment-channel-deposits/" .. seg,
        query = "",
        body = "",
    }, callback)
    return true
end

-- Refunds -------------------------------------------------------------------

function ServerClient:create_refund(params, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    if type(params) ~= "table" then
        return fail_validation(self, callback, "invalid_request", "create_refund params must be a table.")
    end
    for i = 1, #FORBIDDEN_REFUND_FIELDS do
        local f = FORBIDDEN_REFUND_FIELDS[i]
        if params[f] ~= nil then
            return fail_validation(self, callback, "forbidden_field", "POST /v1/refunds rejects field '" .. f .. "'; refund amount and destination are server-calculated.", f)
        end
    end
    local invoice_id = trim_non_empty(params.invoice_id)
    if not invoice_id then
        return fail_validation(self, callback, "field_required", "invoice_id is required.", "invoice_id")
    end
    if type(params.mode) ~= "string" or not VALID_REFUND_MODES[params.mode] then
        return fail_validation(self, callback, "invalid_mode", "mode must be 'full' or 'overpayment'.", "mode")
    end
    local external_order_id = trim_non_empty(params.external_order_id)
    if not external_order_id then
        return fail_validation(self, callback, "field_required", "external_order_id is required.", "external_order_id")
    end
    local body, jerr = json.encode({
        invoice_id = invoice_id,
        mode = params.mode,
        external_order_id = external_order_id,
    })
    if not body then
        return fail_validation(self, callback, "json_encode_failed", jerr)
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/refunds",
        query = "",
        body = body,
    }, callback)
    return true
end

function ServerClient:get_refund(refund_id, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(refund_id, "refund_id")
    if not seg then
        return fail_validation(self, callback, "invalid_refund_id", serr, "refund_id")
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/refunds/" .. seg,
        query = "",
        body = "",
    }, callback)
    return true
end

function ServerClient:list_refunds(params, callback)
    if type(params) == "function" then
        callback = params
        params = nil
    end
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", false, callback) then
        return true
    end
    local query, qerr = signer.build_canonical_query(params)
    if not query then
        return fail_validation(self, callback, "invalid_query", qerr)
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/refunds",
        query = query,
        body = "",
    }, callback)
    return true
end

function ServerClient:simulate_refund(refund_id, status, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payment", true, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(refund_id, "refund_id")
    if not seg then
        return fail_validation(self, callback, "invalid_refund_id", serr, "refund_id")
    end
    if type(status) ~= "string" or not VALID_REFUND_SIMULATE_STATUSES[status] then
        return fail_validation(self, callback, "invalid_status", "status must be 'completed', 'failed', or 'cancelled'.", "status")
    end
    local body = json.encode({ status = status })
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/sandbox/refunds/" .. seg .. "/simulate",
        query = "",
        body = body,
    }, callback)
    return true
end

-- Withdrawals & Balances (payout key rk_*) ----------------------------------

function ServerClient:create_withdrawal(params, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payout", false, callback) then
        return true
    end
    if type(params) ~= "table" then
        return fail_validation(self, callback, "invalid_request", "create_withdrawal params must be a table.")
    end
    local destination_address = trim_non_empty(params.destination_address)
    if not destination_address then
        return fail_validation(self, callback, "field_required", "destination_address is required.", "destination_address")
    end
    local network = trim_non_empty(params.network)
    if not network then
        return fail_validation(self, callback, "field_required", "network is required.", "network")
    end
    if catalog.is_deposit_only_network(network) then
        return fail_validation(self, callback, "deposit_only_network", network .. " is a deposit-only network and cannot be used for withdrawals.", "network")
    end
    if not catalog.is_withdrawal_network(network) then
        return fail_validation(self, callback, "unsupported_network", "network must be one of the 11 supported Paymos withdrawal networks.", "network")
    end
    local currency = trim_non_empty(params.currency)
    if not currency or not catalog.is_crypto_asset(currency) then
        return fail_validation(self, callback, "invalid_currency", "currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).", "currency")
    end
    if not is_valid_decimal_string(params.amount) then
        return fail_validation(self, callback, "invalid_amount", "amount must be a positive decimal string.", "amount")
    end
    local external_order_id = trim_non_empty(params.external_order_id)
    if not external_order_id then
        return fail_validation(self, callback, "field_required", "external_order_id is required.", "external_order_id")
    end

    local body, jerr = json.encode({
        destination_address = destination_address,
        network = network,
        currency = currency,
        amount = params.amount,
        external_order_id = external_order_id,
    })
    if not body then
        return fail_validation(self, callback, "json_encode_failed", jerr)
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/withdrawals",
        query = "",
        body = body,
    }, callback)
    return true
end

function ServerClient:get_withdrawal(withdrawal_id, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payout", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(withdrawal_id, "withdrawal_id")
    if not seg then
        return fail_validation(self, callback, "invalid_withdrawal_id", serr, "withdrawal_id")
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/withdrawals/" .. seg,
        query = "",
        body = "",
    }, callback)
    return true
end

function ServerClient:list_withdrawals(params, callback)
    if type(params) == "function" then
        callback = params
        params = nil
    end
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payout", false, callback) then
        return true
    end
    local query, qerr = signer.build_canonical_query(params)
    if not query then
        return fail_validation(self, callback, "invalid_query", qerr)
    end
    send_json_object(self._cfg, {
        method = "GET",
        path = "/v1/withdrawals",
        query = query,
        body = "",
    }, callback)
    return true
end

function ServerClient:cancel_withdrawal(withdrawal_id, reason, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payout", false, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(withdrawal_id, "withdrawal_id")
    if not seg then
        return fail_validation(self, callback, "invalid_withdrawal_id", serr, "withdrawal_id")
    end
    local valid_reason, rerr = validate_reason(reason)
    if not valid_reason then
        return fail_validation(self, callback, "invalid_reason", rerr, "reason")
    end
    local body, jerr = json.encode({ reason = valid_reason })
    if not body then
        return fail_validation(self, callback, "json_encode_failed", jerr)
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/withdrawals/" .. seg .. "/cancel",
        query = "",
        body = body,
    }, callback)
    return true
end

function ServerClient:simulate_withdrawal_completion(withdrawal_id, callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payout", true, callback) then
        return true
    end
    local seg, serr = signer.encode_path_segment(withdrawal_id, "withdrawal_id")
    if not seg then
        return fail_validation(self, callback, "invalid_withdrawal_id", serr, "withdrawal_id")
    end
    send_json_object(self._cfg, {
        method = "POST",
        path = "/v1/sandbox/withdrawals/" .. seg .. "/simulate-completion",
        query = "",
        body = "",
    }, callback)
    return true
end

function ServerClient:get_balances(callback)
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    if not check_key_role(self, "payout", false, callback) then
        return true
    end
    send_raw_request(self._cfg, {
        method = "GET",
        path = "/v1/balances",
        query = "",
        body = "",
    }, function(res, err)
        if err then
            callback(nil, err)
            return
        end
        local decoded, jerr = json.decode(res.body)
        if not decoded or not json.is_array(decoded) then
            callback(nil, problem.build_client_error(
                "invalid_response",
                res.status,
                "Invalid Balances Response",
                "GET /v1/balances must return a JSON array: " .. tostring(jerr or "root must be an array"),
                nil,
                nil,
                self._cfg._extra_secrets
            ))
            return
        end
        for i = 1, #decoded do
            local item = decoded[i]
            if not json.is_object(item) or type(item.currency) ~= "string" or type(item.available) ~= "string" then
                callback(nil, problem.build_client_error(
                    "invalid_response",
                    res.status,
                    "Invalid Balance Entry",
                    "Each GET /v1/balances entry must contain string fields 'currency' and 'available'.",
                    nil,
                    nil,
                    self._cfg._extra_secrets
                ))
                return
            end
        end
        callback(decoded, nil)
    end)
    return true
end

-- Keyset pagination helper (default max_pages=100, rejects repeated cursors).
-- For continuous feeds such as `read_payment_channel_deposits`, pass `stop_on_empty = true`
-- and persist the 3rd callback argument (`last_cursor`) to resume on the next poll.
function _M.collect_pages(fetch_page, opts, callback)
    if type(opts) == "function" then
        callback = opts
        opts = {}
    end
    if type(fetch_page) ~= "function" then
        return false, "fetch_page must be a function."
    end
    if type(callback) ~= "function" then
        return false, "callback must be a function."
    end
    opts = opts or {}
    local max_pages = opts.max_pages or catalog.DEFAULT_MAX_PAGES
    if type(max_pages) ~= "number" or floor(max_pages) ~= max_pages or max_pages < 1 then
        callback(nil, problem.build_client_error("invalid_max_pages", 400, "Validation Error", "max_pages must be a positive integer.", "max_pages"))
        return true
    end
    local stop_on_empty = opts.stop_on_empty == true

    local results = {}
    local seen_cursors = {}
    local current_cursor = opts.initial_cursor
    if type(current_cursor) == "string" and #current_cursor > 0 then
        seen_cursors[current_cursor] = true
    else
        current_cursor = nil
    end
    local last_cursor = current_cursor

    local page_count = 0
    local function step()
        if page_count >= max_pages then
            callback(results, nil, last_cursor)
            return
        end
        page_count = page_count + 1
        fetch_page(current_cursor, function(page, err)
            if err then
                callback(nil, err, last_cursor)
                return
            end
            if type(page) ~= "table" then
                callback(results, nil, last_cursor)
                return
            end
            local page_items_count = 0
            if type(page.items) == "table" then
                page_items_count = #page.items
                for i = 1, page_items_count do
                    results[#results + 1] = page.items[i]
                end
            end
            local next_cursor = page.next_cursor
            if next_cursor == nil or next_cursor == json.NULL or next_cursor == "" then
                callback(results, nil, nil)
                return
            end
            if type(next_cursor) ~= "string" then
                callback(nil, problem.build_client_error("invalid_cursor", 500, "Invalid Cursor", "Pagination next_cursor must be a string or null."), last_cursor)
                return
            end
            if seen_cursors[next_cursor] then
                callback(nil, problem.build_client_error("repeated_cursor", 500, "Repeated Cursor", "Paymos API returned the same pagination cursor twice."), last_cursor)
                return
            end
            seen_cursors[next_cursor] = true
            last_cursor = next_cursor
            if stop_on_empty and page_items_count == 0 then
                callback(results, nil, last_cursor)
                return
            end
            current_cursor = next_cursor
            step()
        end)
    end

    step()
    return true
end

local function check_client_bundle_guardrail(key_info, sec_info, opts)
    local is_live = key_info.is_live or sec_info.is_live
    if not is_live then
        return true
    end
    local sys_g = opts.sys_module or rawget(_G, "sys")
    if type(sys_g) ~= "table" then
        return true
    end
    if type(sys_g.get_sys_info) == "function" then
        local ok_info, sys_info = pcall(sys_g.get_sys_info)
        if ok_info and type(sys_info) == "table" and BLOCKED_LIVE_CLIENT_PLATFORMS[sys_info.system_name] then
            return false, "Live Paymos credentials must never be used on " .. tostring(sys_info.system_name) .. " client bundles; move signed API calls to a trusted backend server."
        end
    end
    if type(sys_g.get_engine_info) == "function" then
        local ok_eng, eng_info = pcall(sys_g.get_engine_info)
        if ok_eng and type(eng_info) == "table" and eng_info.is_debug == false and opts.headless_server ~= true then
            return false, "Live Paymos credentials in release Defold bundles require headless_server = true; never embed secrets in shipped game clients."
        end
    end
    return true
end

function _M.new_server(opts)
    if type(opts) ~= "table" then
        return nil, "new_server requires an options table with api_key and api_secret."
    end
    local ok_key, key_err = signer.validate_api_key(opts.api_key)
    if not ok_key then
        return nil, key_err
    end
    local ok_sec, sec_err = signer.validate_api_secret(opts.api_secret)
    if not ok_sec then
        return nil, sec_err
    end

    local key_info = signer.classify_api_key(opts.api_key)
    local sec_info = signer.classify_api_secret(opts.api_secret)
    if key_info.role == "unknown" or key_info.env == "unknown" or sec_info.env == "unknown" then
        return nil, "api_key and api_secret must use canonical lowercase Paymos prefixes (pk_live_*/pk_test_*/rk_live_*/rk_test_* with sk_live_*/sk_test_*)."
    end
    if key_info.env ~= sec_info.env then
        return nil, "api_key and api_secret environments do not match (live keys must pair with sk_live_*; test keys with sk_test_*)."
    end

    local ok_guard, guard_err = check_client_bundle_guardrail(key_info, sec_info, opts)
    if not ok_guard then
        return nil, guard_err
    end

    local cfg, err = validate_common_options(opts)
    if not cfg then
        return nil, err
    end
    cfg._api_key = opts.api_key
    cfg._api_secret = opts.api_secret
    cfg._extra_secrets = { opts.api_secret, opts.api_key }

    return setmetatable({
        _cfg = cfg,
        _key_info = key_info,
        _sec_info = sec_info,
        mode = "server",
    }, ServerClient), nil
end

return _M

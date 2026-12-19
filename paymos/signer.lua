-- Canonical Paymos Merchant API v1 request signer for Defold (Lua 5.1 / LuaJIT 2.1).
-- Implements RFC 3986 query encoding & sorting, empty-body "" hashing, and
-- Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256} with X-Request-Timestamp.

local catalog = require("paymos.catalog")
local crypto = require("paymos.crypto")

local byte = string.byte
local sub = string.sub
local format = string.format
local find = string.find
local match = string.match
local concat = table.concat
local sort = table.sort
local floor = math.floor
local huge = math.huge
local type = type
local pairs = pairs
local tonumber = tonumber
local tostring = tostring
local os_time = os.time

local MAX_SAFE_INTEGER = crypto.MAX_SAFE_INTEGER

local _M = {
    _VERSION = catalog._VERSION,
}

-- ---------------------------------------------------------------------------
-- RFC 3986 percent-encoding, path segments & canonical sorted query builder
-- ---------------------------------------------------------------------------

local RFC3986_HEX = {}
for i = 0, 255 do
    RFC3986_HEX[i] = format("%%%02X", i)
end

local function is_rfc3986_unreserved(b)
    return (b >= 0x41 and b <= 0x5A)
        or (b >= 0x61 and b <= 0x7A)
        or (b >= 0x30 and b <= 0x39)
        or b == 0x2D or b == 0x2E or b == 0x5F or b == 0x7E
end

function _M.rfc3986_encode(value)
    if type(value) ~= "string" then
        return nil, "URI component must be a string."
    end
    if not crypto.is_valid_utf8(value) then
        return nil, "URI component must be valid UTF-8."
    end
    local len = #value
    if len == 0 then
        return ""
    end
    local out = {}
    for i = 1, len do
        local b = byte(value, i)
        if is_rfc3986_unreserved(b) then
            out[i] = sub(value, i, i)
        else
            out[i] = RFC3986_HEX[b]
        end
    end
    return concat(out)
end

function _M.encode_path_segment(value, field_name)
    local label = type(field_name) == "string" and #field_name > 0 and field_name or "id"
    if type(value) ~= "string" or #value == 0 then
        return nil, label .. " must be a non-empty string."
    end
    if value == "." or value == ".." or crypto.has_control_chars(value) or find(value, "%s") then
        return nil, label .. " must be a valid path segment without whitespace or control characters."
    end
    if find(value, "[/\\%?#]") then
        return nil, label .. " must not contain '/', '\\', '?', or '#'."
    end
    return _M.rfc3986_encode(value)
end

local function is_scalar_query_value(v)
    local t = type(v)
    if t == "string" then
        return v ~= "", v
    elseif t == "number" then
        if v ~= v or v == huge or v == -huge then
            return false, nil
        end
        if crypto.is_safe_int(v) then
            return true, crypto.format_safe_int(v)
        end
        return true, tostring(v)
    elseif t == "boolean" then
        return true, v and "true" or "false"
    end
    return false, nil
end

function _M.build_canonical_query(params)
    if params == nil then
        return ""
    end
    if type(params) ~= "table" then
        return nil, "Query params must be a table."
    end

    local keys = {}
    for k in pairs(params) do
        if type(k) ~= "string" or #k == 0 then
            return nil, "Query param keys must be non-empty strings."
        end
        if crypto.has_control_chars(k) then
            return nil, "Query param keys must not contain control characters."
        end
        keys[#keys + 1] = k
    end

    if #keys == 0 then
        return ""
    end

    sort(keys)

    local parts = {}
    for i = 1, #keys do
        local k = keys[i]
        local raw = params[k]
        if raw ~= nil then
            local enc_k, kerr = _M.rfc3986_encode(k)
            if not enc_k then
                return nil, kerr
            end
            if type(raw) == "table" then
                local vals = {}
                local count = 0
                local max_idx = 0
                for idx, item in pairs(raw) do
                    if type(idx) ~= "number" or idx ~= idx or idx < 1 or idx > MAX_SAFE_INTEGER or floor(idx) ~= idx then
                        return nil, "Repeated query values must be an array sequence."
                    end
                    local ok_val, str_val = is_scalar_query_value(item)
                    if not ok_val then
                        return nil, "Invalid empty or unsupported query value for key: " .. k
                    end
                    count = count + 1
                    if idx > max_idx then
                        max_idx = idx
                    end
                    vals[count] = str_val
                end
                if count == 0 or max_idx ~= count then
                    return nil, "Repeated query values must be a non-empty contiguous array for key: " .. k
                end
                sort(vals)
                for j = 1, count do
                    local enc_v, verr = _M.rfc3986_encode(vals[j])
                    if not enc_v then
                        return nil, verr
                    end
                    parts[#parts + 1] = enc_k .. "=" .. enc_v
                end
            else
                local ok_val, str_val = is_scalar_query_value(raw)
                if not ok_val then
                    return nil, "Invalid empty or unsupported query value for key: " .. k
                end
                local enc_v, verr = _M.rfc3986_encode(str_val)
                if not enc_v then
                    return nil, verr
                end
                parts[#parts + 1] = enc_k .. "=" .. enc_v
            end
        end
    end

    if #parts == 0 then
        return ""
    end
    return "?" .. concat(parts, "&")
end

function _M.normalize_raw_query(query)
    if query == nil or query == "" or query == "?" then
        return ""
    end
    if type(query) ~= "string" then
        return nil, "Request query must be a string or table."
    end
    local body = sub(query, 1, 1) == "?" and sub(query, 2) or query
    if #body == 0 then
        return ""
    end
    if sub(body, 1, 1) == "?" then
        return nil, "Request query must not start with '??'."
    end
    for i = 1, #body do
        local b = byte(body, i)
        if b < 0x21 or b > 0x7E or b == 0x23 then
            return nil, "Request query must contain only printable non-whitespace ASCII without '#'."
        end
    end
    return "?" .. body
end

-- ---------------------------------------------------------------------------
-- Credential validation & key classification (strict lowercase canonical prefixes)
-- In Paymos, sk_live_* / sk_test_* pairs with BOTH pk_* (payment) and rk_* (payout) keys.
-- ---------------------------------------------------------------------------

function _M.classify_api_key(api_key)
    if type(api_key) ~= "string" then
        return { role = "unknown", env = "unknown", is_live = false, is_test = false }
    end
    if match(api_key, "^pk_live_[^%s]+$") then
        return { role = "payment", env = "live", is_live = true, is_test = false }
    elseif match(api_key, "^pk_test_[^%s]+$") then
        return { role = "payment", env = "test", is_live = false, is_test = true }
    elseif match(api_key, "^rk_live_[^%s]+$") then
        return { role = "payout", env = "live", is_live = true, is_test = false }
    elseif match(api_key, "^rk_test_[^%s]+$") then
        return { role = "payout", env = "test", is_live = false, is_test = true }
    end
    return { role = "unknown", env = "unknown", is_live = false, is_test = false }
end

function _M.classify_api_secret(api_secret)
    if type(api_secret) ~= "string" then
        return { env = "unknown", is_live = false, is_test = false }
    end
    if match(api_secret, "^sk_live_[^%s]+$") then
        return { env = "live", is_live = true, is_test = false }
    elseif match(api_secret, "^sk_test_[^%s]+$") then
        return { env = "test", is_live = false, is_test = true }
    end
    return { env = "unknown", is_live = false, is_test = false }
end

local function normalize_timestamp(ts)
    local t = type(ts)
    if t == "number" then
        if not crypto.is_non_neg_safe_int(ts) then
            return nil, "Request timestamp must be a non-negative integer Unix timestamp."
        end
        return crypto.format_safe_int(ts)
    end
    if t == "string" then
        if ts == "0" then
            return "0"
        end
        if not match(ts, "^[1-9][0-9]*$") or #ts > 16 then
            return nil, "Request timestamp must be a canonical non-negative integer string."
        end
        local parsed = tonumber(ts)
        if not crypto.is_non_neg_safe_int(parsed) then
            return nil, "Request timestamp exceeds safe integer bounds."
        end
        return ts
    end
    return nil, "Request timestamp must be a non-negative integer or canonical digit string."
end

local function validate_method_and_path(method, path)
    if type(method) ~= "string" or #method == 0 or not match(method, "^[A-Za-z]+$") then
        return nil, "HTTP method must be a non-empty ASCII token."
    end
    if type(path) ~= "string" or sub(path, 1, 1) ~= "/" or crypto.has_control_chars(path) or find(path, "[%?#%s]") then
        return nil, "Request path must start with '/' and contain no '?', '#', whitespace, or control characters."
    end
    return true
end

function _M.validate_api_key(api_key)
    if type(api_key) ~= "string" or #api_key == 0 then
        return nil, "api_key must be a non-empty printable ASCII string."
    end
    for i = 1, #api_key do
        local b = byte(api_key, i)
        if b < 0x21 or b > 0x7E or b == 0x3A then
            return nil, "api_key must be printable ASCII without whitespace, control characters, or ':'."
        end
    end
    if not (match(api_key, "^pk_live_[^%s]+$")
        or match(api_key, "^pk_test_[^%s]+$")
        or match(api_key, "^rk_live_[^%s]+$")
        or match(api_key, "^rk_test_[^%s]+$"))
    then
        return nil, "api_key must use an exact lowercase canonical prefix: pk_live_*, pk_test_*, rk_live_*, or rk_test_*."
    end
    return true
end

function _M.validate_api_secret(api_secret)
    if type(api_secret) ~= "string" or #api_secret == 0 then
        return nil, "api_secret must be a non-empty printable ASCII string."
    end
    if byte(api_secret, 1) == 0x20 or byte(api_secret, #api_secret) == 0x20 then
        return nil, "api_secret must not have leading or trailing whitespace."
    end
    for i = 1, #api_secret do
        local b = byte(api_secret, i)
        if b < 0x20 or b > 0x7E then
            return nil, "api_secret must be printable ASCII without control characters."
        end
    end
    if not (match(api_secret, "^sk_live_[^%s]+$") or match(api_secret, "^sk_test_[^%s]+$")) then
        return nil, "api_secret must use an exact lowercase canonical prefix: sk_live_* or sk_test_* (used with both pk_* and rk_* keys)."
    end
    return true
end

-- ---------------------------------------------------------------------------
-- Canonical string-to-sign & HMAC-SHA256 request signing
-- ---------------------------------------------------------------------------

function _M.build_string_to_sign(timestamp, method, path, query, body)
    local ok_mp, err_mp = validate_method_and_path(method, path)
    if not ok_mp then
        return nil, err_mp
    end
    local norm_ts, err_ts = normalize_timestamp(timestamp)
    if not norm_ts then
        return nil, err_ts
    end
    local norm_query, err_q
    if type(query) == "table" then
        norm_query, err_q = _M.build_canonical_query(query)
    else
        norm_query, err_q = _M.normalize_raw_query(query)
    end
    if not norm_query then
        return nil, err_q
    end
    local body_hash, err_b = crypto.sha256_body_hash(body)
    if not body_hash then
        return nil, err_b
    end
    return norm_ts .. "\n" .. crypto.to_ascii_upper(method) .. "\n" .. path .. "\n" .. norm_query .. "\n" .. body_hash
end

-- Signs a Paymos Merchant API request:
--   Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
--   X-Request-Timestamp: {unix_seconds}
function _M.sign_request(opts)
    if type(opts) ~= "table" then
        return nil, "sign_request options must be a table."
    end
    local ok_key, err_key = _M.validate_api_key(opts.api_key)
    if not ok_key then
        return nil, err_key
    end
    local ok_sec, err_sec = _M.validate_api_secret(opts.api_secret)
    if not ok_sec then
        return nil, err_sec
    end
    local ok_mp, err_mp = validate_method_and_path(opts.method, opts.path)
    if not ok_mp then
        return nil, err_mp
    end

    local raw_ts = opts.timestamp
    if raw_ts == nil then
        raw_ts = os_time()
    end
    local norm_ts, err_ts = normalize_timestamp(raw_ts)
    if not norm_ts then
        return nil, err_ts
    end

    local norm_query, err_q
    if type(opts.query) == "table" then
        norm_query, err_q = _M.build_canonical_query(opts.query)
    else
        norm_query, err_q = _M.normalize_raw_query(opts.query)
    end
    if not norm_query then
        return nil, err_q
    end

    local body_hash, err_b = crypto.sha256_body_hash(opts.body)
    if not body_hash then
        return nil, err_b
    end

    local upper_method = crypto.to_ascii_upper(opts.method)
    local string_to_sign = norm_ts .. "\n" .. upper_method .. "\n" .. opts.path .. "\n" .. norm_query .. "\n" .. body_hash
    local signature = crypto.hmac_sha256_base64(opts.api_secret, string_to_sign)
    local authorization = "HMAC-SHA256 " .. opts.api_key .. ":" .. signature

    return {
        method = upper_method,
        path = opts.path,
        query = norm_query,
        timestamp = norm_ts,
        body_hash = body_hash,
        string_to_sign = string_to_sign,
        signature = signature,
        authorization = authorization,
        headers = {
            ["Authorization"] = authorization,
            ["X-Request-Timestamp"] = norm_ts,
        },
    }
end

return _M

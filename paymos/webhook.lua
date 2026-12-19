-- Strict X-Webhook-Signature parser and constant-time HMAC-SHA256 verifier for Defold.
-- Supports multi-v1= header rotation, multi-secret rotation, replay window enforcement,
-- and canonical webhook envelope validation with zero external dependencies.

local catalog = require("paymos.catalog")
local crypto = require("paymos.crypto")
local json = require("paymos.json")

local byte = string.byte
local sub = string.sub
local find = string.find
local match = string.match
local concat = table.concat
local floor = math.floor
local abs = math.abs
local type = type
local pairs = pairs
local tonumber = tonumber
local tostring = tostring
local os_time = os.time

local MAX_SAFE_INTEGER = crypto.MAX_SAFE_INTEGER
local DEFAULT_TOLERANCE_SECONDS = 300
local MIN_TOLERANCE_SECONDS = 0
local MAX_TOLERANCE_SECONDS = 86400
local DEFAULT_MAX_BODY_BYTES = 1048576 -- 1 MiB
local MAX_ALLOWED_BODY_BYTES = 10485760 -- 10 MiB
local MAX_SECRETS = 8
local MAX_SIGNATURES = 16
local MAX_HEADER_LENGTH = 8192
local DUMMY_SECRET_SENTINEL = "paymos-ct-sentinel"

local _M = {
    _VERSION = catalog._VERSION,
    HEADER_NAME = catalog.WEBHOOK_SIGNATURE_HEADER,
    DEFAULT_TOLERANCE_SECONDS = DEFAULT_TOLERANCE_SECONDS,
    DEFAULT_MAX_BODY_BYTES = DEFAULT_MAX_BODY_BYTES,
}

local function is_lowercase_hex64(str)
    if #str ~= 64 then
        return false
    end
    for i = 1, 64 do
        local b = byte(str, i)
        if not ((b >= 0x30 and b <= 0x39) or (b >= 0x61 and b <= 0x66)) then
            return false
        end
    end
    return true
end

local function is_valid_single_secret(s)
    if type(s) ~= "string" or #s == 0 or not match(s, "%S") then
        return false
    end
    if crypto.has_control_chars(s) then
        return false
    end
    return true
end

function _M.parse_header(header)
    if type(header) ~= "string" or #header == 0 then
        return nil, "missing_signature"
    end
    local len = #header
    if len > MAX_HEADER_LENGTH then
        return nil, "malformed_header"
    end
    for i = 1, len do
        local b = byte(header, i)
        if b < 0x21 or b > 0x7E then
            return nil, "malformed_header"
        end
    end

    local timestamp = nil
    local signatures = {}
    local sig_count = 0
    local pos = 1

    while true do
        local comma = find(header, ",", pos, true)
        local seg = comma and sub(header, pos, comma - 1) or sub(header, pos)
        if #seg == 0 then
            return nil, "malformed_header"
        end
        local eq = find(seg, "=", 1, true)
        if not eq or eq == 1 or eq == #seg then
            return nil, "malformed_header"
        end
        if find(seg, "=", eq + 1, true) then
            return nil, "malformed_header"
        end

        local key = sub(seg, 1, eq - 1)
        local val = sub(seg, eq + 1)

        if key == "t" then
            if timestamp ~= nil then
                return nil, "malformed_header"
            end
            if #val > 16 or not match(val, "^[1-9][0-9]*$") then
                return nil, "malformed_header"
            end
            local parsed_ts = tonumber(val)
            if not crypto.is_non_neg_safe_int(parsed_ts) or parsed_ts <= 0 then
                return nil, "malformed_header"
            end
            timestamp = parsed_ts
        elseif key == "v1" then
            if not is_lowercase_hex64(val) then
                return nil, "malformed_header"
            end
            sig_count = sig_count + 1
            if sig_count > MAX_SIGNATURES then
                return nil, "malformed_header"
            end
            signatures[sig_count] = val
        else
            return nil, "malformed_header"
        end

        if not comma then
            break
        end
        pos = comma + 1
    end

    if timestamp == nil or sig_count == 0 then
        return nil, "malformed_header"
    end

    return {
        timestamp = timestamp,
        signatures = signatures,
    }
end

local function normalize_secrets(secret_input)
    if type(secret_input) == "string" then
        if not is_valid_single_secret(secret_input) then
            return nil
        end
        return { secret_input }
    end
    if type(secret_input) == "table" then
        local count = 0
        local max_idx = 0
        for k in pairs(secret_input) do
            if type(k) ~= "number" or k ~= k or k < 1 or k > MAX_SAFE_INTEGER or floor(k) ~= k then
                return nil
            end
            count = count + 1
            if k > max_idx then
                max_idx = k
            end
        end
        if count == 0 or max_idx ~= count or count > MAX_SECRETS then
            return nil
        end
        local seen = {}
        local out = {}
        local n = 0
        for i = 1, count do
            local item = secret_input[i]
            if not is_valid_single_secret(item) then
                return nil
            end
            if not seen[item] then
                seen[item] = true
                n = n + 1
                out[n] = item
            end
        end
        return n > 0 and out or nil
    end
    return nil
end

function _M.sign_payload(secret, timestamp, raw_body)
    if not is_valid_single_secret(secret) then
        return nil, "Webhook secret must be a non-empty string without control characters."
    end
    if not crypto.is_non_neg_safe_int(timestamp) or timestamp <= 0 then
        return nil, "Webhook timestamp must be a positive integer Unix timestamp."
    end
    if type(raw_body) ~= "string" then
        return nil, "Webhook raw_body must be a string."
    end
    return crypto.hmac_sha256_hex(secret, crypto.format_safe_int(timestamp) .. "." .. raw_body)
end

function _M.build_signature_header(secret, timestamp, raw_body, secondary_secret)
    local primary, err = _M.sign_payload(secret, timestamp, raw_body)
    if not primary then
        return nil, err
    end
    local parts = { "t=" .. crypto.format_safe_int(timestamp), "v1=" .. primary }
    if secondary_secret ~= nil and secondary_secret ~= "" then
        local secondary, serr = _M.sign_payload(secondary_secret, timestamp, raw_body)
        if not secondary then
            return nil, serr
        end
        parts[3] = "v1=" .. secondary
    end
    return concat(parts, ",")
end

local function perform_dummy_hmac_sweep(timestamp, raw_body, candidate_sigs)
    local signed_payload = crypto.format_safe_int(timestamp) .. "." .. raw_body
    local dummy_expected = crypto.hmac_sha256_hex(DUMMY_SECRET_SENTINEL, signed_payload)
    for i = 1, #candidate_sigs do
        crypto.constant_time_equals(candidate_sigs[i], dummy_expected)
    end
end

function _M.verify(opts)
    if type(opts) ~= "table" then
        return { valid = false, reason = "invalid_options", detail = "Webhook verify options must be a table." }
    end

    local raw_body = opts.raw_body
    if type(raw_body) ~= "string" then
        return { valid = false, reason = "invalid_body", detail = "Webhook raw_body must be a string." }
    end

    local max_body_bytes = opts.max_body_bytes
    if max_body_bytes == nil then
        max_body_bytes = DEFAULT_MAX_BODY_BYTES
    end
    if type(max_body_bytes) ~= "number" or floor(max_body_bytes) ~= max_body_bytes
        or max_body_bytes < 1 or max_body_bytes > MAX_ALLOWED_BODY_BYTES
    then
        return { valid = false, reason = "invalid_max_body_bytes", detail = "max_body_bytes must be an integer between 1 and 10485760." }
    end
    if #raw_body > max_body_bytes then
        return { valid = false, reason = "payload_too_large", detail = "Webhook payload exceeds the maximum allowed size." }
    end

    local tolerance = opts.tolerance_seconds
    if tolerance == nil then
        tolerance = DEFAULT_TOLERANCE_SECONDS
    end
    if type(tolerance) ~= "number" or floor(tolerance) ~= tolerance
        or tolerance < MIN_TOLERANCE_SECONDS or tolerance > MAX_TOLERANCE_SECONDS
    then
        return { valid = false, reason = "invalid_tolerance", detail = "Replay tolerance must be an integer between 0 and 86400 seconds." }
    end

    local now_seconds = opts.now_seconds
    if now_seconds == nil then
        now_seconds = os_time()
    end
    if not crypto.is_non_neg_safe_int(now_seconds) then
        return { valid = false, reason = "invalid_timestamp", detail = "Reference Unix timestamp must be a non-negative integer." }
    end

    local parsed, parse_err = _M.parse_header(opts.signature_header)
    if not parsed then
        return { valid = false, reason = parse_err, detail = "Invalid or missing X-Webhook-Signature header." }
    end

    local skew_seconds = abs(now_seconds - parsed.timestamp)
    if skew_seconds > tolerance then
        return {
            valid = false,
            reason = "timestamp_skew",
            detail = "Webhook timestamp is outside the allowed replay window.",
            timestamp = parsed.timestamp,
            skew_seconds = skew_seconds,
        }
    end

    local secrets = normalize_secrets(opts.secret)
    if not secrets then
        perform_dummy_hmac_sweep(parsed.timestamp, raw_body, parsed.signatures)
        return {
            valid = false,
            reason = "empty_secret",
            detail = "Webhook signing secret is required.",
            timestamp = parsed.timestamp,
            skew_seconds = skew_seconds,
        }
    end

    local matched_index = nil
    local matched_signature = nil
    local matched_secret_index = nil
    local signed_payload = crypto.format_safe_int(parsed.timestamp) .. "." .. raw_body
    local sigs = parsed.signatures
    local sig_count = #sigs

    for si = 1, #secrets do
        local expected_hex = crypto.hmac_sha256_hex(secrets[si], signed_payload)
        for ci = 1, sig_count do
            local candidate = sigs[ci]
            if crypto.constant_time_equals(candidate, expected_hex) then
                if matched_index == nil then
                    matched_index = ci
                    matched_signature = candidate
                    matched_secret_index = si
                end
            end
        end
    end

    if matched_index ~= nil then
        return {
            valid = true,
            timestamp = parsed.timestamp,
            matched_signature = matched_signature,
            matched_index = matched_index,
            matched_secret_index = matched_secret_index,
            signature_count = sig_count,
            skew_seconds = skew_seconds,
        }
    end

    return {
        valid = false,
        reason = "signature_mismatch",
        detail = "Webhook signature did not match payload bytes.",
        timestamp = parsed.timestamp,
        skew_seconds = skew_seconds,
    }
end

-- Verifies X-Webhook-Signature FIRST, then decodes and validates the canonical webhook envelope.
function _M.verify_and_parse(opts)
    local verification = _M.verify(opts)
    if not verification.valid then
        return nil, verification
    end

    local payload, jerr = json.decode(opts.raw_body, opts.max_json_depth)
    if not payload or not json.is_object(payload) then
        return nil, {
            valid = false,
            reason = "invalid_json",
            detail = "Webhook body is not a valid JSON object: " .. tostring(jerr or "root must be an object"),
        }
    end

    if type(payload.event_id) ~= "string" or #payload.event_id == 0 then
        return nil, { valid = false, reason = "invalid_payload", detail = "Webhook payload missing non-empty string 'event_id'." }
    end
    if type(payload.event_type) ~= "string" or #payload.event_type == 0 or crypto.has_control_chars(payload.event_type) then
        return nil, { valid = false, reason = "invalid_payload", detail = "Webhook payload missing valid string 'event_type'." }
    end
    if opts.strict_event_types == true and not catalog.is_webhook_event(payload.event_type) then
        return nil, { valid = false, reason = "invalid_payload", detail = "Webhook payload has unknown 'event_type'." }
    end
    if not crypto.is_non_neg_safe_int(payload.version) or payload.version < 1 then
        return nil, { valid = false, reason = "invalid_payload", detail = "Webhook payload missing positive integer 'version'." }
    end
    if not crypto.is_non_neg_safe_int(payload.occurred_at) then
        return nil, { valid = false, reason = "invalid_payload", detail = "Webhook payload missing integer 'occurred_at'." }
    end
    if not json.is_object(payload.data) then
        return nil, { valid = false, reason = "invalid_payload", detail = "Webhook payload missing object 'data'." }
    end

    return payload, verification
end

return _M

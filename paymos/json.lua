-- Pure-Lua strict RFC 8259 JSON encoder and decoder for Defold (Lua 5.1 / LuaJIT 2.1).
-- Zero external dependencies, deterministic sorted-key encoding, depth-guarded parsing,
-- strict UTF-8 validation, and safe integer serialization.

local crypto = require("paymos.crypto")

local byte = string.byte
local char = string.char
local sub = string.sub
local match = string.match
local gsub = string.gsub
local format = string.format
local concat = table.concat
local sort = table.sort
local floor = math.floor
local huge = math.huge
local type = type
local pairs = pairs
local tonumber = tonumber
local tostring = tostring
local setmetatable = setmetatable
local getmetatable = getmetatable

local DEFAULT_MAX_DEPTH = 64
local MAX_ALLOWED_DEPTH = 512

local ACTIVE_BITOPS = crypto._ACTIVE_BITOPS

local JSON_ARRAY_MT = {}
local JSON_NULL = setmetatable({}, {
    __tostring = function()
        return "null"
    end,
})

local _M = {
    _VERSION = crypto._VERSION,
    NULL = JSON_NULL,
    DEFAULT_MAX_DEPTH = DEFAULT_MAX_DEPTH,
}

function _M.array(tbl)
    if tbl == nil then
        tbl = {}
    end
    if type(tbl) ~= "table" then
        return nil, "json.array expects a table."
    end
    return setmetatable(tbl, JSON_ARRAY_MT)
end

function _M.is_array(v)
    return type(v) == "table" and getmetatable(v) == JSON_ARRAY_MT
end

function _M.is_object(v)
    return type(v) == "table" and getmetatable(v) ~= JSON_ARRAY_MT and v ~= JSON_NULL
end

-- ---------------------------------------------------------------------------
-- Decoder (strict RFC 8259)
-- ---------------------------------------------------------------------------

local function is_json_ws(b)
    return b == 0x20 or b == 0x09 or b == 0x0A or b == 0x0D
end

local function utf8_from_codepoint(cp)
    local bor = ACTIVE_BITOPS.bor
    local band = ACTIVE_BITOPS.band
    local rshift = ACTIVE_BITOPS.rshift
    if cp <= 0x7F then
        return char(cp)
    elseif cp <= 0x7FF then
        return char(bor(0xC0, rshift(cp, 6)), bor(0x80, band(cp, 0x3F)))
    elseif cp <= 0xFFFF then
        return char(
            bor(0xE0, rshift(cp, 12)),
            bor(0x80, band(rshift(cp, 6), 0x3F)),
            bor(0x80, band(cp, 0x3F))
        )
    elseif cp <= 0x10FFFF then
        return char(
            bor(0xF0, rshift(cp, 18)),
            bor(0x80, band(rshift(cp, 12), 0x3F)),
            bor(0x80, band(rshift(cp, 6), 0x3F)),
            bor(0x80, band(cp, 0x3F))
        )
    end
    return nil
end

function _M.decode(str, max_depth)
    if type(str) ~= "string" or #str == 0 then
        return nil, "JSON input must be a non-empty string."
    end
    if not crypto.is_valid_utf8(str) then
        return nil, "JSON input is not valid UTF-8."
    end
    local limit = max_depth or DEFAULT_MAX_DEPTH
    if type(limit) ~= "number" or floor(limit) ~= limit or limit < 1 or limit > MAX_ALLOWED_DEPTH then
        return nil, "max_depth must be an integer between 1 and 512."
    end

    local len = #str
    local pos = 1
    local parse_value

    local function skip_ws()
        while pos <= len and is_json_ws(byte(str, pos)) do
            pos = pos + 1
        end
    end

    local function parse_string()
        if byte(str, pos) ~= 0x22 then
            return nil, "expected string"
        end
        pos = pos + 1
        local out = {}
        local n = 0
        while pos <= len do
            local b = byte(str, pos)
            if b == 0x22 then
                pos = pos + 1
                return concat(out)
            elseif b == 0x5C then
                pos = pos + 1
                if pos > len then
                    return nil, "unterminated escape"
                end
                local esc = byte(str, pos)
                pos = pos + 1
                if esc == 0x22 then n = n + 1; out[n] = '"'
                elseif esc == 0x5C then n = n + 1; out[n] = "\\"
                elseif esc == 0x2F then n = n + 1; out[n] = "/"
                elseif esc == 0x62 then n = n + 1; out[n] = "\b"
                elseif esc == 0x66 then n = n + 1; out[n] = "\f"
                elseif esc == 0x6E then n = n + 1; out[n] = "\n"
                elseif esc == 0x72 then n = n + 1; out[n] = "\r"
                elseif esc == 0x74 then n = n + 1; out[n] = "\t"
                elseif esc == 0x75 then
                    if pos + 3 > len then
                        return nil, "short unicode escape"
                    end
                    local hex4 = sub(str, pos, pos + 3)
                    if not match(hex4, "^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$") then
                        return nil, "invalid unicode escape"
                    end
                    local cp = tonumber(hex4, 16)
                    pos = pos + 4
                    if cp >= 0xD800 and cp <= 0xDBFF then
                        if sub(str, pos, pos + 1) ~= "\\u" or pos + 5 > len then
                            return nil, "unpaired high surrogate"
                        end
                        local low_hex = sub(str, pos + 2, pos + 5)
                        if not match(low_hex, "^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$") then
                            return nil, "invalid low surrogate"
                        end
                        local low = tonumber(low_hex, 16)
                        if low < 0xDC00 or low > 0xDFFF then
                            return nil, "invalid surrogate pair"
                        end
                        cp = 0x10000 + ACTIVE_BITOPS.lshift(cp - 0xD800, 10) + (low - 0xDC00)
                        pos = pos + 6
                    elseif cp >= 0xDC00 and cp <= 0xDFFF then
                        return nil, "unpaired low surrogate"
                    end
                    n = n + 1
                    out[n] = utf8_from_codepoint(cp)
                else
                    return nil, "invalid escape"
                end
            elseif b <= 0x1F then
                return nil, "unescaped control char"
            else
                n = n + 1
                out[n] = sub(str, pos, pos)
                pos = pos + 1
            end
        end
        return nil, "unterminated string"
    end

    local function parse_number()
        local start_pos = pos
        if byte(str, pos) == 0x2D then
            pos = pos + 1
        end
        if pos > len then
            return nil, "invalid number"
        end
        local b = byte(str, pos)
        if b == 0x30 then
            pos = pos + 1
        elseif b >= 0x31 and b <= 0x39 then
            pos = pos + 1
            while pos <= len and byte(str, pos) >= 0x30 and byte(str, pos) <= 0x39 do
                pos = pos + 1
            end
        else
            return nil, "invalid number"
        end
        if pos <= len and byte(str, pos) == 0x2E then
            pos = pos + 1
            if pos > len or byte(str, pos) < 0x30 or byte(str, pos) > 0x39 then
                return nil, "invalid fraction"
            end
            while pos <= len and byte(str, pos) >= 0x30 and byte(str, pos) <= 0x39 do
                pos = pos + 1
            end
        end
        if pos <= len and (byte(str, pos) == 0x65 or byte(str, pos) == 0x45) then
            pos = pos + 1
            if pos <= len and (byte(str, pos) == 0x2B or byte(str, pos) == 0x2D) then
                pos = pos + 1
            end
            if pos > len or byte(str, pos) < 0x30 or byte(str, pos) > 0x39 then
                return nil, "invalid exponent"
            end
            while pos <= len and byte(str, pos) >= 0x30 and byte(str, pos) <= 0x39 do
                pos = pos + 1
            end
        end
        local num = tonumber(sub(str, start_pos, pos - 1))
        if not num or num ~= num or num == huge or num == -huge then
            return nil, "number overflow"
        end
        return num
    end

    local function parse_object(depth)
        if depth > limit then
            return nil, "max depth exceeded"
        end
        pos = pos + 1
        skip_ws()
        local obj = {}
        if pos <= len and byte(str, pos) == 0x7D then
            pos = pos + 1
            return obj
        end
        while true do
            skip_ws()
            if pos > len or byte(str, pos) ~= 0x22 then
                return nil, "expected object key"
            end
            local key, kerr = parse_string()
            if kerr then
                return nil, kerr
            end
            skip_ws()
            if pos > len or byte(str, pos) ~= 0x3A then
                return nil, "expected ':'"
            end
            pos = pos + 1
            skip_ws()
            local val, verr = parse_value(depth + 1)
            if verr then
                return nil, verr
            end
            obj[key] = val
            skip_ws()
            if pos > len then
                return nil, "unterminated object"
            end
            local sep = byte(str, pos)
            if sep == 0x7D then
                pos = pos + 1
                return obj
            elseif sep == 0x2C then
                pos = pos + 1
            else
                return nil, "expected ',' or '}'"
            end
        end
    end

    local function parse_array(depth)
        if depth > limit then
            return nil, "max depth exceeded"
        end
        pos = pos + 1
        skip_ws()
        local arr = setmetatable({}, JSON_ARRAY_MT)
        if pos <= len and byte(str, pos) == 0x5D then
            pos = pos + 1
            return arr
        end
        local idx = 0
        while true do
            skip_ws()
            local val, verr = parse_value(depth + 1)
            if verr then
                return nil, verr
            end
            idx = idx + 1
            arr[idx] = val
            skip_ws()
            if pos > len then
                return nil, "unterminated array"
            end
            local sep = byte(str, pos)
            if sep == 0x5D then
                pos = pos + 1
                return arr
            elseif sep == 0x2C then
                pos = pos + 1
            else
                return nil, "expected ',' or ']'"
            end
        end
    end

    parse_value = function(depth)
        skip_ws()
        if pos > len then
            return nil, "unexpected end of JSON"
        end
        local b = byte(str, pos)
        if b == 0x7B then
            return parse_object(depth)
        elseif b == 0x5B then
            return parse_array(depth)
        elseif b == 0x22 then
            return parse_string()
        elseif b == 0x2D or (b >= 0x30 and b <= 0x39) then
            return parse_number()
        elseif sub(str, pos, pos + 3) == "true" then
            pos = pos + 4
            return true
        elseif sub(str, pos, pos + 4) == "false" then
            pos = pos + 5
            return false
        elseif sub(str, pos, pos + 3) == "null" then
            pos = pos + 4
            return JSON_NULL
        end
        return nil, "unexpected token in JSON"
    end

    local value, err = parse_value(1)
    if err then
        return nil, err
    end
    skip_ws()
    if pos <= len then
        return nil, "trailing characters after JSON value"
    end
    return value
end

-- ---------------------------------------------------------------------------
-- Deterministic Encoder (strict RFC 8259)
-- ---------------------------------------------------------------------------

local function encode_string(str)
    if not crypto.is_valid_utf8(str) then
        return nil, "JSON string must be valid UTF-8."
    end
    local len = #str
    local out = { '"' }
    local n = 1
    for i = 1, len do
        local b = byte(str, i)
        if b == 0x22 then
            n = n + 1; out[n] = '\\"'
        elseif b == 0x5C then
            n = n + 1; out[n] = "\\\\"
        elseif b == 0x08 then
            n = n + 1; out[n] = "\\b"
        elseif b == 0x0C then
            n = n + 1; out[n] = "\\f"
        elseif b == 0x0A then
            n = n + 1; out[n] = "\\n"
        elseif b == 0x0D then
            n = n + 1; out[n] = "\\r"
        elseif b == 0x09 then
            n = n + 1; out[n] = "\\t"
        elseif b <= 0x1F then
            n = n + 1; out[n] = format("\\u%04x", b)
        else
            n = n + 1; out[n] = sub(str, i, i)
        end
    end
    n = n + 1
    out[n] = '"'
    return concat(out)
end

local function is_plain_array(tbl)
    if getmetatable(tbl) == JSON_ARRAY_MT then
        local count = 0
        local max_idx = 0
        for k in pairs(tbl) do
            if type(k) ~= "number" or k ~= k or k < 1 or floor(k) ~= k then
                return false, nil, "JSON array contains non-sequence key."
            end
            count = count + 1
            if k > max_idx then
                max_idx = k
            end
        end
        if max_idx ~= count then
            return false, nil, "JSON array must be contiguous (no holes)."
        end
        return true, count, nil
    end

    local count = 0
    local max_idx = 0
    local has_string = false
    for k in pairs(tbl) do
        local kt = type(k)
        if kt == "number" then
            if k ~= k or k < 1 or floor(k) ~= k then
                return false, nil, "JSON table contains non-integer numeric key."
            end
            count = count + 1
            if k > max_idx then
                max_idx = k
            end
        elseif kt == "string" then
            has_string = true
        else
            return false, nil, "JSON table keys must be strings or 1..N integer indices."
        end
    end

    if count > 0 and has_string then
        return false, nil, "JSON table cannot mix array indices and object keys."
    end
    if count > 0 then
        if max_idx ~= count then
            return false, nil, "JSON array must be contiguous (no holes)."
        end
        return true, count, nil
    end
    -- Empty plain tables serialize as objects `{}`; use `json.array({})` for `[]`.
    return false, 0, nil
end

function _M.encode(value, max_depth)
    local limit = max_depth or DEFAULT_MAX_DEPTH
    if type(limit) ~= "number" or floor(limit) ~= limit or limit < 1 or limit > MAX_ALLOWED_DEPTH then
        return nil, "max_depth must be an integer between 1 and 512."
    end

    local visiting = {}

    local function encode_val(v, depth)
        if depth > limit then
            return nil, "JSON max encoding depth exceeded."
        end
        if v == nil or v == JSON_NULL then
            return "null"
        end
        local tv = type(v)
        if tv == "boolean" then
            return v and "true" or "false"
        elseif tv == "number" then
            if v ~= v or v == huge or v == -huge then
                return nil, "JSON cannot encode NaN or Infinity."
            end
            if crypto.is_safe_int(v) then
                return crypto.format_safe_int(v)
            end
            return (gsub(tostring(v), ",", "."))
        elseif tv == "string" then
            return encode_string(v)
        elseif tv == "table" then
            if visiting[v] then
                return nil, "JSON cannot encode cyclic table."
            end
            visiting[v] = true

            local is_arr, arr_len, shape_err = is_plain_array(v)
            if shape_err then
                visiting[v] = nil
                return nil, shape_err
            end

            if is_arr then
                local items = {}
                for i = 1, arr_len do
                    local enc, err = encode_val(v[i], depth + 1)
                    if not enc then
                        visiting[v] = nil
                        return nil, err
                    end
                    items[i] = enc
                end
                visiting[v] = nil
                return "[" .. concat(items, ",") .. "]"
            end

            local keys = {}
            for k in pairs(v) do
                if type(k) ~= "string" then
                    visiting[v] = nil
                    return nil, "JSON object keys must be strings."
                end
                keys[#keys + 1] = k
            end
            sort(keys)

            local parts = {}
            for i = 1, #keys do
                local k = keys[i]
                local enc_k, kerr = encode_string(k)
                if not enc_k then
                    visiting[v] = nil
                    return nil, kerr
                end
                local enc_v, verr = encode_val(v[k], depth + 1)
                if not enc_v then
                    visiting[v] = nil
                    return nil, verr
                end
                parts[i] = enc_k .. ":" .. enc_v
            end
            visiting[v] = nil
            return "{" .. concat(parts, ",") .. "}"
        end
        return nil, "Unsupported JSON value type: " .. tv
    end

    return encode_val(value, 1)
end

return _M
